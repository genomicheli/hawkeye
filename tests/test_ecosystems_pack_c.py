from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from backend.cache import HawkeyeCache
from backend.contract import resolve_repo_contract
from backend.executor import ExecutionJob, UpdateExecutor
from backend.scanners.deps import (
    enrich_dependencies_latest,
    parse_lockfile_transitive_packages,
    parse_project_dependencies,
)
from backend.scanners.discovery import DiscoveredProject


def test_pnpm_and_yarn_lockfile_parsing_and_transitives(tmp_path: Path):
    # 1. pnpm repo
    pnpm_repo = tmp_path / "pnpm-app"
    pnpm_repo.mkdir()
    (pnpm_repo / "package.json").write_text(
        '{"name":"p","scripts":{"test":"vitest"},"dependencies":{"react":"^19.0.0"}}\n',
        encoding="utf-8",
    )
    (pnpm_repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  '.':\n"
        "    dependencies:\n"
        "      react:\n"
        "        specifier: ^19.0.0\n"
        "        version: 19.1.2\n"
        "packages:\n"
        "  react@19.1.2: {}\n"
        "  scheduler@0.25.0: {}\n",
        encoding="utf-8",
    )
    proj_p = DiscoveredProject(name="pnpm-app", path=pnpm_repo)
    deps_p = parse_project_dependencies(proj_p)
    assert len(deps_p) == 1
    assert deps_p[0].name == "react" and deps_p[0].current_version == "19.1.2"
    trans_p = parse_lockfile_transitive_packages(proj_p, deps_p)
    assert any(t["name"] == "scheduler" and t["version"] == "0.25.0" for t in trans_p)
    c_p = resolve_repo_contract(pnpm_repo, "pnpm-app")
    assert c_p.test_command and "pnpm install --frozen-lockfile" in c_p.test_command

    # 2. yarn repo
    yarn_repo = tmp_path / "yarn-app"
    yarn_repo.mkdir()
    (yarn_repo / "package.json").write_text(
        '{"name":"y","scripts":{"test":"jest"},"dependencies":{"axios":"^1.6.0"}}\n',
        encoding="utf-8",
    )
    (yarn_repo / "yarn.lock").write_text(
        '"axios@^1.6.0":\n'
        '  version "1.7.9"\n',
        encoding="utf-8",
    )
    proj_y = DiscoveredProject(name="yarn-app", path=yarn_repo)
    deps_y = parse_project_dependencies(proj_y)
    assert len(deps_y) == 1
    assert deps_y[0].name == "axios" and deps_y[0].current_version == "1.7.9"
    c_y = resolve_repo_contract(yarn_repo, "yarn-app")
    assert c_y.test_command and "yarn install --frozen-lockfile" in c_y.test_command


def test_uv_and_poetry_pyproject_and_lockfile_parsing(tmp_path: Path):
    repo = tmp_path / "poetry-app"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        "[tool.poetry]\n"
        'name = "demo"\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.12"\n'
        'fastapi = "^0.115.0"\n'
        'uvicorn = { version = "^0.32.0", extras = ["standard"] }\n'
        "[dependency-groups]\n"
        'dev = ["pytest>=8.0.0"]\n',
        encoding="utf-8",
    )
    (repo / "poetry.lock").write_text(
        '[[package]]\nname = "fastapi"\nversion = "0.115.6"\n\n'
        '[[package]]\nname = "uvicorn"\nversion = "0.32.1"\n\n'
        '[[package]]\nname = "pytest"\nversion = "8.3.4"\n\n'
        '[[package]]\nname = "starlette"\nversion = "0.41.3"\n',
        encoding="utf-8",
    )
    proj = DiscoveredProject(name="poetry-app", path=repo)
    deps = {d.name: d for d in parse_project_dependencies(proj)}
    assert "python" not in deps
    assert deps["fastapi"].current_version == "0.115.6"
    assert deps["uvicorn"].current_version == "0.32.1"
    assert deps["pytest"].is_dev is True and deps["pytest"].current_version == "8.3.4"

    trans = parse_lockfile_transitive_packages(proj, list(deps.values()))
    assert any(t["name"] == "starlette" and t["version"] == "0.41.3" for t in trans)


@pytest.mark.asyncio
async def test_go_cargo_and_github_actions_enrichment_and_bumps(tmp_path: Path):
    repo = tmp_path / "polyglot-app"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "go.mod").write_text(
        "module example.com/demo\n\ngo 1.23\n\nrequire (\n"
        "\tgithub.com/gin-gonic/gin v1.9.1\n"
        "\tgithub.com/redis/go-redis/v9 v9.5.0\n"
        ")\n",
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
        "[dependencies]\n"
        'serde = "1.0.200"\n'
        'tokio = { version = "1.38.0", features = ["full"] }\n',
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\nversion = "1.0.200"\n\n'
        '[[package]]\nname = "tokio"\nversion = "1.38.0"\n\n'
        '[[package]]\nname = "mio"\nversion = "1.0.2"\n',
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\non: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/setup-go@v5.0.0\n"
        "      - uses: actions/cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9 # v4.0.2\n",
        encoding="utf-8",
    )

    proj = DiscoveredProject(name="polyglot-app", path=repo)
    deps = parse_project_dependencies(proj)
    by_key = {(d.ecosystem, d.name): d for d in deps}

    assert by_key[("Go", "github.com/gin-gonic/gin")].current_version == "1.9.1"
    assert by_key[("Go", "github.com/redis/go-redis/v9")].current_version == "9.5.0"
    assert by_key[("Cargo", "serde")].current_version == "1.0.200"
    assert by_key[("Cargo", "tokio")].current_version == "1.38.0"
    assert by_key[("GitHub Actions", "actions/checkout")].current_version == "v4"
    assert by_key[("GitHub Actions", "actions/setup-go")].current_version == "v5.0.0"
    assert by_key[("GitHub Actions", "actions/cache")].current_version == "v4.0.2"

    trans = parse_lockfile_transitive_packages(proj, deps)
    assert any(t["ecosystem"] == "Cargo" and t["name"] == "mio" for t in trans)

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "proxy.golang.org/github.com/gin-gonic/gin/@v/list" in url:
            return httpx.Response(200, text="v1.9.1\nv1.10.0\nv2.0.0\n")
        if "proxy.golang.org/github.com/gin-gonic/gin/@latest" in url:
            return httpx.Response(200, json={"Version": "v1.10.0", "Time": "2025-05-01T00:00:00Z"})
        if "proxy.golang.org/github.com/redis/go-redis/v9/@v/list" in url:
            return httpx.Response(200, text="v9.5.0\nv9.7.1\nv10.0.0\n")
        if "proxy.golang.org/github.com/redis/go-redis/v9/@latest" in url:
            return httpx.Response(200, json={"Version": "v9.7.1", "Time": "2025-05-01T00:00:00Z"})
        if "crates.io/api/v1/crates/serde" in url:
            return httpx.Response(
                200,
                json={
                    "versions": [
                        {"num": "1.0.200", "yanked": False, "created_at": "2024-01-01T00:00:00Z"},
                        {"num": "1.0.219", "yanked": False, "created_at": "2025-03-01T00:00:00Z"},
                        {"num": "1.0.220", "yanked": True, "created_at": "2025-04-01T00:00:00Z"},
                    ]
                },
            )
        if "crates.io/api/v1/crates/tokio" in url:
            return httpx.Response(
                200,
                json={"versions": [{"num": "1.44.0", "yanked": False, "created_at": "2025-03-01T00:00:00Z"}]},
            )
        if "api.github.com/repos/actions/checkout/releases" in url:
            return httpx.Response(
                200,
                json=[
                    {"tag_name": "v4.2.2", "draft": False, "prerelease": False, "published_at": "2025-01-01T00:00:00Z"},
                    {"tag_name": "v5.0.0", "draft": False, "prerelease": False, "published_at": "2025-06-01T00:00:00Z"},
                ],
            )
        if "api.github.com/repos/actions/setup-go/releases" in url:
            return httpx.Response(
                200,
                json=[
                    {"tag_name": "v5.4.0", "draft": False, "prerelease": False, "published_at": "2025-05-01T00:00:00Z"},
                ],
            )
        if "api.github.com/repos/actions/cache/releases" in url:
            return httpx.Response(
                200,
                json=[{"tag_name": "v4.2.0", "draft": False, "prerelease": False, "published_at": "2025-05-01T00:00:00Z"}],
            )
        return httpx.Response(404)

    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        await enrich_dependencies_latest(deps, client, cache)

    # Go respects /vN semantic import versioning (no v2.0.0 for unversioned gin, no v10 for /v9)
    assert by_key[("Go", "github.com/gin-gonic/gin")].latest_version == "1.10.0"
    assert by_key[("Go", "github.com/redis/go-redis/v9")].latest_version == "9.7.1"
    # Cargo ignores yanked 1.0.220
    assert by_key[("Cargo", "serde")].latest_version == "1.0.219"
    # GitHub Actions major-only @v4 suggests @v5 (NOT v4.2.2), semver @v5.0.0 suggests v5.4.0
    assert by_key[("GitHub Actions", "actions/checkout")].latest_version == "v5"
    assert by_key[("GitHub Actions", "actions/setup-go")].latest_version == "v5.4.0"

    # Executor bumps work cleanly on Go, Cargo (string & table), and GitHub Actions (tag vs SHA)
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    ex._apply_dep_bump(
        ExecutionJob(
            id="j-go",
            kind="update_dep",
            project="polyglot-app",
            repo_path=str(repo),
            component="github.com/gin-gonic/gin",
            ecosystem="Go",
            source_file="go.mod",
            from_version="1.9.1",
            to_version="1.10.0",
            created_at="2026-12-22T00:00:00Z",
        ),
        repo,
    )
    assert "github.com/gin-gonic/gin v1.10.0" in (repo / "go.mod").read_text(encoding="utf-8")

    ex._apply_dep_bump(
        ExecutionJob(
            id="j-cargo1",
            kind="update_dep",
            project="polyglot-app",
            repo_path=str(repo),
            component="serde",
            ecosystem="Cargo",
            source_file="Cargo.toml",
            from_version="1.0.200",
            to_version="1.0.219",
            created_at="2026-12-22T00:00:00Z",
        ),
        repo,
    )
    ex._apply_dep_bump(
        ExecutionJob(
            id="j-cargo2",
            kind="update_dep",
            project="polyglot-app",
            repo_path=str(repo),
            component="tokio",
            ecosystem="Cargo",
            source_file="Cargo.toml",
            from_version="1.38.0",
            to_version="1.44.0",
            created_at="2026-12-22T00:00:00Z",
        ),
        repo,
    )
    cargo_txt = (repo / "Cargo.toml").read_text(encoding="utf-8")
    assert 'serde = "1.0.219"' in cargo_txt
    assert 'tokio = { version = "1.44.0", features = ["full"] }' in cargo_txt

    ex._apply_dep_bump(
        ExecutionJob(
            id="j-gha",
            kind="update_dep",
            project="polyglot-app",
            repo_path=str(repo),
            component="actions/checkout",
            ecosystem="GitHub Actions",
            source_file=".github/workflows/ci.yml",
            from_version="v4",
            to_version="v5",
            created_at="2026-12-22T00:00:00Z",
        ),
        repo,
    )
    assert "uses: actions/checkout@v5" in (repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    # SHA-pinned Action without resolved SHA refuses blind overwrite cleanly
    sha_job = ExecutionJob(
        id="j-gha-sha",
        kind="update_dep",
        project="polyglot-app",
        repo_path=str(repo),
        component="actions/cache",
        ecosystem="GitHub Actions",
        source_file=".github/workflows/ci.yml",
        from_version="v4.0.2",
        to_version="v4.2.0",
        created_at="2026-12-22T00:00:00Z",
    )
    with pytest.raises(RuntimeError, match="SHA"):
        ex._apply_dep_bump(sha_job, repo)

    # SHA-pinned Action WITH resolved commit SHA updates both SHA and comment cleanly!
    new_sha = "1111111111111111111111111111111111111111"
    ex._apply_dep_bump(sha_job, repo, resolved_gha_sha=new_sha)
    wf_after = (repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert f"uses: actions/cache@{new_sha} # v4.2.0" in wf_after

    # Verify resolve_github_action_commit_sha dereferences annotated tags to commit SHA
    from backend.scanners.deps import resolve_github_action_commit_sha

    annotated_sha = "2222222222222222222222222222222222222222"
    commit_sha = "3333333333333333333333333333333333333333"

    def _gha_sha_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/git/ref/tags/v6"):
            return httpx.Response(
                200,
                json={
                    "object": {
                        "type": "tag",
                        "sha": annotated_sha,
                        "url": f"https://api.github.com/repos/actions/setup-java/git/tags/{annotated_sha}",
                    }
                },
            )
        if url.endswith(f"/git/tags/{annotated_sha}"):
            return httpx.Response(200, json={"object": {"type": "commit", "sha": commit_sha}})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_gha_sha_handler)) as sha_client:
        resolved = await resolve_github_action_commit_sha("actions/setup-java", "v6", client=sha_client)
        assert resolved == commit_sha

    # Contract auto-detection for pure Go and pure Cargo repos
    go_only = tmp_path / "go-only"
    go_only.mkdir()
    (go_only / "go.mod").write_text("module x\n\ngo 1.23\n", encoding="utf-8")
    assert "go test ./..." in (resolve_repo_contract(go_only, "go-only").test_command or "")

    rust_only = tmp_path / "rust-only"
    rust_only.mkdir()
    (rust_only / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8")
    assert "cargo test" in (resolve_repo_contract(rust_only, "rust-only").test_command or "")
