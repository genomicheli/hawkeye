from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.cache import HawkeyeCache
from backend.doctor import run_environment_doctor
from backend.executor import UpdateExecutor
from backend.monitor import HawkeyeMonitor
from backend.scanners.discovery import (
    discover_projects_from_workspaces,
    infer_internal_prefixes_from_remotes,
    parse_git_remote_url,
)
from backend.scanners.docker import parse_project_docker_images
from backend.settings import HawkeyeSettings, WorkspaceEntry


def _init_git_repo(path: Path, remote_url: str | None = None) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=path, check=True)
    if remote_url:
        subprocess.run(["git", "remote", "add", "origin", remote_url], cwd=path, check=True)


def test_parse_git_remote_and_infer_internal_registry_prefixes():
    assert parse_git_remote_url("git@github.com:Acme-Corp/billing-api.git") == ("github", "acme-corp")
    assert parse_git_remote_url("https://github.com/JaneDoe/web-app") == ("github", "janedoe")
    assert parse_git_remote_url("git@gitlab.com:my-team/service.git") == ("gitlab", "my-team")
    assert parse_git_remote_url(None) == ("local", None)

    prefixes = infer_internal_prefixes_from_remotes(
        [("github", "acme-corp"), ("gitlab", "my-team"), ("local", None)]
    )
    assert prefixes == ("ghcr.io/acme-corp/", "registry.gitlab.com/my-team/")


def test_multi_workspace_discovery_and_dynamic_internal_images(tmp_path: Path):
    """Discover both directory-of-repos and standalone repos, disambiguate names,
    respect ignored_projects, and auto-detect internal GHCR images from git remotes."""
    ws_dir = tmp_path / "workspace-a"
    repo_a = ws_dir / "api"
    _init_git_repo(repo_a, "https://github.com/ExternalOrg/api.git")
    (repo_a / "docker-compose.yml").write_text(
        "services:\n"
        "  app:\n"
        "    image: ghcr.io/externalorg/api:1.2.3\n"
        "  proxy:\n"
        "    image: nginx:1.27-alpine\n",
        encoding="utf-8",
    )

    repo_ignored = ws_dir / "scratch-pad"
    _init_git_repo(repo_ignored)

    # Standalone repo in another folder with colliding directory name 'api'
    standalone_parent = tmp_path / "client-b"
    standalone_repo = standalone_parent / "api"
    _init_git_repo(standalone_repo, "git@gitlab.com:client-b/api.git")

    discovered = discover_projects_from_workspaces(
        [
            WorkspaceEntry(path=str(ws_dir), mode="directory"),
            WorkspaceEntry(path=str(standalone_repo), mode="auto"),
        ],
        ignored_projects={"scratch-pad"},
    )
    by_path = {p.path.resolve(): p for p in discovered}
    assert len(discovered) == 2
    assert repo_ignored.resolve() not in by_path

    proj_a = by_path[repo_a.resolve()]
    proj_b = by_path[standalone_repo.resolve()]
    assert proj_a.name == "api"
    assert proj_b.name == "api (client-b)"
    assert proj_a.git_host == "github"
    assert proj_b.git_host == "gitlab"

    imgs = {i.service: i for i in parse_project_docker_images(proj_a)}
    assert imgs["app"].status == "internal"
    assert imgs["app"].risk == "INTERNA"
    assert imgs["proxy"].status != "internal"


def test_generic_auto_seed_and_compose_build_service_resolution(tmp_path: Path):
    """Auto-seeding must copy any missing bind-mounted file backed by `.example`,
    and Dockerfile base-image service resolution must work generically via Compose `build:`."""
    wt = tmp_path / "wt"
    (wt / "config").mkdir(parents=True)
    (wt / "worker").mkdir(parents=True)
    (wt / "config" / "creds.ini.example").write_text("user=demo\n", encoding="utf-8")
    (wt / "worker" / "Dockerfile").write_text("ARG BASE_TAG=3.12\nFROM python:${BASE_TAG}-slim\n", encoding="utf-8")
    (wt / "docker-compose.yml").write_text(
        "services:\n"
        "  my-worker:\n"
        "    build:\n"
        "      context: ./worker\n"
        "      args:\n"
        "        BASE_TAG: ${WORKER_BASE_TAG}\n"
        "    volumes:\n"
        "      - ./config/creds.ini:/etc/app/creds.ini:ro\n",
        encoding="utf-8",
    )

    seeded = UpdateExecutor._auto_seed_example_mounts(wt)
    assert seeded == [("config/creds.ini.example", "config/creds.ini")]
    assert (wt / "config" / "creds.ini").read_text(encoding="utf-8") == "user=demo\n"

    svc = UpdateExecutor._resolve_compose_build_service(
        wt, "worker/Dockerfile", "versions.env (WORKER_BASE_TAG)"
    )
    assert svc == "my-worker"


@pytest.mark.asyncio
async def test_settings_persistence_workspaces_and_doctor(tmp_path: Path):
    """Settings and workspaces persist across HawkeyeMonitor instances, and Doctor inspects worktrees."""
    db_path = tmp_path / "hawkeye.db"
    ws1 = tmp_path / "ws1"
    ws2 = tmp_path / "standalone"
    ws1.mkdir()
    _init_git_repo(ws2)

    cache1 = HawkeyeCache(db_path=db_path)
    mon1 = HawkeyeMonitor(cache=cache1)
    mon1.update_settings(
        HawkeyeSettings(
            workspaces=[WorkspaceEntry(path=str(ws1), mode="directory")],
            ignored_projects=["skip-me"],
            internal_image_prefixes=["registry.corp.internal/"],
            scan_interval_seconds=600,
            default_merge_method="squash",
        )
    )
    mon1.add_workspace(str(ws2), mode="auto")

    # Reload a fresh monitor from the same SQLite DB
    cache2 = HawkeyeCache(db_path=db_path)
    mon2 = HawkeyeMonitor(cache=cache2)
    assert len(mon2.settings.workspaces) == 2
    assert mon2.settings.default_merge_method == "squash"
    assert mon2.settings.internal_image_prefixes == ["registry.corp.internal/"]
    assert mon2.settings.ignored_projects == ["skip-me"]

    # Doctor detects orphan worktrees cleanly
    wt_base = tmp_path / "wt_base"
    (wt_base / "job-stale-0001").mkdir(parents=True)
    (wt_base / "job-active-0002").mkdir(parents=True)
    doc = await run_environment_doctor(
        settings=mon2.settings,
        discovered_count=1,
        worktree_base=wt_base,
        active_job_ids={"job-active-0002"},
    )
    assert doc["ready"] is True
    assert doc["orphan_worktrees"] == ["job-stale-0001"]

    mon2.remove_workspace(str(ws2))
    assert len(mon2.settings.workspaces) == 1


def test_no_hardcoded_personal_org_or_user_in_source():
    """Ensure Hawkeye source code remains completely agnostic of personal usernames/orgs."""
    root = Path(__file__).resolve().parent.parent
    forbidden = ("genomicheli", "acme-org")
    for folder in ("backend", "frontend"):
        for path in (root / folder).rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".js", ".html", ".css"}:
                continue
            txt = path.read_text(encoding="utf-8", errors="ignore").lower()
            for token in forbidden:
                assert token not in txt, f"Found hardcoded personal token '{token}' in {path}"


def test_pick_candidate_versions_preserves_same_major_and_minor():
    """Upgrade target picker must keep latest overall, highest same-major, and highest patch."""
    from backend.scanners.deps import pick_candidate_versions

    all_vers = [
        "1.9.0",
        "2.1.0",
        "2.1.1",
        "2.1.4",
        "2.2.0",
        "2.9.3",
        "3.0.0-rc1",
        "3.0.0",
        "3.1.0",
        "4.0.0",
        "4.0.1",
    ]
    cands, _ = pick_candidate_versions("2.1.0", all_vers, limit=6)
    assert cands[0] == "4.0.1"
    assert "3.1.0" in cands  # intermediate major
    assert "2.9.3" in cands  # highest same-major
    assert "2.1.4" in cands  # highest same-minor (patch)
    assert "3.0.0-rc1" not in cands
    assert "1.9.0" not in cands


def test_policy_cooldown_days_filters_recent_releases_without_hiding_cves(tmp_path: Path):
    """policy.cooldown_days (and global default_cooldown_days) must hold back immature
    releases for both deps and Docker, falling back to mature ones while keeping CVEs visible."""
    from datetime import UTC, datetime, timedelta

    from backend.models import DependencyItem, DockerImageItem, ProjectReport, VulnerabilityRef
    from backend.monitor import is_release_in_cooldown

    now = datetime.now(UTC)
    fresh_iso = (now - timedelta(hours=12)).isoformat()
    mature_iso = (now - timedelta(days=14)).isoformat()

    assert is_release_in_cooldown(fresh_iso, 7, now=now) is True
    assert is_release_in_cooldown(mature_iso, 7, now=now) is False
    assert is_release_in_cooldown(None, 7, now=now) is False

    repo = tmp_path / "cool-repo"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: cool-repo\n"
        "policy:\n"
        "  cooldown_days: 7\n"
        "verify:\n"
        "  fast: echo ok\n",
        encoding="utf-8",
    )

    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    mon = HawkeyeMonitor(projects_root=tmp_path, cache=cache)

    cve = VulnerabilityRef(
        id="CVE-2026-9999",
        severity="HIGH",
        affected_component="requests",
        component_type="dependency",
    )
    dep = DependencyItem(
        name="requests",
        ecosystem="PyPI",
        current_version="2.31.0",
        spec_raw="==2.31.0",
        latest_version="2.33.0",
        newer_versions=["2.33.0", "2.32.5"],
        version_published_at={"2.33.0": fresh_iso, "2.32.5": mature_iso},
        status="outdated",
        risk="MEDIO",
        manifest_file="requirements.txt",
        vulnerabilities=[cve],
    )
    img = DockerImageItem(
        service="web",
        image="nginx",
        registry="docker.io",
        namespace="library",
        repository="nginx",
        current_tag="1.27-alpine",
        latest_tag="1.29-alpine",
        newer_tags=["1.29-alpine"],
        tag_published_at={"1.29-alpine": fresh_iso},
        status="outdated",
        risk="MEDIO",
        source_file="docker-compose.yml",
    )
    report = ProjectReport(
        name="cool-repo",
        path=str(repo),
        dependencies=[dep],
        docker_images=[img],
        vulnerabilities=[cve],
        vuln_count=1,
    )

    mon._apply_pins_to_report(report)

    # Dep falls back from fresh 2.33.0 to mature 2.32.5, keeping its CVE intact
    assert dep.latest_version == "2.32.5"
    assert dep.cooldown_skipped_version == "2.33.0"
    assert dep.cooldown_days_applied == 7
    assert dep.status == "outdated"
    assert len(dep.vulnerabilities) == 1

    # Docker had only fresh 1.29-alpine -> waits in cooldown, stays up_to_date until mature
    assert img.status == "up_to_date"
    assert img.latest_tag == "1.27-alpine"
    assert img.cooldown_skipped_tag == "1.29-alpine"
    assert img.cooldown_days_applied == 7
