from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from backend.cache import HawkeyeCache
from backend.contract import resolve_repo_contract
from backend.executor import ExecutionJob, UpdateExecutor, extract_github_pr_url
from backend.monitor import HawkeyeMonitor


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@hawkeye.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Hawkeye Test"], cwd=repo, check=True)


def _git_commit_all(repo: Path, msg: str = "init") -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo, check=True, capture_output=True)


def _make_executor(tmp_path: Path) -> UpdateExecutor:
    cache = HawkeyeCache(db_path=tmp_path / "hawkeye.db")
    return UpdateExecutor(
        cache=cache,
        on_broadcast=lambda _t, _d: None,
        on_activity=lambda _k, _m, _p: None,
    )


@pytest.mark.asyncio
async def test_docker_bump_does_not_corrupt_substring_tags(tmp_path: Path):
    """Preventive bug #3a: replacing nginx:1.2 must not corrupt nginx:1.27-alpine."""
    wt = tmp_path / "wt"
    wt.mkdir()
    compose = wt / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  edge:\n"
        "    image: nginx:1.27-alpine\n"
        "  old:\n"
        "    image: nginx:1.2\n",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="job-test-1",
        kind="update_docker",
        project="demo",
        repo_path=str(wt),
        component="nginx",
        source_file="docker-compose.yml",
        from_version="1.2",
        to_version="1.3",
        created_at="2026-12-15T00:00:00Z",
    )
    await ex._apply_docker_bump(job, wt)
    text = compose.read_text(encoding="utf-8")
    assert "image: nginx:1.27-alpine" in text
    assert "image: nginx:1.3" in text


def test_pypi_bump_does_not_corrupt_prefixed_packages_or_longer_versions(tmp_path: Path):
    """Preventive bug #3b: bumping httpx==0.28 must not touch my-httpx==0.28 or httpx==0.28.1."""
    wt = tmp_path / "wt"
    wt.mkdir()
    req = wt / "requirements.txt"
    req.write_text(
        "my-httpx==0.28\n"
        "httpx==0.28.1\n"
        "httpx==0.28\n",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="job-test-2",
        kind="update_dep",
        project="demo",
        repo_path=str(wt),
        component="httpx",
        ecosystem="PyPI",
        source_file="requirements.txt",
        from_version="0.28",
        to_version="0.29",
        created_at="2026-12-15T00:00:00Z",
    )
    ex._apply_dep_bump(job, wt)
    lines = req.read_text(encoding="utf-8").splitlines()
    assert lines == ["my-httpx==0.28", "httpx==0.28.1", "httpx==0.29"]


@pytest.mark.asyncio
async def test_non_versions_env_dockerfile_does_not_receive_unformatted_placeholder_cmd(tmp_path: Path):
    """Preventive bug #2: bumping a Dockerfile in a repo with update-test.sh {service} {tag}
    must NOT run literal '{service}' / '{tag}' when version_source is not versions.env."""
    repo = tmp_path / "stack-mock"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "versions.env").write_text("NGINX_IMAGE_TAG=1.30-alpine\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    (repo / "scripts" / "update-test.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (repo / "audit-arr").mkdir()
    (repo / "audit-arr" / "Dockerfile").write_text("FROM amazoncorretto:21-al2023\n", encoding="utf-8")
    (repo / ".hawkeye.yml").write_text(
        "version: 1\n"
        "test: echo fallback-ok\n"
        "docker_update_test: bash scripts/update-test.sh {service} {tag}\n",
        encoding="utf-8",
    )
    _git_commit_all(repo)

    ex = _make_executor(tmp_path)
    job = ex.enqueue_update_docker(
        project="platform-stack",
        subproject=None,
        repo_path=repo,
        image="amazoncorretto",
        service="audit-arr (base)",
        source_file="audit-arr/Dockerfile",
        version_source="audit-arr/Dockerfile",
        from_tag="21-al2023",
        to_tag="27-al2023",
    )
    await ex._run_job(job)
    assert job.status == "passed"
    assert "{service}" not in (job.command_executed or "")
    assert job.command_executed == "echo fallback-ok"
    await ex.discard_job(job.id)


@pytest.mark.asyncio
async def test_docker_update_test_command_quotes_shell_metacharacters(tmp_path: Path):
    """Preventive bug #1: service/tag placeholders must be shell-quoted against injection."""
    repo = tmp_path / "svc-repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "versions.env").write_text("APP_TAG=1.0.0\n", encoding="utf-8")
    (repo / ".hawkeye.yml").write_text(
        "version: 1\n"
        "test: echo ok\n"
        "docker_update_test: printf '%s|%s' {service} {tag}\n",
        encoding="utf-8",
    )
    _git_commit_all(repo)

    pwned = tmp_path / "pwned.txt"
    ex = _make_executor(tmp_path)
    job = ex.enqueue_update_docker(
        project="demo",
        subproject=None,
        repo_path=repo,
        image="demo/app",
        service="app",
        source_file="docker-compose.yml",
        version_source="versions.env (APP_TAG)",
        from_tag="1.0.0",
        to_tag=f"1.0.1;touch {pwned}",
    )
    await ex._run_job(job)
    assert not pwned.exists(), "Shell injection executed!"
    await ex.discard_job(job.id)


@pytest.mark.asyncio
async def test_discarding_running_job_keeps_discarded_status_and_kills_process_group(tmp_path: Path):
    """Preventive bugs #4 & #9: discarding a running job must kill child process group
    and preserve status='discarded' instead of overwriting it with 'failed'."""
    repo = tmp_path / "slow-repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "app.txt").write_text("v1\n", encoding="utf-8")
    (repo / ".hawkeye.yml").write_text("version: 1\ntest: sleep 30\n", encoding="utf-8")
    _git_commit_all(repo)

    ex = _make_executor(tmp_path)
    job = ex.enqueue_test_only(project="slow", subproject=None, repo_path=repo)
    run_task = asyncio.create_task(ex._run_job(job))

    # Wait until the subprocess is active
    for _ in range(40):
        if ex._active_proc is not None:
            break
        await asyncio.sleep(0.05)
    assert ex._active_proc is not None

    await ex.discard_job(job.id)
    await run_task
    assert job.status == "discarded"


@pytest.mark.asyncio
async def test_sse_subscriber_not_dropped_under_log_burst(tmp_path: Path):
    """Regression test for the web-viewer stuck-UI bug: bursting >200 SSE messages
    must keep the subscriber attached and deliver the final job_updated event."""
    mon = HawkeyeMonitor(projects_root=tmp_path)
    q = mon.subscribe()
    for i in range(250):
        mon._broadcast("job_log", {"job_id": "j1", "line": f"line {i}"})
    mon._broadcast("job_updated", {"id": "j1", "status": "passed"})

    assert q in mon._subscribers
    messages = []
    while not q.empty():
        messages.append(q.get_nowait())
    assert any('"status": "passed"' in m for m in messages)


def test_node_contract_uses_non_root_uid_flag(tmp_path: Path):
    """Regression test for root-owned node_modules bug."""
    (tmp_path / "package.json").write_text('{"scripts": {"test": "vitest run"}}\n', encoding="utf-8")
    contract = resolve_repo_contract(tmp_path, "node-demo")
    assert contract.test_command is not None
    assert '-u "$(id -u):$(id -g)"' in contract.test_command
    assert "npm_config_cache=/tmp/.npm" in contract.test_command


@pytest.mark.asyncio
async def test_stream_command_resets_idle_timeout_on_output_and_cuts_on_true_inactivity(tmp_path: Path):
    """Commands actively printing progress must NOT be killed by total elapsed time,
    while truly silent/hung commands are stopped after idle_timeout."""
    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="job-idle-1",
        kind="test_only",
        project="demo",
        repo_path=str(tmp_path),
        component="idle-test",
        created_at="2026-12-15T00:00:00Z",
    )
    # Emits 5 lines spaced 0.12s apart (~0.6s total) > idle_timeout (0.35s) -> MUST SUCCEED
    rc_active = await ex._stream_command(
        job,
        "for i in 1 2 3 4 5; do echo step-$i; sleep 0.12; done",
        cwd=tmp_path,
        idle_timeout=0.35,
    )
    assert rc_active == 0

    # Silent hang -> MUST cut with exit code 124 after idle_timeout
    rc_hung = await ex._stream_command(
        job,
        "sleep 5",
        cwd=tmp_path,
        idle_timeout=0.25,
    )
    assert rc_hung == 124


def test_extract_github_pr_url_ignores_gh_cli_footer_hints():
    out = (
        "https://github.com/acme-org/web-viewer/pull/42\n"
        "- See `gh event listen --help` for other event types.\n"
    )
    assert extract_github_pr_url(out) == (
        "https://github.com/acme-org/web-viewer/pull/42"
    )


def test_dockerfile_build_commands_maps_compose_service_and_standalone(tmp_path: Path):
    """When a Dockerfile mapped in docker-compose.yml is bumped, verify via compose build --pull."""
    wt = tmp_path / "wt"
    (wt / "worker").mkdir(parents=True)
    (wt / "worker" / "Dockerfile").write_text("FROM python:3.15-slim\n", encoding="utf-8")
    (wt / ".env.example").write_text("SITE_NAME=demo\n", encoding="utf-8")
    (wt / "docker-compose.yml").write_text(
        "services:\n"
        "  worker:\n"
        "    build:\n"
        "      context: .\n"
        "      dockerfile: worker/Dockerfile\n",
        encoding="utf-8",
    )
    cmds = UpdateExecutor._dockerfile_build_commands(wt, ["worker/Dockerfile"])
    assert cmds == ["docker compose --env-file .env.example -f docker-compose.yml build --pull worker"]

    # Standalone Dockerfile without compose mapping
    (wt / "extra").mkdir()
    (wt / "extra" / "Dockerfile").write_text("FROM alpine:3.21\nCOPY extra/app /app\n", encoding="utf-8")
    standalone = UpdateExecutor._dockerfile_build_commands(wt, ["extra/Dockerfile"])
    assert standalone == ["docker build --pull -f extra/Dockerfile ."]


@pytest.mark.asyncio
async def test_prepare_python_env_falls_back_on_update_docker_with_broken_venv(tmp_path: Path, monkeypatch):
    """Regression test: update_docker on a Python repo whose local .venv has a broken shebang
    must build an ephemeral .venv instead of returning empty PATH (causing ruff: command not found)."""
    repo = tmp_path / "py-repo"
    wt = tmp_path / "wt"
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "bin" / "python3").write_text("", encoding="utf-8")
    (repo / ".venv" / "bin" / "pytest").write_text("#!/nonexistent/old/path/python3\n", encoding="utf-8")
    wt.mkdir()
    (wt / "pyproject.toml").write_text("[tool.pytest.ini_options]\ntestpaths = ['tests']\n", encoding="utf-8")
    (wt / "requirements-dev.txt").write_text("pytest\nruff\n", encoding="utf-8")

    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="job-docker-py",
        kind="update_docker",
        project="platform-stack",
        subproject="worker-bridge",
        repo_path=str(repo),
        component="python",
        service="worker (base)",
        source_file="worker-bridge/worker/Dockerfile",
        from_version="3.12-slim",
        to_version="3.15-slim",
        created_at="2026-12-15T00:00:00Z",
    )
    contract = resolve_repo_contract(repo, "worker-bridge")
    contract.python_test_dir = "."

    ran_cmds: list[str] = []

    async def fake_stream(_job, cmd, cwd, env=None, idle_timeout=600):
        ran_cmds.append(cmd)
        return 0

    monkeypatch.setattr(ex, "_stream_command", fake_stream)
    env = await ex._prepare_python_env(job, wt, contract)
    assert "PATH" in env
    assert str(wt / ".venv" / "bin") in env["PATH"]
    assert any("python3 -m venv" in c for c in ran_cmds)
    assert any("requirements-dev.txt" in c for c in ran_cmds)


@pytest.mark.asyncio
async def test_docker_bump_auto_resolves_digest_pinned_image_and_preserves_comments(tmp_path: Path, monkeypatch):
    """Digest-pinned images (@sha256:...) must auto-resolve the new OCI manifest digest;
    if resolution fails, refuse instead of leaving a stale digest. Comments stay untouched."""
    wt = tmp_path / "wt"
    wt.mkdir()
    df_pinned = wt / "Dockerfile.pinned"
    original_content = (
        "# Para actualizar: docker pull amazoncorretto:21-al2023\n"
        "FROM amazoncorretto:21-al2023@sha256:3284a05cb82e9bceb4857f9d70788a6f72681d9070b550ae5f477b5e3dc81a5c\n"
    )
    df_pinned.write_text(original_content, encoding="utf-8")
    ex = _make_executor(tmp_path)
    job_pinned = ExecutionJob(
        id="j-pin",
        kind="update_docker",
        project="platform-stack",
        repo_path=str(tmp_path),
        component="amazoncorretto",
        source_file="Dockerfile.pinned",
        from_version="21-al2023",
        to_version="27-al2023",
        created_at="2026-12-15T00:00:00Z",
    )

    # Case 1: OCI resolution fails -> must refuse cleanly without mutating file
    async def fail_digest(_img: str, _tag: str) -> str | None:
        return None

    monkeypatch.setattr(ex, "_resolve_digest", fail_digest)
    with pytest.raises(RuntimeError, match="digest"):
        await ex._apply_docker_bump(job_pinned, wt)
    assert df_pinned.read_text(encoding="utf-8") == original_content

    # Case 2: OCI resolution succeeds -> rewrites BOTH tag and @sha256:... while preserving comment
    new_dig = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    async def ok_digest(_img: str, _tag: str) -> str | None:
        return new_dig

    monkeypatch.setattr(ex, "_resolve_digest", ok_digest)
    msg = await ex._apply_docker_bump(job_pinned, wt)
    assert "sha256:aaaaaaaaaaaa" in msg
    lines = df_pinned.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# Para actualizar: docker pull amazoncorretto:21-al2023"
    assert lines[1] == f"FROM amazoncorretto:27-al2023@{new_dig}"


@pytest.mark.asyncio
async def test_docker_bump_updates_interpolated_arg_with_tag_suffix(tmp_path: Path):
    """Regression test: ARG NODE_VERSION=22 + FROM node:${NODE_VERSION}-alpine must bump ARG to 26."""
    wt = tmp_path / "wt"
    wt.mkdir()
    df = wt / "Dockerfile"
    df.write_text(
        "ARG NODE_VERSION=22\n"
        "FROM node:${NODE_VERSION}-alpine AS deps\n",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="j-arg-suf",
        kind="update_docker",
        project="support-desk",
        repo_path=str(tmp_path),
        component="node",
        source_file="Dockerfile",
        from_version="22-alpine",
        to_version="26-alpine",
        created_at="2026-12-16T00:00:00Z",
    )
    msg = await ex._apply_docker_bump(job, wt)
    assert "NODE_VERSION=22 -> 26" in msg
    assert "ARG NODE_VERSION=26\n" in df.read_text(encoding="utf-8")


def test_migration_rules_from_hawkeye_yml_and_builtin_pg_rehearsal(tmp_path: Path):
    """Verify .hawkeye.yml migrations: parsing, shell-quoted custom hooks, and built-in pg_dumpall_restore."""
    repo = tmp_path / "mig-repo"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        "version: 1\n"
        "test: echo ok\n"
        "migrations:\n"
        "  - component: dcm4che/dcm4chee-arc-psql\n"
        "    test: bash scripts/upgrade-arc.sh {from} {to}\n"
        "    runbook: docs/actualizacion.md\n"
        "    notes: Migración DDL y LDAP\n",
        encoding="utf-8",
    )
    contract = resolve_repo_contract(repo, "mig-repo")
    assert len(contract.migrations) == 1
    assert contract.migrations[0].runbook == "docs/actualizacion.md"

    # Custom hook formats placeholders with shlex.quote
    arc_job = ExecutionJob(
        id="j-arc",
        kind="update_docker",
        project="platform-stack",
        repo_path=str(repo),
        component="dcm4che/dcm4chee-arc-psql",
        service="arc",
        from_version="5.35.2-secure",
        to_version="5.36.0-secure;rm -rf /",
        created_at="2026-12-16T00:00:00Z",
    )
    arc_cmd = UpdateExecutor._resolve_migration_command(arc_job, contract)
    assert arc_cmd is not None
    assert "scripts/upgrade-arc.sh 5.35.2-secure '5.36.0-secure;rm -rf /'" in arc_cmd

    # Built-in pg_dumpall_restore rehearsal triggers automatically for pgvector major jump
    pg_job = ExecutionJob(
        id="j-pg",
        kind="update_docker",
        project="support-desk",
        repo_path=str(repo),
        component="pgvector/pgvector",
        service="postgres",
        from_version="pg16",
        to_version="pg19",
        created_at="2026-12-16T00:00:00Z",
    )
    pg_cmd = UpdateExecutor._resolve_migration_command(pg_job, contract)
    assert pg_cmd is not None
    assert "pg_dumpall" in pg_cmd
    assert "CREATE EXTENSION IF NOT EXISTS vector" in pg_cmd
    assert "pgvector/pgvector:pg16" in pg_cmd
    assert "pgvector/pgvector:pg19" in pg_cmd
    # Regression: strip bootstrap `CREATE ROLE postgres;` so ON_ERROR_STOP=1 restore succeeds
    assert "CREATE ROLE postgres" in pg_cmd
    assert "pg_isready -h 127.0.0.1" in pg_cmd
    # Regression: PostgreSQL 18+ mount check catches stale /var/lib/postgresql/data before Docker runs
    assert "/var/lib/postgresql/data" in pg_cmd

    pg17_cmd = UpdateExecutor._build_pg_dumpall_restore_command("pgvector/pgvector", "pg16", "pg17", "deploy/compose.yaml")
    assert "docker-library/postgres#1259" not in pg17_cmd

    # Actually execute the fast-fail guard in a temp directory with the legacy mount
    import subprocess

    bad_dir = tmp_path / "pg_bad_mount"
    (bad_dir / "deploy").mkdir(parents=True)
    (bad_dir / "deploy" / "compose.yaml").write_text(
        "services:\n  postgres:\n    volumes:\n      - postgres_data:/var/lib/postgresql/data\n",
        encoding="utf-8",
    )
    bad_cmd = UpdateExecutor._build_pg_dumpall_restore_command(
        "pgvector/pgvector", "pg16", "pg19", "deploy/compose.yaml"
    )
    proc = subprocess.run(bad_cmd, shell=True, cwd=bad_dir, capture_output=True, text=True)
    assert proc.returncode == 1
    assert "docker-library/postgres#1259" in proc.stderr


def test_volume_upgrade_smoke_and_dev_profile_skip(tmp_path: Path):
    """Built-in volume_upgrade_smoke handles non-PG stateful majors (rabbitmq/mysql/mongo)
    safely, and skips both rehearsal and downtime deploy-blocking for dev-only Compose services."""
    from backend.executor import job_touches_downtime_migration

    repo = tmp_path / "broker-repo"
    repo.mkdir()
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  rabbitmq-dev:\n"
        "    image: rabbitmq:3.13-management-alpine\n"
        "    profiles: ['dev']\n"
        "  rabbitmq-prod:\n"
        "    image: rabbitmq:3.13-management-alpine\n"
        "  mysql-prod:\n"
        "    image: mysql:8.0\n",
        encoding="utf-8",
    )
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: broker-repo\n"
        "verify:\n"
        "  fast: echo ok\n"
        "migrations:\n"
        "  - component: rabbitmq\n"
        "    trigger: major\n"
        "    requires_downtime: true\n",
        encoding="utf-8",
    )
    contract = resolve_repo_contract(repo, "broker-repo")

    # 1. Production rabbitmq major jump gets built-in volume_upgrade_smoke even without strategy in YAML
    prod_job = ExecutionJob(
        id="j-rmq-prod",
        kind="update_docker",
        project="broker-repo",
        repo_path=str(repo),
        component="rabbitmq",
        service="rabbitmq-prod",
        source_file="docker-compose.yml",
        from_version="3.13-management-alpine",
        to_version="4.4-management-alpine;id",
        created_at="2026-12-22T00:00:00Z",
    )
    prod_cmd = UpdateExecutor._resolve_migration_command(prod_job, contract, repo_root=repo)
    assert prod_cmd is not None
    assert "volume_upgrade_smoke" in prod_cmd
    assert "rabbitmq-diagnostics -q ping" in prod_cmd
    assert "docker volume create" in prod_cmd
    assert "trap cleanup EXIT" in prod_cmd
    # Shell injection protection: malicious tag must stay safely single-quoted
    assert "'rabbitmq:4.4-management-alpine;id'" in prod_cmd
    # Production job still blocks automatic deploy due to requires_downtime: true
    assert job_touches_downtime_migration(prod_job, contract) is not None

    # 2. Dev-only rabbitmq service skips BOTH migration rehearsal and downtime deploy block
    dev_job = ExecutionJob(
        id="j-rmq-dev",
        kind="update_docker",
        project="broker-repo",
        repo_path=str(repo),
        component="rabbitmq",
        service="rabbitmq-dev",
        source_file="docker-compose.yml",
        from_version="3.13-management-alpine",
        to_version="4.4-management-alpine",
        created_at="2026-12-22T00:00:00Z",
    )
    assert UpdateExecutor._resolve_migration_command(dev_job, contract, repo_root=repo) is None
    assert job_touches_downtime_migration(dev_job, contract) is None

    # 3. MySQL major jump without any .hawkeye.yml migration entry gets built-in volume_upgrade_smoke
    mysql_job = ExecutionJob(
        id="j-mysql",
        kind="update_docker",
        project="broker-repo",
        repo_path=str(repo),
        component="mysql",
        service="mysql-prod",
        source_file="docker-compose.yml",
        from_version="8.0",
        to_version="9.1",
        created_at="2026-12-22T00:00:00Z",
    )
    mysql_cmd = UpdateExecutor._resolve_migration_command(mysql_job, contract, repo_root=repo)
    assert mysql_cmd is not None
    assert "mysqladmin ping" in mysql_cmd
    assert "/var/lib/mysql" in mysql_cmd


@pytest.mark.asyncio
async def test_apply_docker_bump_updates_env_example_and_compose_default(tmp_path: Path):
    """Regression: version_source='.env.example (VAR)' must update .env.example AND ${VAR:-old} default."""
    wt = tmp_path / "wt"
    (wt / "deploy").mkdir(parents=True)
    (wt / ".env.example").write_text("FOO=bar\nCHATWOOT_VERSION=v4.20.3\n", encoding="utf-8")
    (wt / "deploy" / "compose.yaml").write_text(
        "services:\n  chatwoot:\n    image: chatwoot/chatwoot:${CHATWOOT_VERSION:-v4.20.3}\n",
        encoding="utf-8",
    )
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    ex = UpdateExecutor(cache, lambda *_: None, lambda *_: None)
    job = ExecutionJob(
        id="j-cw",
        kind="update_docker",
        project="support-desk",
        repo_path=str(wt),
        component="chatwoot/chatwoot",
        source_file="deploy/compose.yaml",
        version_source=".env.example (CHATWOOT_VERSION)",
        from_version="v4.20.3",
        to_version="v4.21.0",
        created_at="2026-12-18T00:00:00Z",
    )
    msg = await ex._apply_docker_bump(job, wt)
    assert ".env.example" in msg
    assert "CHATWOOT_VERSION=v4.21.0" in (wt / ".env.example").read_text(encoding="utf-8")
    assert "${CHATWOOT_VERSION:-v4.21.0}" in (wt / "deploy" / "compose.yaml").read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_verify_relock_command_updates_lockfile_before_diff_and_tests(
    tmp_path: Path, monkeypatch
):
    """verify.relock_command must run after PyPI bump so regenerated locks enter git diff and pass tests."""
    import subprocess

    from backend import executor as ex_mod

    repo = tmp_path / "relock-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)

    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["python-multipart==0.0.36"]\n',
        encoding="utf-8",
    )
    (repo / "requirements.lock").write_text("python-multipart==0.0.36\n", encoding="utf-8")
    (repo / "relock.sh").write_text(
        '#!/usr/bin/env bash\nset -e\ngrep -o "python-multipart==[0-9.]*" pyproject.toml > requirements.lock\n',
        encoding="utf-8",
    )
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "verify:\n"
        "  relock_command: bash relock.sh\n"
        "  unit: grep -qx 'python-multipart==0.0.37' requirements.lock\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    monkeypatch.setattr(ex_mod, "WORKTREE_BASE", tmp_path / "wts")
    ex = _make_executor(tmp_path)

    async def noop_env(_job, _wt, _contract):
        return {}

    monkeypatch.setattr(ex, "_prepare_python_env", noop_env)

    job = ex.enqueue_update_dep(
        project="relock-repo",
        subproject=None,
        repo_path=repo,
        package="python-multipart",
        ecosystem="PyPI",
        manifest_file="pyproject.toml",
        from_version="0.0.36",
        to_version="0.0.37",
    )
    await ex._run_job(job)

    assert job.status == "passed", f"logs={job.logs} err={job.error}"
    assert "requirements.lock" in job.diff
    assert "+python-multipart==0.0.37" in job.diff
    # Clean up temp worktree created by the test
    await ex._cleanup_worktree(job, delete_branch=True)


@pytest.mark.asyncio
async def test_npm_update_runs_build_script_when_present(tmp_path: Path, monkeypatch):
    """Node verification must append `npm run build` alongside `typecheck` and `npm test` when present."""
    import json as _json
    import subprocess

    from backend import executor as ex_mod

    repo = tmp_path / "node-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "package.json").write_text(
        _json.dumps(
            {
                "name": "demo-spa",
                "scripts": {"typecheck": "tsc --noEmit", "build": "vite build", "test": "vitest run"},
                "dependencies": {"lucide-react": "^0.500.0"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / ".hawkeye.yml").write_text(
        "version: 2\nverify:\n  unit: npm test\n  node_dirs:\n    - .\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    monkeypatch.setattr(ex_mod, "WORKTREE_BASE", tmp_path / "wts")
    ex = _make_executor(tmp_path)
    captured_cmds: list[str] = []

    async def fake_stream(_job, cmd, **_kwargs):
        captured_cmds.append(cmd)
        return 0

    monkeypatch.setattr(ex, "_stream_command", fake_stream)
    job = ex.enqueue_update_dep(
        project="node-repo",
        subproject=None,
        repo_path=repo,
        package="lucide-react",
        ecosystem="npm",
        manifest_file="package.json",
        from_version="0.500.0",
        to_version="0.501.0",
    )
    await ex._run_job(job)
    assert job.status == "passed", f"err={job.error}"
    assert any("npm run typecheck && npm run build && npm test" in c for c in captured_cmds)
    await ex._cleanup_worktree(job, delete_branch=True)


def test_dockerfile_build_context_ignores_destination_and_comments(tmp_path: Path):
    """Regression: `visor/Dockerfile` copying into `/.../pacientes/visor/...` must build with context `visor`, not `.`."""
    visor = tmp_path / "visor"
    visor.mkdir()
    (visor / "Dockerfile").write_text(
        "# Build visor/ image\n"
        "FROM nginxinc/nginx-unprivileged:1.31-alpine\n"
        "COPY --from=build /src/visor/dist /usr/share/nginx/html/pacientes/visor\n"
        "COPY --chown=101:101 app-config.js /usr/share/nginx/html/pacientes/visor/app-config.js\n",
        encoding="utf-8",
    )
    servidor = tmp_path / "servidor"
    servidor.mkdir()
    (servidor / "Dockerfile").write_text(
        "FROM python:3.15-slim\n"
        "COPY servidor/requirements.runtime.lock /tmp/\n",
        encoding="utf-8",
    )

    cmds = UpdateExecutor._dockerfile_build_commands(tmp_path, ["visor/Dockerfile", "servidor/Dockerfile"])
    assert cmds[0] == "docker build --pull -f visor/Dockerfile visor"
    assert cmds[1] == "docker build --pull -f servidor/Dockerfile ."

    # Compose build must pass --env-file versions.env alongside .env.example when present
    comp_repo = tmp_path / "stack"
    (comp_repo / "audit-arr").mkdir(parents=True)
    (comp_repo / ".env.example").write_text("TZ=UTC\n", encoding="utf-8")
    (comp_repo / "versions.env").write_text("DCM4CHE_TOOLS_VERSION=5.35.1\n", encoding="utf-8")
    (comp_repo / "docker-compose.yml").write_text(
        "services:\n  audit-arr:\n    build:\n      context: ./audit-arr\n",
        encoding="utf-8",
    )
    (comp_repo / "audit-arr" / "Dockerfile").write_text("FROM amazoncorretto:25-al2023\n", encoding="utf-8")
    comp_cmds = UpdateExecutor._dockerfile_build_commands(comp_repo, ["audit-arr/Dockerfile"])
    assert comp_cmds == [
        "docker compose --env-file .env.example --env-file versions.env -f docker-compose.yml build --pull audit-arr"
    ]




