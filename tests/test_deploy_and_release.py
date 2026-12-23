"""TDD tests for safe manual deploy/release workflows driven by .hawkeye.yml v2."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from backend.cache import HawkeyeCache
from backend.contract import (
    DeployConfig,
    MigrationRule,
    PostDeployCheck,
    ReleaseConfig,
    RepoContract,
)
from backend.executor import (
    ExecutionJob,
    UpdateExecutor,
    build_deploy_plan,
    check_post_deploy_urls,
    job_touches_downtime_migration,
)


def _make_contract(
    tmp_path: Path,
    *,
    deploy: DeployConfig,
    migrations: list[MigrationRule] | None = None,
    release: ReleaseConfig | None = None,
) -> RepoContract:
    return RepoContract(
        repo_name="demo-app",
        repo_path=str(tmp_path),
        source=".hawkeye.yml",
        schema_version=2,
        has_git=True,
        deploy=deploy,
        migrations=migrations or [],
        release=release or ReleaseConfig(),
    )


def _make_executor(tmp_path: Path) -> UpdateExecutor:
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    return UpdateExecutor(
        cache=cache,
        on_broadcast=lambda _ev, _data: None,
        on_activity=lambda _kind, _msg, _proj: None,
    )


# ── build_deploy_plan ─────────────────────────────────────────────────────────


def test_build_deploy_plan_rejects_manual_and_none(tmp_path: Path):
    for method in ("none", "manual"):
        c = _make_contract(tmp_path, deploy=DeployConfig(target="local", method=method))
        with pytest.raises(ValueError, match="no tiene despliegue automatizable"):
            build_deploy_plan(c)


def test_build_deploy_plan_ssh_compose_full_and_dry_run(tmp_path: Path):
    c = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_compose",
            remote_dir="/home/ubuntu/mirth",
            compose_files=["docker-compose.yml"],
            env_file=".env",
            compose_profiles=["prod"],
            pre_backup="make backup",
            post_command="echo ok",
            min_free_gb=5,
        ),
    )
    steps = build_deploy_plan(c, dry_run=False)
    joined = "\n".join(cmd for _, cmd in steps)
    assert "ssh -o BatchMode=yes -o ConnectTimeout=5 prod-srv-01" in joined
    assert "-lt 5" in joined
    assert "git status --porcelain" in joined
    assert "make backup" in joined
    assert "git pull --ff-only" in joined
    assert "--profile prod" in joined
    assert "up -d --wait --wait-timeout 300" in joined
    assert "echo ok" in joined

    dry_steps = build_deploy_plan(c, dry_run=True)
    dry_joined = "\n".join(cmd for _, cmd in dry_steps)
    assert "make backup" not in dry_joined
    assert "up -d --wait" not in dry_joined
    assert "echo ok" not in dry_joined
    assert "compose config OK" in dry_joined


def test_build_deploy_plan_ssh_docker_load_with_rsync(tmp_path: Path):
    c = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-app-02",
            method="ssh_docker_load",
            remote_dir="/opt/support-desk",
            sync="rsync",
            sync_paths=["deploy", "scripts"],
            compose_files=["deploy/compose.yaml", "deploy/compose.prod.yaml"],
            env_file=".env",
            compose_profiles=["edge"],
            image="ghcr.io/acme-org/helpdesk-portal",
            env_image_var="PORTAL_IMAGE",
            pre_backup="ENV=prod ./scripts/backup.sh /opt/support-desk/backups",
        ),
    )
    with pytest.raises(ValueError, match="requiere especificar un tag"):
        build_deploy_plan(c)

    steps = build_deploy_plan(c, tag="v0.7.0", dry_run=False)
    joined = "\n".join(cmd for _, cmd in steps)
    assert "docker login ghcr.io" in joined
    assert "ghcr.io/acme-org/helpdesk-portal:v0.7.0" in joined
    assert "gunzip | docker load" in joined
    assert "PORTAL_IMAGE=ghcr.io/acme-org/helpdesk-portal:v0.7.0" in joined
    assert "git archive HEAD deploy scripts" in joined
    assert "rsync -a --delete" in joined


def test_build_deploy_plan_rejects_shell_injection_in_tag_host_and_var(tmp_path: Path):
    c_rel = _make_contract(
        tmp_path,
        deploy=DeployConfig(target="desktop-clients", method="github_release"),
    )
    with pytest.raises(ValueError, match="Tag inválido"):
        build_deploy_plan(c_rel, tag="v1.0; rm -rf /")

    c_host = _make_contract(
        tmp_path,
        deploy=DeployConfig(target="prod-srv-01;whoami", method="ssh_compose", remote_dir="/srv"),
    )
    with pytest.raises(ValueError, match="Target SSH inválido"):
        build_deploy_plan(c_host)

    c_var = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-app-02",
            method="ssh_docker_load",
            remote_dir="/srv",
            image="ghcr.io/org/app",
            env_file=".env",
            env_image_var="BAD;VAR",
        ),
    )
    with pytest.raises(ValueError, match="env_image_var inválido"):
        build_deploy_plan(c_var, tag="v1.0.0")


# ── Migration downtime guard ──────────────────────────────────────────────────


def test_job_touches_downtime_migration_blocks_major_and_allows_safe(tmp_path: Path):
    c = _make_contract(
        tmp_path,
        deploy=DeployConfig(target="prod-app-02", method="ssh_compose", remote_dir="/srv"),
        migrations=[
            MigrationRule(
                component="pgvector/pgvector",
                trigger="major",
                requires_downtime=True,
                runbook="docs/runbook.md",
            )
        ],
    )
    j_pg_major = ExecutionJob(
        id="j1",
        kind="update_docker",
        project="demo",
        repo_path=str(tmp_path),
        component="pgvector/pgvector",
        from_version="pg16",
        to_version="pg19",
        created_at="2026-12-18T00:00:00Z",
    )
    reason = job_touches_downtime_migration(j_pg_major, c)
    assert reason is not None and "docs/runbook.md" in reason

    j_nginx = ExecutionJob(
        id="j2",
        kind="update_docker",
        project="demo",
        repo_path=str(tmp_path),
        component="nginx",
        from_version="1.27-alpine",
        to_version="1.31-alpine",
        created_at="2026-12-18T00:00:00Z",
    )
    assert job_touches_downtime_migration(j_nginx, c) is None

    j_batch = ExecutionJob(
        id="j3",
        kind="update_batch",
        project="demo",
        repo_path=str(tmp_path),
        component="Lote (2)",
        batch_items=[
            {"kind": "update_docker", "component": "nginx", "from_version": "1.27", "to_version": "1.31"},
            {"kind": "update_docker", "component": "pgvector/pgvector", "from_version": "pg16", "to_version": "pg19"},
        ],
        created_at="2026-12-18T00:00:00Z",
    )
    assert job_touches_downtime_migration(j_batch, c) is not None


# ── enqueue_deploy & enqueue_release guards ───────────────────────────────────


def test_enqueue_deploy_requires_exact_confirmation_and_merged_source(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        """version: 2
name: demo
migrations:
  - component: pgvector/pgvector
    trigger: major
    requires_downtime: true
deploy:
  target: prod-srv-01
  method: ssh_compose
  remote_dir: /home/ubuntu/demo
""",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)

    # Wrong confirmation target rejected
    with pytest.raises(ValueError, match="Confirmación inválida"):
        ex.enqueue_deploy(project="demo", subproject=None, repo_path=repo, confirm_target="wrong")

    # Dry-run allowed without typing target
    dry = ex.enqueue_deploy(
        project="demo", subproject=None, repo_path=repo, confirm_target="", dry_run=True
    )
    assert dry.kind == "deploy" and dry.dry_run is True

    # Non-merged source job rejected
    open_job = ExecutionJob(
        id="j-open",
        kind="update_docker",
        project="demo",
        repo_path=str(repo),
        component="nginx",
        from_version="1.27",
        to_version="1.31",
        status="pr_opened",
        created_at="2026-12-18T00:00:00Z",
    )
    ex.jobs[open_job.id] = open_job
    with pytest.raises(RuntimeError, match="PR ya mergeado"):
        ex.enqueue_deploy(
            project="demo", subproject=None, repo_path=repo, confirm_target="prod-srv-01", source_job_id="j-open"
        )

    # Merged job touching downtime migration blocked unless force=True
    mig_job = ExecutionJob(
        id="j-mig",
        kind="update_docker",
        project="demo",
        repo_path=str(repo),
        component="pgvector/pgvector",
        from_version="pg16",
        to_version="pg19",
        status="merged",
        created_at="2026-12-18T00:00:00Z",
    )
    ex.jobs[mig_job.id] = mig_job
    with pytest.raises(RuntimeError, match="migración con downtime"):
        ex.enqueue_deploy(
            project="demo", subproject=None, repo_path=repo, confirm_target="prod-srv-01", source_job_id="j-mig"
        )

    # Safe merged job reuses the SAME thread (single-thread traceability, no duplicate deploy job)
    ok_job = ExecutionJob(
        id="j-ok",
        kind="update_docker",
        project="demo",
        repo_path=str(repo),
        component="nginx",
        from_version="1.27",
        to_version="1.31",
        status="merged",
        commit_hash="abc1234",
        pr_url="https://github.com/example/demo/pull/7",
        created_at="2026-12-18T00:00:00Z",
    )
    ex.jobs[ok_job.id] = ok_job
    jobs_before = len(ex.jobs)
    dep_job = ex.enqueue_deploy(
        project="demo", subproject=None, repo_path=repo, confirm_target="prod-srv-01", source_job_id="j-ok"
    )
    assert dep_job.id == "j-ok"
    assert dep_job.kind == "update_docker"
    assert dep_job.status == "deploy_queued"
    assert dep_job.deploy_target == "prod-srv-01"
    assert dep_job.pr_url == "https://github.com/example/demo/pull/7"
    assert len(ex.jobs) == jobs_before

    # enqueue_release rejects mismatched confirm_tag
    with pytest.raises(ValueError, match="Confirmación inválida"):
        ex.enqueue_release(
            project="demo", subproject=None, repo_path=repo, tag="v0.8.0", confirm_tag="v0.7.0"
        )


@pytest.mark.asyncio
async def test_unified_single_thread_dry_run_fail_retry_and_deployed(tmp_path: Path):
    """Commit -> PR -> merge -> dry-run -> failed deploy -> retry -> deployed must all stay in 1 job."""
    repo = tmp_path / "repo"
    repo.mkdir()
    flag = tmp_path / "should_succeed"
    (repo / ".hawkeye.yml").write_text(
        f"""version: 2
name: demo
deploy:
  target: local
  method: manual
  command: 'test -f {flag}'
""",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    src = ExecutionJob(
        id="j-uni",
        kind="update_batch",
        project="demo",
        repo_path=str(repo),
        component="Lote (2): nginx, python",
        status="merged",
        commit_hash="deadbee",
        pr_url="https://github.com/example/demo/pull/42",
        logs=["[hawkeye] PR #42 mergeado."],
        created_at="2026-12-22T00:00:00Z",
    )
    ex.jobs[src.id] = src

    # 1. Dry-run inside the same thread -> returns to merged with deploy_dry_run_passed=True
    j1 = ex.enqueue_deploy(
        project="demo", subproject=None, repo_path=repo, confirm_target="", dry_run=True, source_job_id="j-uni"
    )
    assert j1.id == "j-uni" and len(ex.jobs) == 1
    await ex._run_job(j1)
    assert j1.status == "merged"
    assert j1.deploy_dry_run_passed is True

    # 2. Real deploy fails -> status='deploy_failed', still same thread with PR & commit intact
    j2 = ex.enqueue_deploy(
        project="demo", subproject=None, repo_path=repo, confirm_target="local", dry_run=False, source_job_id="j-uni"
    )
    assert j2.id == "j-uni" and len(ex.jobs) == 1
    await ex._run_job(j2)
    assert j2.status == "deploy_failed"
    assert j2.pr_url == "https://github.com/example/demo/pull/42"
    assert j2.commit_hash == "deadbee"

    # 3. Retry real deploy via the actual FIFO _worker_loop() (regression: worker must pick up status='deploying')
    flag.write_text("ok", encoding="utf-8")
    ex.start()
    try:
        j3 = ex.enqueue_deploy(
            project="demo", subproject=None, repo_path=repo, confirm_target="local", dry_run=False, source_job_id="j-uni"
        )
        assert j3.id == "j-uni" and len(ex.jobs) == 1
        await ex._queue.join()
    finally:
        await ex.stop()
    assert j3.status == "deployed"
    assert j3.deployed_at is not None
    assert j3.pr_url == "https://github.com/example/demo/pull/42"
    assert any("PR #42 mergeado" in line for line in j3.logs)
    assert any("DESPLIEGUE EXITOSO" in line for line in j3.logs)


def test_consolidate_legacy_deploy_jobs_merges_history_idempotently(tmp_path: Path):
    """Startup consolidation must fold legacy split deploy rows into their parent PR thread
    with the latest status (`deployed`) and delete duplicate child rows idempotently."""
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    parent = ExecutionJob(
        id="j-parent",
        kind="update_batch",
        project="demo",
        subproject="app",
        repo_path=str(tmp_path),
        component="Lote (2)",
        status="merged",
        commit_hash="1234abc",
        pr_url="https://github.com/example/app/pull/5",
        logs=["[hawkeye] PR #5 mergeado."],
        created_at="2026-12-22T08:00:00+00:00",
    )
    child_fail = ExecutionJob(
        id="j-dep-fail",
        kind="deploy",
        project="demo",
        subproject="app",
        repo_path=str(tmp_path),
        component="Deploy → prod",
        source_job_id="j-parent",
        deploy_target="prod",
        deploy_tag="v1.0.1",
        status="failed",
        error="SSH timeout",
        logs=["[hawkeye-deploy] timeout"],
        created_at="2026-12-22T08:05:00+00:00",
        finished_at="2026-12-22T08:05:10+00:00",
    )
    child_ok = ExecutionJob(
        id="j-dep-ok",
        kind="deploy",
        project="demo",
        subproject="app",
        repo_path=str(tmp_path),
        component="Deploy → prod",
        source_job_id="j-parent",
        deploy_target="prod",
        deploy_tag="v1.0.1",
        status="passed",
        logs=["[hawkeye-deploy] DESPLIEGUE EXITOSO en prod."],
        created_at="2026-12-22T08:10:00+00:00",
        finished_at="2026-12-22T08:11:00+00:00",
    )
    standalone_ok = ExecutionJob(
        id="j-standalone",
        kind="deploy",
        project="other",
        repo_path=str(tmp_path),
        component="Deploy → prod",
        deploy_target="prod",
        status="passed",
        created_at="2026-12-22T09:00:00+00:00",
        finished_at="2026-12-22T09:01:00+00:00",
    )
    for idx, j in enumerate((parent, child_fail, child_ok, standalone_ok), start=1):
        cache.save_job(j.id, j.model_dump(), created_ts=1700000000.0 + idx * 60)

    ex = UpdateExecutor(
        cache=cache,
        on_broadcast=lambda _ev, _data: None,
        on_activity=lambda _kind, _msg, _proj: None,
    )
    assert set(ex.jobs.keys()) == {"j-parent", "j-standalone"}
    assert ex.jobs["j-parent"].status == "deployed"
    assert ex.jobs["j-parent"].deploy_tag == "v1.0.1"
    assert ex.jobs["j-parent"].error is None
    assert any("timeout" in line for line in ex.jobs["j-parent"].logs)
    assert any("DESPLIEGUE EXITOSO" in line for line in ex.jobs["j-parent"].logs)
    assert ex.jobs["j-standalone"].status == "deployed"

    # Second run is a clean no-op
    assert ex.consolidate_legacy_deploy_jobs() == 0


def test_diff_touches_only_non_runtime_and_gzip_fast():
    """CI/docs-only diffs must be flagged deploy_not_needed; runtime diffs stay deployable."""
    from backend.executor import diff_touches_only_non_runtime

    ci_diff = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "--- a/.github/workflows/ci.yml\n"
        "+++ b/.github/workflows/ci.yml\n"
        "@@ -1 +1 @@\n"
        "-uses: actions/checkout@v4\n"
        "+uses: actions/checkout@v7\n"
        "diff --git a/README.md b/README.md\n"
        "+++ b/README.md\n"
    )
    app_diff = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "+++ b/.github/workflows/ci.yml\n"
        "diff --git a/package.json b/package.json\n"
        "+++ b/package.json\n"
    )
    assert diff_touches_only_non_runtime(ci_diff) is True
    assert diff_touches_only_non_runtime(app_diff) is False
    assert diff_touches_only_non_runtime("") is False


def test_executor_with_temp_db_isolates_worktree_base(tmp_path: Path):
    """Regression: tests using a temp SQLite DB must never touch live /tmp/hawkeye-worktrees."""
    from backend.executor import WORKTREE_BASE

    ex = _make_executor(tmp_path)
    assert ex.worktree_base != WORKTREE_BASE
    assert ex.worktree_base == tmp_path / "worktrees"


# ── check_post_deploy_urls ────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_check_post_deploy_urls_matches_status_codes(monkeypatch: pytest.MonkeyPatch):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ok":
            return httpx.Response(200)
        if request.url.path == "/auth":
            return httpx.Response(401)
        return httpx.Response(503)

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", fake_client)

    results = await check_post_deploy_urls(
        [
            PostDeployCheck(url="https://example.test/ok", expect_status=200, description="OK"),
            PostDeployCheck(url="https://example.test/auth", expect_status=401, description="Protected"),
            PostDeployCheck(url="https://example.test/bad", expect_status=200, description="Broken"),
        ]
    )
    assert [r["ok"] for r in results] == [True, True, False]
    assert results[1]["actual"] == 401
    assert results[2]["actual"] == 503


@pytest.mark.asyncio
async def test_run_deploy_job_dry_run_executes_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    c = _make_contract(
        repo,
        deploy=DeployConfig(target="local", method="manual", command="echo deployed"),
    )
    ex = _make_executor(tmp_path)
    job = ExecutionJob(
        id="j-dry",
        kind="deploy",
        project="demo",
        repo_path=str(repo),
        component="Simulación deploy → local",
        deploy_target="local",
        dry_run=True,
        created_at="2026-12-18T00:00:00Z",
    )
    await ex._run_deploy_job(job, c)
    assert job.status == "passed"
    assert job.exit_code == 0


def test_build_deploy_plan_supports_multiple_env_files_pre_command_and_bash_braces(tmp_path: Path):
    c = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_compose",
            remote_dir="/home/ubuntu/platform-stack",
            env_files=[".env", "versions.env"],
            pre_command="make render",
        ),
    )
    joined = "\n".join(cmd for _, cmd in build_deploy_plan(c, dry_run=False))
    assert "--env-file .env --env-file versions.env" in joined
    assert "make render" in joined

    c_custom = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_docker_load",
            command='bash -c \'TAG={tag}; echo "${TAG}"\'',
        ),
    )
    custom_joined = "\n".join(cmd for _, cmd in build_deploy_plan(c_custom, tag="0.1.4"))
    assert "TAG=0.1.4" in custom_joined
    assert "${TAG}" in custom_joined


def test_suggest_next_semver_tags():
    from backend.executor import suggest_next_semver_tags

    assert suggest_next_semver_tags("v0.7.0") == {
        "patch": "v0.7.1",
        "minor": "v0.8.0",
        "major": "v1.0.0",
    }
    assert suggest_next_semver_tags("0.6.4") == {
        "patch": "0.6.5",
        "minor": "0.7.0",
        "major": "1.0.0",
    }
    assert suggest_next_semver_tags(None, prefix="v") == {
        "patch": "v0.1.0",
        "minor": "v0.2.0",
        "major": "v1.0.0",
    }


def test_strip_tag_prefix_for_image_and_custom_deploy(tmp_path: Path):
    from backend.executor import normalize_deploy_tag

    c_img = _make_contract(
        tmp_path,
        release=ReleaseConfig(tag_prefix="v"),
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_docker_load",
            remote_dir="/home/ubuntu/platform-stack",
            sync="none",
            image="ghcr.io/acme-org/web-viewer",
            strip_tag_prefix=True,
        ),
    )
    assert normalize_deploy_tag("v0.6.4", c_img) == "0.6.4"
    assert normalize_deploy_tag("0.6.4", c_img) == "0.6.4"
    assert normalize_deploy_tag("sha-abc1234", c_img) == "sha-abc1234"

    steps = build_deploy_plan(c_img, tag="v0.6.4", dry_run=False)
    joined = "\n".join(cmd for _, cmd in steps)
    assert "ghcr.io/acme-org/web-viewer:0.6.4" in joined
    assert ":v0.6.4" not in joined

    c_cmd = _make_contract(
        tmp_path,
        release=ReleaseConfig(tag_prefix="v"),
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_docker_load",
            strip_tag_prefix=True,
            command="echo TAG={tag}",
        ),
    )
    cmd_joined = "\n".join(cmd for _, cmd in build_deploy_plan(c_cmd, tag="v0.1.4"))
    assert "TAG=0.1.4" in cmd_joined

    # github_release must keep the 'v' prefix for git tags
    c_rel = _make_contract(
        tmp_path,
        release=ReleaseConfig(tag_prefix="v"),
        deploy=DeployConfig(target="desktop-clients", method="github_release", strip_tag_prefix=True),
    )
    assert normalize_deploy_tag("v0.3.3", c_rel) == "v0.3.3"

    # enqueue_deploy stores the normalized tag on the job
    (tmp_path / ".hawkeye.yml").write_text(
        "version: 2\nrelease:\n  tag_prefix: v\ndeploy:\n  target: prod-srv-01\n"
        "  method: ssh_docker_load\n  remote_dir: /home/ubuntu/platform-stack\n"
        "  sync: none\n  image: ghcr.io/acme-org/web-viewer\n"
        "  strip_tag_prefix: true\n",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    job = ex.enqueue_deploy(
        project="platform-stack",
        subproject="web-viewer",
        repo_path=tmp_path,
        confirm_target="prod-srv-01",
        tag="v0.6.4",
    )
    assert job.deploy_tag == "0.6.4"
    assert job.to_version == "0.6.4"


def test_bundled_create_release_before_deploy(tmp_path: Path):
    from backend.executor import ensure_release_tag

    c = _make_contract(
        tmp_path,
        release=ReleaseConfig(tag_prefix="v", workflow="release.yml"),
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_docker_load",
            remote_dir="/home/ubuntu/platform-stack",
            sync="none",
            image="ghcr.io/acme-org/web-viewer",
            strip_tag_prefix=True,
        ),
    )
    assert ensure_release_tag("0.6.5", c) == "v0.6.5"
    assert ensure_release_tag("v0.6.5", c) == "v0.6.5"

    with pytest.raises(ValueError, match="publicar un release"):
        build_deploy_plan(c, tag=None, create_release=True)

    steps = build_deploy_plan(c, tag="0.6.5", dry_run=False, create_release=True)
    labels = [lbl for lbl, _ in steps]
    cmds = "\n".join(cmd for _, cmd in steps)

    # Order: preflight SSH -> create/push tag -> watch workflow -> pull stripped image
    assert labels[0].startswith("Preflight SSH")
    assert labels[1] == "Crear y pushear tag v0.6.5"
    assert labels[2] == "Seguir workflow release.yml"
    assert "git tag -a v0.6.5" in cmds
    assert "ghcr.io/acme-org/web-viewer:0.6.5" in cmds
    assert ":v0.6.5" not in cmds

    # Dry run simulates both release and image transfer
    dry_labels = [lbl for lbl, _ in build_deploy_plan(c, tag="v0.6.5", dry_run=True, create_release=True)]
    assert "Simulación GitHub Release" in dry_labels

    # enqueue_deploy keeps release tag v0.6.5 on job and sets create_release=True
    (tmp_path / ".hawkeye.yml").write_text(
        "version: 2\nrelease:\n  tag_prefix: v\n  workflow: release.yml\n"
        "deploy:\n  target: prod-srv-01\n  method: ssh_docker_load\n"
        "  remote_dir: /home/ubuntu/platform-stack\n  sync: none\n"
        "  image: ghcr.io/acme-org/web-viewer\n"
        "  strip_tag_prefix: true\n",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    job = ex.enqueue_deploy(
        project="platform-stack",
        subproject="web-viewer",
        repo_path=tmp_path,
        confirm_target="prod-srv-01",
        tag="v0.6.5",
        create_release=True,
    )
    assert job.create_release is True
    assert job.deploy_tag == "v0.6.5"
    assert job.component == "Release + Deploy → prod-srv-01"


@pytest.mark.asyncio
async def test_list_repo_tags_counts_commits_since_latest(tmp_path: Path):
    import subprocess

    from backend.executor import list_repo_tags

    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    (tmp_path / "a.txt").write_text("1\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "c1"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "tag", "-a", "v0.1.0", "-m", "r1"], cwd=tmp_path, check=True)

    info0 = await list_repo_tags(tmp_path, prefix="v")
    assert info0["latest"] == "v0.1.0"
    assert info0["commits_since_latest"] == 0

    (tmp_path / "a.txt").write_text("2\n")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "c2"], cwd=tmp_path, check=True, capture_output=True)

    info1 = await list_repo_tags(tmp_path, prefix="v")
    assert info1["commits_since_latest"] == 1


def test_ssh_compose_auto_build_flag(tmp_path: Path):
    """ssh_compose must pass --build automatically when compose declares build:, and respect always/never."""
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  bridge:\n    build:\n      context: .\n    image: stomp-bridge:2.0\n",
        encoding="utf-8",
    )
    c_auto = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_compose",
            remote_dir="/home/ubuntu/stomp-bridge",
            compose_files=["docker-compose.yml"],
            env_file=".env",
        ),
    )
    joined = "\n".join(cmd for _, cmd in build_deploy_plan(c_auto, dry_run=False))
    assert "up -d --build --wait" in joined

    c_never = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_compose",
            remote_dir="/home/ubuntu/stomp-bridge",
            compose_files=["docker-compose.yml"],
            build="never",
        ),
    )
    joined_never = "\n".join(cmd for _, cmd in build_deploy_plan(c_never, dry_run=False))
    assert "up -d --wait" in joined_never
    assert "--build" not in joined_never

    # Without build: in compose, auto omits --build, always adds it
    compose.write_text("services:\n  web:\n    image: nginx:1.31-alpine\n", encoding="utf-8")
    assert "--build" not in "\n".join(cmd for _, cmd in build_deploy_plan(c_auto, dry_run=False))
    c_always = _make_contract(
        tmp_path,
        deploy=DeployConfig(
            target="prod-srv-01",
            method="ssh_compose",
            remote_dir="/home/ubuntu/stomp-bridge",
            compose_files=["docker-compose.yml"],
            build="always",
        ),
    )
    assert "up -d --build --wait" in "\n".join(cmd for _, cmd in build_deploy_plan(c_always, dry_run=False))







def test_ssh_failure_hint_detects_too_many_authentication_failures():
    from backend.executor_deploy import ssh_failure_hint

    out = "Received disconnect from 10.0.0.5 port 22:2: Too many authentication failures\nDisconnected"
    hint = ssh_failure_hint(out, "prod-srv-01")
    assert hint is not None
    assert "IdentitiesOnly yes" in hint
    assert "prod-srv-01" in hint
    assert ssh_failure_hint("Permission denied (publickey).", "prod-srv-01") is None
    assert ssh_failure_hint("", "prod-srv-01") is None


async def test_failed_deploy_step_logs_ssh_hint(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        """version: 2
name: demo
deploy:
  target: local
  method: manual
  command: 'echo "Received disconnect from 10.0.0.5 port 22:2: Too many authentication failures" >&2; exit 255'
""",
        encoding="utf-8",
    )
    ex = _make_executor(tmp_path)
    src = ExecutionJob(
        id="j-ssh",
        kind="update_batch",
        project="demo",
        repo_path=str(repo),
        component="Lote (1): nginx",
        status="merged",
        commit_hash="deadbee",
        pr_url="https://github.com/example/demo/pull/7",
        logs=[],
        created_at="2026-12-23T00:00:00Z",
    )
    ex.jobs[src.id] = src
    job = ex.enqueue_deploy(
        project="demo", subproject=None, repo_path=repo, confirm_target="local", dry_run=False, source_job_id="j-ssh"
    )
    await ex._run_job(job)
    assert job.status == "deploy_failed"
    text = "\n".join(job.logs)
    assert "Sugerencia" in text and "IdentitiesOnly yes" in text
