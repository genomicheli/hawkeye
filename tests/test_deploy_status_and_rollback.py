from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from backend.cache import HawkeyeCache
from backend.contract import DeployConfig, RepoContract
from backend.executor import (
    ExecutionJob,
    UpdateExecutor,
    build_deploy_plan,
    parse_remote_deploy_probe,
)


def test_parse_remote_deploy_probe():
    sample = (
        "COMMIT_SHORT=abc1234\n"
        "COMMIT_FULL=abc1234567890abcdef\n"
        "GIT_TAG=v1.2.3\n"
        "ENV_IMAGE=ghcr.io/org/app:0.1.9\n"
        "---CONTAINERS---\n"
        "app-web\tghcr.io/org/app:0.1.9\trunning\tUp 3 days (healthy)\n"
        "app-db\tpostgres:17-alpine\trunning\tUp 3 days (healthy)\n"
    )
    parsed = parse_remote_deploy_probe(sample)
    assert parsed["remote_commit"] == "abc1234"
    assert parsed["remote_full_commit"] == "abc1234567890abcdef"
    assert parsed["remote_tag"] == "v1.2.3"
    assert parsed["remote_env_image"] == "ghcr.io/org/app:0.1.9"
    assert len(parsed["containers"]) == 2
    assert parsed["containers"][0]["name"] == "app-web"
    assert "healthy" in parsed["containers"][0]["status"]


def test_build_deploy_plan_rollback_compose_and_docker_load(tmp_path: Path):
    c_compose = RepoContract(
        repo_name="demo-compose",
        repo_path=str(tmp_path),
        source=".hawkeye.yml",
        deploy=DeployConfig(
            method="ssh_compose",
            target="prod-box",
            remote_dir="/opt/demo",
            sync="git_pull",
        ),
    )
    steps = build_deploy_plan(c_compose, rollback_ref="a1b2c3d", dry_run=False)
    labels = [s[0] for s in steps]
    cmds = "\n".join(s[1] for s in steps)
    assert any("Rollback git a a1b2c3d" in lbl for lbl in labels)
    assert "git merge-base --is-ancestor" in cmds
    assert "git reset --hard a1b2c3d" in cmds

    # Shell injection in rollback_ref MUST be rejected
    with pytest.raises(ValueError):
        build_deploy_plan(c_compose, rollback_ref="abc; rm -rf /", dry_run=False)

    # ssh_docker_load checks if image is already loaded on target before pulling
    c_load = RepoContract(
        repo_name="demo-img",
        repo_path=str(tmp_path),
        source=".hawkeye.yml",
        deploy=DeployConfig(
            method="ssh_docker_load",
            target="prod-box",
            remote_dir="/opt/demo-img",
            image="ghcr.io/org/demo-img",
            env_file=".env",
            env_image_var="APP_IMAGE",
            sync="none",
        ),
    )
    img_steps = build_deploy_plan(c_load, tag="0.1.8", rollback_ref="0.1.8", dry_run=False)
    img_cmds = "\n".join(s[1] for s in img_steps)
    assert "docker image inspect ghcr.io/org/demo-img:0.1.8" in img_cmds
    assert "APP_IMAGE=ghcr.io/org/demo-img:0.1.8" in img_cmds


def test_enqueue_rollback_enforces_exact_target_confirmation(tmp_path: Path):
    (tmp_path / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: demo-app\n"
        "deploy:\n"
        "  method: ssh_compose\n"
        "  target: prod-host\n"
        "  remote_dir: /opt/demo\n"
        "  sync: git_pull\n",
        encoding="utf-8",
    )
    cache = HawkeyeCache(tmp_path / "test.db")
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    with pytest.raises(ValueError, match="Confirmación inválida"):
        ex.enqueue_rollback(
            project="demo-app",
            subproject=None,
            repo_path=tmp_path,
            confirm_target="wrong-host",
            ref="abc1234",
            dry_run=False,
        )

    job = ex.enqueue_rollback(
        project="demo-app",
        subproject=None,
        repo_path=tmp_path,
        confirm_target="prod-host",
        ref="abc1234",
        dry_run=False,
    )
    assert job.is_rollback is True
    assert job.rollback_ref == "abc1234"
    assert job.status == "deploy_queued"


@pytest.mark.asyncio
async def test_inspect_deploy_status_drift_candidates_and_offline_graceful(tmp_path: Path):
    repo = tmp_path / "demo-app"
    (repo / ".git").mkdir(parents=True)
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: demo-app\n"
        "deploy:\n"
        "  method: ssh_compose\n"
        "  target: prod-host\n"
        "  remote_dir: /opt/demo\n"
        "  sync: git_pull\n",
        encoding="utf-8",
    )
    cache = HawkeyeCache(tmp_path / "test.db")
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    ex.jobs["job-prev-dep"] = ExecutionJob(
        id="job-prev-dep",
        kind="deploy",
        project="demo-app",
        repo_path=str(repo),
        component="fastapi",
        status="deployed",
        deploy_target="prod-host",
        deploy_prev_ref="111aaaa",
        deployed_at="2026-12-20T10:00:00+00:00",
        created_at="2026-12-20T09:50:00+00:00",
    )

    fake_git = AsyncMock(
        side_effect=[
            (0, "222bbbb|222bbbb0000|feat: latest|2026-12-22T10:00:00+00:00"),
            (0, "v1.1.0\nv1.0.0\n"),
            (0, "222bbbb|feat: latest|2026-12-22T10:00:00+00:00\n111aaaa|chore: prev|2026-12-20T10:00:00+00:00\n"),
            (0, "3\n"),  # rev-list --count remote..HEAD
        ]
    )
    probe_ok = (
        True,
        {
            "remote_commit": "000cccc",
            "remote_full_commit": "000cccc0000",
            "remote_tag": None,
            "remote_env_image": None,
            "containers": [{"name": "api", "image": "demo:latest", "state": "running", "status": "Up 2d"}],
        },
        None,
    )
    with (
        patch("backend.executor._run_capture", new=fake_git),
        patch.object(ex, "_probe_remote_deploy_state", new=AsyncMock(return_value=probe_ok)),
    ):
        st = await ex.inspect_deploy_status("demo-app", None, repo)

    assert st["reachable"] is True
    assert st["in_sync"] is False
    assert st["commits_behind"] == 3
    assert st["rollback_candidates"][0]["ref"] == "111aaaa"
    assert st["rollback_candidates"][0]["source"] == "hawkeye_prev"

    # Offline / VPN down degrades gracefully without raising
    fake_git2 = AsyncMock(side_effect=[(0, "222bbbb|222bbbb0000|feat: latest|2026-12-22T10:00:00+00:00"), (0, ""), (0, "")])
    probe_err = (False, parse_remote_deploy_probe(""), "ssh: connect to host prod-host: Connection timed out")
    with (
        patch("backend.executor._run_capture", new=fake_git2),
        patch.object(ex, "_probe_remote_deploy_state", new=AsyncMock(return_value=probe_err)),
    ):
        st_off = await ex.inspect_deploy_status("demo-app", None, repo)

    assert st_off["reachable"] is False
    assert "Connection timed out" in (st_off["ssh_error"] or "")
