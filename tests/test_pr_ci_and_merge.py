"""TDD tests for GitHub PR CI status parsing and safe in-app PR merging."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from backend.cache import HawkeyeCache
from backend.executor import ExecutionJob, UpdateExecutor, parse_pr_status_payload

# ── parse_pr_status_payload ───────────────────────────────────────────────────


def test_parse_pr_status_all_check_runs_passed():
    payload = {
        "url": "https://github.com/org/repo/pull/12",
        "title": "chore(deps): bump vite",
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": "main",
        "headRefName": "hawkeye/update-vite-8",
        "statusCheckRollup": [
            {
                "__typename": "CheckRun",
                "name": "test",
                "status": "COMPLETED",
                "conclusion": "SUCCESS",
                "detailsUrl": "https://github.com/org/repo/actions/runs/1/job/1",
            },
            {
                "__typename": "CheckRun",
                "name": "lint",
                "status": "COMPLETED",
                "conclusion": "SKIPPED",
                "detailsUrl": "https://github.com/org/repo/actions/runs/1/job/2",
            },
        ],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "passed"
    assert res["can_merge"] is True
    assert res["counts"] == {"total": 2, "passed": 2, "pending": 0, "failed": 0}
    assert res["checks"][0]["state"] == "passed"
    assert res["checks"][1]["state"] == "skipped"


def test_parse_pr_status_pending_blocks_merge():
    payload = {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "statusCheckRollup": [
            {"__typename": "CheckRun", "name": "lint", "status": "COMPLETED", "conclusion": "SUCCESS"},
            {"__typename": "CheckRun", "name": "test", "status": "IN_PROGRESS", "conclusion": ""},
        ],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "pending"
    assert res["can_merge"] is False
    assert res["counts"] == {"total": 2, "passed": 1, "pending": 1, "failed": 0}


def test_parse_pr_status_failed_check_or_status_context_blocks_merge():
    payload = {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "statusCheckRollup": [
            {"__typename": "CheckRun", "name": "build", "status": "COMPLETED", "conclusion": "SUCCESS"},
            {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "FAILURE"},
            {"__typename": "StatusContext", "context": "ci/external", "state": "ERROR", "targetUrl": "https://ci.example/1"},
        ],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "failed"
    assert res["can_merge"] is False
    assert res["counts"] == {"total": 3, "passed": 1, "pending": 0, "failed": 2}
    assert res["checks"][2]["name"] == "ci/external"
    assert res["checks"][2]["state"] == "failed"


def test_parse_pr_status_no_checks_allows_merge_when_open_and_clean():
    payload = {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "statusCheckRollup": [],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "no_checks"
    assert res["can_merge"] is True
    assert res["counts"]["total"] == 0


def test_parse_pr_status_conflicting_blocks_merge_even_if_ci_green():
    payload = {
        "state": "OPEN",
        "mergeable": "CONFLICTING",
        "statusCheckRollup": [
            {"__typename": "CheckRun", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"},
        ],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "passed"
    assert res["can_merge"] is False


def test_parse_pr_status_merged_pr_cannot_merge_again():
    payload = {
        "state": "MERGED",
        "mergeable": "UNKNOWN",
        "statusCheckRollup": [
            {"__typename": "CheckRun", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"},
        ],
    }
    res = parse_pr_status_payload(payload)
    assert res["ci_state"] == "merged"
    assert res["can_merge"] is False


# ── UpdateExecutor.get_pr_status & merge_pr_for_job ──────────────────────────


def _init_git_repo_with_origin(tmp_path: Path) -> tuple[Path, Path]:
    """Create a real bare origin + local clone with a feature branch pushed to origin."""
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)

    repo = tmp_path / "local-repo"
    subprocess.run(["git", "clone", str(bare), str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@hawkeye.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Hawkeye Test"], cwd=repo, check=True)

    # Create initial commit on main
    subprocess.run(["git", "checkout", "-b", "main"], cwd=repo, check=True, capture_output=True)
    (repo / "README.md").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=repo, check=True, capture_output=True)

    # Create feature branch with update commit
    branch = "hawkeye/update-foo-2.0"
    subprocess.run(["git", "checkout", "-b", branch], cwd=repo, check=True, capture_output=True)
    (repo / "README.md").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "chore: bump foo to 2.0"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", branch], cwd=repo, check=True, capture_output=True)

    # Return local clone to main (just like after worktree PR creation)
    subprocess.run(["git", "checkout", "main"], cwd=repo, check=True, capture_output=True)
    return repo, bare


def _make_executor_with_pr_job(tmp_path: Path, repo: Path) -> tuple[UpdateExecutor, ExecutionJob]:
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    executor = UpdateExecutor(
        cache=cache,
        on_broadcast=lambda _ev, _data: None,
        on_activity=lambda _kind, _msg, _proj: None,
    )
    job = ExecutionJob(
        id="job-test-pr-1",
        kind="update_dep",
        project="demo",
        repo_path=str(repo),
        component="foo",
        from_version="1.0",
        to_version="2.0",
        branch="hawkeye/update-foo-2.0",
        status="pr_opened",
        pr_url="https://github.com/org/demo/pull/42",
        created_at="2026-12-16T10:00:00+00:00",
    )
    executor.jobs[job.id] = job
    return executor, job


@pytest.mark.asyncio
async def test_merge_refuses_when_ci_pending_or_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    repo, _ = _init_git_repo_with_origin(tmp_path)
    executor, job = _make_executor_with_pr_job(tmp_path, repo)

    async def fake_view_pending(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {
            "state": "OPEN",
            "mergeable": "MERGEABLE",
            "baseRefName": "main",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "ci", "status": "IN_PROGRESS", "conclusion": ""},
            ],
        }

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_pending)
    with pytest.raises(RuntimeError, match="corriendo"):
        await executor.merge_pr_for_job(job.id)
    assert job.status == "pr_opened"

    async def fake_view_failed(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {
            "state": "OPEN",
            "mergeable": "MERGEABLE",
            "baseRefName": "main",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "ci", "status": "COMPLETED", "conclusion": "FAILURE"},
            ],
        }

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_failed)
    with pytest.raises(RuntimeError, match="fallidos"):
        await executor.merge_pr_for_job(job.id)
    assert job.status == "pr_opened"


@pytest.mark.asyncio
async def test_merge_succeeds_syncs_local_main_and_deletes_feature_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo, bare = _init_git_repo_with_origin(tmp_path)
    executor, job = _make_executor_with_pr_job(tmp_path, repo)

    async def fake_view_passed(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {
            "url": job.pr_url,
            "state": "OPEN",
            "mergeable": "MERGEABLE",
            "baseRefName": "main",
            "headRefName": job.branch,
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_passed)

    # Intercept ONLY `gh pr merge` to simulate GitHub fast-forwarding origin/main and deleting remote branch
    import backend.executor as ex_mod

    real_run_capture = ex_mod._run_capture
    gh_merge_calls: list[list[str]] = []

    async def fake_run_capture(args: list[str], cwd: Path, timeout: int = 30) -> tuple[int, str]:
        if args[:3] == ["gh", "pr", "merge"]:
            gh_merge_calls.append(args)
            # Advance bare origin's refs/heads/main to match feature branch commit
            branch_sha = subprocess.check_output(
                ["git", "rev-parse", f"refs/heads/{job.branch}"], cwd=bare, text=True
            ).strip()
            subprocess.run(
                ["git", "update-ref", "refs/heads/main", branch_sha], cwd=bare, check=True
            )
            return 0, "Merged pull request #42"
        return await real_run_capture(args, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(ex_mod, "_run_capture", fake_run_capture)

    result = await executor.merge_pr_for_job(job.id, method="merge")

    assert len(gh_merge_calls) == 1
    assert "--merge" in gh_merge_calls[0]
    assert "--delete-branch" in gh_merge_calls[0]
    assert result["synced_local"] is True
    assert result["job"]["status"] == "merged"
    assert job.status == "merged"
    # Local main was fast-forwarded to v2
    assert (repo / "README.md").read_text(encoding="utf-8") == "v2\n"
    # Local feature branch was cleaned up
    branches = subprocess.check_output(["git", "branch", "--list", job.branch], cwd=repo, text=True).strip()
    assert branches == ""


@pytest.mark.asyncio
async def test_gh_pr_view_ignores_stderr_hints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Regression: gh CLI writes hints/warnings to stderr which must never corrupt JSON stdout."""
    import asyncio
    import json

    repo, _ = _init_git_repo_with_origin(tmp_path)
    executor, _ = _make_executor_with_pr_job(tmp_path, repo)

    class _FakeProc:
        returncode = 0

        async def communicate(self):
            payload = json.dumps({"state": "OPEN", "mergeable": "MERGEABLE", "statusCheckRollup": []})
            return payload.encode(), b"Working...\nhint: use gh event listen instead\n"

        def kill(self):
            pass

    async def fake_exec(*_args, **_kwargs):
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    parsed = await executor._gh_pr_view_json("https://github.com/org/demo/pull/1", repo)
    assert parsed["state"] == "OPEN"
    assert parsed["mergeable"] == "MERGEABLE"


@pytest.mark.asyncio
async def test_get_pr_status_deletes_local_hawkeye_branch_when_merged_externally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo, _ = _init_git_repo_with_origin(tmp_path)
    executor, job = _make_executor_with_pr_job(tmp_path, repo)

    async def fake_view_merged(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {"state": "MERGED", "mergeable": "UNKNOWN", "statusCheckRollup": []}

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_merged)
    st = await executor.get_pr_status(job.id)
    assert st["pr_state"] == "MERGED"
    assert job.status == "merged"
    branches = subprocess.check_output(["git", "branch", "--list", job.branch], cwd=repo, text=True).strip()
    assert branches == ""


@pytest.mark.asyncio
async def test_failed_job_auto_cleans_worktree_and_branch(tmp_path: Path):
    repo, _ = _init_git_repo_with_origin(tmp_path)
    (repo / ".hawkeye.yml").write_text("version: 2\nverify:\n  docker_update: 'exit 1'\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:1.27-alpine\n", encoding="utf-8")
    subprocess.run(["git", "add", ".hawkeye.yml", "docker-compose.yml"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "add compose and failing test"], cwd=repo, check=True, capture_output=True)

    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    ex = UpdateExecutor(cache, lambda *_: None, lambda *_: None)
    job = ex.enqueue_update_docker(
        project="demo",
        subproject=None,
        repo_path=repo,
        image="nginx",
        service="web",
        source_file="docker-compose.yml",
        version_source=None,
        from_tag="1.27-alpine",
        to_tag="1.31-alpine",
    )
    await ex._run_job(job)
    assert job.status == "failed"
    assert job.worktree_path is None
    assert not (Path("/tmp/hawkeye-worktrees") / job.id).exists()
    branches = subprocess.check_output(["git", "branch", "--list", job.branch], cwd=repo, text=True).strip()
    assert branches == ""


@pytest.mark.asyncio
async def test_get_pr_status_tracks_post_merge_wait_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from backend.executor import parse_post_merge_runs

    # Pure parser edge cases
    assert (
        parse_post_merge_runs([], "ci.yml", merged_at="2026-12-21T10:00:00Z", now_ts=1797847210.0)["state"]
        == "pending"
    )
    assert (
        parse_post_merge_runs([], "ci.yml", merged_at="2026-12-21T10:00:00Z", now_ts=1797847500.0)["state"]
        == "none"
    )
    assert parse_post_merge_runs([{"status": "in_progress", "conclusion": ""}], "ci.yml")["state"] == "pending"
    assert parse_post_merge_runs([{"status": "completed", "conclusion": "success"}], "ci.yml")["state"] == "passed"
    assert parse_post_merge_runs([{"status": "completed", "conclusion": "failure"}], "ci.yml")["state"] == "failed"

    repo, _ = _init_git_repo_with_origin(tmp_path)
    (repo / ".hawkeye.yml").write_text(
        "version: 2\ndeploy:\n  target: prod-app-02\n  method: ssh_docker_load\n"
        "  command: ./deploy.sh\n  wait_workflow: ci.yml\n",
        encoding="utf-8",
    )
    executor, job = _make_executor_with_pr_job(tmp_path, repo)

    async def fake_view_merged(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {
            "url": job.pr_url,
            "state": "MERGED",
            "mergeable": "UNKNOWN",
            "baseRefName": "main",
            "headRefName": job.branch,
            "mergeCommit": {"oid": "3c74176abcdef"},
            "mergedAt": "2026-12-21T10:43:00Z",
            "statusCheckRollup": [],
        }

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_merged)

    async def fake_runs_pending(_wf: str, _sha: str, _repo: Path) -> list[dict[str, Any]]:
        return [{"status": "in_progress", "conclusion": "", "url": "https://github.com/o/r/actions/runs/1", "name": "CI"}]

    monkeypatch.setattr(executor, "_gh_post_merge_runs_json", fake_runs_pending)
    st_pending = await executor.get_pr_status(job.id)
    assert st_pending["ready_to_deploy"] is False
    assert st_pending["post_merge_ci"]["state"] == "pending"

    async def fake_runs_ok(_wf: str, _sha: str, _repo: Path) -> list[dict[str, Any]]:
        return [{"status": "completed", "conclusion": "success", "url": "https://github.com/o/r/actions/runs/1", "name": "CI"}]

    monkeypatch.setattr(executor, "_gh_post_merge_runs_json", fake_runs_ok)
    st_ok = await executor.get_pr_status(job.id)
    assert st_ok["ready_to_deploy"] is True
    assert st_ok["post_merge_ci"]["state"] == "passed"


@pytest.mark.asyncio
async def test_post_merge_gate_only_applies_when_wait_workflow_is_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Repos without deploy.wait_workflow stay immediately deployable after PR merge (1 CI run in PR)."""
    from backend.executor import effective_wait_workflow

    repo, _ = _init_git_repo_with_origin(tmp_path)
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text("name: CI\non: [pull_request]\n", encoding="utf-8")

    assert effective_wait_workflow(repo, None) is None
    assert effective_wait_workflow(repo, "none") is None
    assert effective_wait_workflow(repo, "ci.yml") == "ci.yml"

    executor, job = _make_executor_with_pr_job(tmp_path, repo)

    async def fake_view_merged(_pr_url: str, _repo: Path) -> dict[str, Any]:
        return {
            "url": job.pr_url,
            "state": "MERGED",
            "mergeable": "UNKNOWN",
            "baseRefName": "main",
            "headRefName": job.branch,
            "mergeCommit": {"oid": "abc1234"},
            "mergedAt": "2026-12-21T11:00:00Z",
            "statusCheckRollup": [],
        }

    monkeypatch.setattr(executor, "_gh_pr_view_json", fake_view_merged)
    st = await executor.get_pr_status(job.id)
    assert st["ready_to_deploy"] is True
    assert st["post_merge_ci"] is None



