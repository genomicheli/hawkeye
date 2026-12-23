from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from backend.cache import HawkeyeCache
from backend.executor import (
    DuplicatePrError,
    ExecutionJob,
    UpdateExecutor,
    match_duplicate_open_pr,
    parse_pr_status_payload,
    summarize_diff_stats,
)
from backend.monitor import HawkeyeMonitor


def _make_job(**overrides) -> ExecutionJob:
    base = dict(
        id="job-test-1",
        kind="update_dep",
        project="demo-app",
        subproject=None,
        repo_path="/tmp/demo-app",
        component="fastapi",
        ecosystem="PyPI",
        from_version="0.115.0",
        to_version="0.116.0",
        branch="hawkeye/update-fastapi-20261222",
        status="committed",
        created_at="2026-12-22T12:00:00+00:00",
        command_executed="pytest -q",
        diff=(
            "diff --git a/pyproject.toml b/pyproject.toml\n"
            "--- a/pyproject.toml\n"
            "+++ b/pyproject.toml\n"
            "-fastapi==0.115.0\n"
            "+fastapi==0.116.0\n"
        ),
    )
    base.update(overrides)
    return ExecutionJob(**base)


def test_parse_pr_status_behind_and_conflicts():
    behind = parse_pr_status_payload(
        {
            "state": "OPEN",
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "BEHIND",
            "baseRefName": "main",
            "headRefName": "hawkeye/update-fastapi-1",
            "statusCheckRollup": [{"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        }
    )
    assert behind["is_behind"] is True
    assert behind["has_conflicts"] is False
    assert behind["can_update_branch"] is True

    dirty = parse_pr_status_payload(
        {
            "state": "OPEN",
            "mergeable": "CONFLICTING",
            "mergeStateStatus": "DIRTY",
            "baseRefName": "main",
            "headRefName": "hawkeye/update-fastapi-1",
            "statusCheckRollup": [],
        }
    )
    assert dirty["is_behind"] is False
    assert dirty["has_conflicts"] is True
    assert dirty["can_update_branch"] is False
    assert dirty["can_merge"] is False


def test_match_duplicate_open_pr_respects_boundaries_and_batches():
    job_react = _make_job(component="react", branch="hawkeye/update-react-new")
    open_prs = [
        {
            "number": 12,
            "title": "chore(deps): actualizar react-dom a 19.1.0",
            "url": "https://github.com/org/repo/pull/12",
            "headRefName": "hawkeye/update-react-dom-old",
        }
    ]
    # Must NOT match react-dom as a duplicate of react
    assert match_duplicate_open_pr(job_react, open_prs) is None

    # Matches exact branch prefix
    open_prs.append(
        {
            "number": 15,
            "title": "chore(deps): actualizar react a 19.0.5",
            "url": "https://github.com/org/repo/pull/15",
            "headRefName": "hawkeye/update-react-20261201",
        }
    )
    dup = match_duplicate_open_pr(job_react, open_prs)
    assert dup is not None and dup["number"] == 15

    # Does not match its own branch
    job_same = _make_job(component="react", branch="hawkeye/update-react-20261201")
    assert match_duplicate_open_pr(job_same, open_prs) is None

    # Matches batch PRs with overlapping components
    batch_job = _make_job(
        kind="update_batch",
        component="Lote (2): fastapi, uvicorn",
        branch="hawkeye/update-batch-new",
        batch_items=[
            {"component": "fastapi", "from_version": "0.115.0", "to_version": "0.116.0"},
            {"component": "uvicorn", "from_version": "0.30.0", "to_version": "0.31.0"},
        ],
    )
    dup_batch = match_duplicate_open_pr(
        batch_job,
        [
            {
                "number": 21,
                "title": "chore(deps): actualizar lote de 2 dependencias",
                "url": "https://github.com/org/repo/pull/21",
                "headRefName": "hawkeye/update-batch-old",
                "components": ["fastapi", "uvicorn"],
            }
        ],
    )
    assert dup_batch is not None and dup_batch["number"] == 21


def test_enriched_pr_body_includes_cves_changelog_and_diff_stats(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    cache.save_project(
        "demo-app",
        {
            "name": "demo-app",
            "vulnerabilities": [
                {
                    "id": "CVE-2026-99999",
                    "severity": "HIGH",
                    "package_name": "fastapi",
                    "fixed_version": "0.116.0",
                    "subproject": None,
                },
                {
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "severity": "CRITICAL",
                    "package_name": "fastapi",
                    "fixed_version": "0.116.0",
                    "subproject": None,
                },
                {
                    "id": "CVE-2026-11111",
                    "severity": "LOW",
                    "package_name": "unrelated-pkg",
                    "fixed_version": "1.0.1",
                    "subproject": None,
                },
            ],
        },
    )
    cache.set_kv(
        "changelog:PyPI:fastapi:0.115.0:0.116.0",
        {
            "compare_url": "https://github.com/fastapi/fastapi/compare/0.115.0...0.116.0",
            "has_breaking": True,
            "releases": [
                {"tag": "0.116.0", "url": "https://github.com/fastapi/fastapi/releases/tag/0.116.0"}
            ],
        },
        3600,
    )
    repo = tmp_path / "demo-app"
    repo.mkdir()
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)
    job = _make_job(repo_path=str(repo))

    files_n, ins_n, dels_n = summarize_diff_stats(job.diff)
    assert (files_n, ins_n, dels_n) == (1, 1, 1)

    title, body = ex._build_pr_title_and_body(job, repo)
    assert "fastapi" in title
    assert "### Seguridad (CVEs abordados)" in body
    assert "CVE-2026-99999" in body
    assert "https://www.cve.org/CVERecord?id=CVE-2026-99999" in body
    assert "GHSA-aaaa-bbbb-cccc" in body
    assert "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" in body
    assert "CVE-2026-11111" not in body
    assert "### Notas de release" in body
    assert "posibles breaking changes" in body
    assert "`1` archivo(s), `+1` / `-1` líneas" in body


@pytest.mark.asyncio
async def test_open_pr_detects_duplicate_and_supersedes(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    old_job = _make_job(
        id="job-old",
        repo_path=str(repo),
        branch="hawkeye/update-fastapi-old",
        status="pr_opened",
        pr_url="https://github.com/org/repo/pull/10",
    )
    new_job = _make_job(
        id="job-new",
        repo_path=str(repo),
        branch="hawkeye/update-fastapi-new",
        status="committed",
    )
    ex.jobs[old_job.id] = old_job
    ex.jobs[new_job.id] = new_job

    fake_remote = [
        {
            "number": 10,
            "title": "chore(deps): actualizar fastapi a 0.115.9",
            "url": "https://github.com/org/repo/pull/10",
            "headRefName": "hawkeye/update-fastapi-old",
        }
    ]
    with patch.object(ex, "_gh_pr_list_open_json", new=AsyncMock(return_value=fake_remote)):
        with pytest.raises(DuplicatePrError) as exc_info:
            await ex.open_pr_for_job(new_job.id)
        assert exc_info.value.existing_pr["number"] == 10
        assert exc_info.value.existing_pr["local_job_id"] == "job-old"

        mock_run = AsyncMock(
            side_effect=[
                (0, "Closed pull request #10"),  # gh pr close old
                (0, "Branch pushed"),  # git push
                (0, "https://github.com/org/repo/pull/11\n"),  # gh pr create
            ]
        )
        with patch("backend.executor._run_capture", new=mock_run):
            res = await ex.open_pr_for_job(new_job.id, supersede_existing=True)

    assert res.status == "pr_opened"
    assert res.pr_url == "https://github.com/org/repo/pull/11"
    assert ex.jobs["job-old"].status == "discarded"


@pytest.mark.asyncio
async def test_update_pr_branch_and_close_pr_and_deployed_guard(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    job = _make_job(
        id="job-open",
        repo_path=str(repo),
        status="pr_opened",
        pr_url="https://github.com/org/repo/pull/42",
    )
    ex.jobs[job.id] = job

    refreshed_payload = {
        "state": "OPEN",
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": "main",
        "headRefName": job.branch,
        "statusCheckRollup": [{"name": "ci", "status": "IN_PROGRESS", "conclusion": ""}],
    }
    with (
        patch("backend.executor._run_capture", new=AsyncMock(return_value=(0, "Updated branch"))),
        patch.object(ex, "_gh_pr_view_json", new=AsyncMock(return_value=refreshed_payload)),
    ):
        upd = await ex.update_pr_branch_for_job(job.id)
    assert upd["pr_status"]["is_behind"] is False
    assert upd["pr_status"]["ci_state"] == "pending"

    # Close PR marks job discarded
    with patch("backend.executor._run_capture", new=AsyncMock(return_value=(0, "Closed #42"))):
        closed = await ex.close_pr_for_job(job.id, comment="No requerido")
    assert closed.status == "discarded"

    # Regression guard: querying pr-status on an already-deployed job NEVER downgrades it to merged
    dep_job = _make_job(
        id="job-dep",
        repo_path=str(repo),
        status="deployed",
        pr_url="https://github.com/org/repo/pull/40",
    )
    ex.jobs[dep_job.id] = dep_job
    merged_payload = {
        "state": "MERGED",
        "mergeable": "UNKNOWN",
        "mergeStateStatus": "UNKNOWN",
        "baseRefName": "main",
        "headRefName": dep_job.branch,
        "statusCheckRollup": [],
    }
    with patch.object(ex, "_gh_pr_view_json", new=AsyncMock(return_value=merged_payload)):
        st = await ex.get_pr_status(dep_job.id)
    assert st["pr_state"] == "MERGED"
    assert ex.jobs[dep_job.id].status == "deployed"


@pytest.mark.asyncio
async def test_backend_monitor_watches_pr_ci_and_broadcasts_sse(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    mon = HawkeyeMonitor(projects_root=tmp_path, cache=cache)
    sub_q = mon.subscribe()

    pr_job = _make_job(
        id="job-watch-1",
        status="pr_opened",
        pr_url="https://github.com/org/repo/pull/99",
    )
    mon.executor.jobs[pr_job.id] = pr_job

    pending_st = {"pr_state": "OPEN", "ci_state": "pending", "can_merge": False}
    passed_st = {"pr_state": "OPEN", "ci_state": "passed", "can_merge": True}

    with patch.object(
        mon.executor, "get_pr_status", new=AsyncMock(side_effect=[pending_st, passed_st])
    ):
        await mon._poll_watched_pr_statuses_once()
        msg1 = sub_q.get_nowait()
        assert "event: pr_status" in msg1
        assert '"ci_state": "pending"' in msg1

        await mon._poll_watched_pr_statuses_once()
        msg2 = sub_q.get_nowait()
        assert "event: pr_status" in msg2
        assert '"can_merge": true' in msg2

    assert mon.snapshot_payload()["pr_statuses"][pr_job.id]["can_merge"] is True
