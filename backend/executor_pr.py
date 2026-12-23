"""GitHub Pull Request, CI status parsing, duplicate detection, and diff summary helpers."""

from __future__ import annotations

import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

GITHUB_PR_URL_RE = re.compile(r"https://github\.com/[^\s]+/pull/\d+", re.IGNORECASE)
_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$", re.MULTILINE)


def diff_touches_only_non_runtime(diff_text: str) -> bool:
    """Return True when a git diff modifies ONLY CI/docs/metadata files that do not affect production runtime."""
    files = [m.group(1).strip() for m in _DIFF_FILE_RE.finditer(diff_text or "") if m.group(1).strip()]
    if not files:
        return False
    for raw_path in files:
        p = raw_path.removeprefix("./").lower()
        name = Path(p).name
        if p.startswith(".github/") or p.startswith("docs/"):
            continue
        if (
            name.endswith(".md")
            or name.startswith("license")
            or name in {".gitignore", ".editorconfig", ".hawkeye.yml", ".pre-commit-config.yaml"}
        ):
            continue
        return False
    return True


def extract_github_pr_url(output: str) -> str:
    """Extract the real GitHub PR URL from `gh pr create` output, ignoring trailing CLI hints."""
    m = GITHUB_PR_URL_RE.search(output)
    if m:
        return m.group(0)
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("https://"):
            return s
    return output.splitlines()[-1].strip() if output.strip() else ""


def parse_pr_status_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Normalize `gh pr view --json ...` payload into a clean CI + mergeability summary."""
    pr_state = str(data.get("state") or "UNKNOWN").upper()
    mergeable = str(data.get("mergeable") or "UNKNOWN").upper()
    merge_state = str(data.get("mergeStateStatus") or "UNKNOWN").upper()
    rollup = data.get("statusCheckRollup") or []

    checks: list[dict[str, Any]] = []
    passed_n = 0
    pending_n = 0
    failed_n = 0

    for item in rollup:
        if not isinstance(item, dict):
            continue
        typename = str(item.get("__typename") or "")
        if typename == "StatusContext" or ("context" in item and "name" not in item):
            name = str(item.get("context") or "status")
            raw_state = str(item.get("state") or "PENDING").upper()
            url = item.get("targetUrl")
            conclusion = raw_state
            if raw_state == "SUCCESS":
                st = "passed"
                passed_n += 1
            elif raw_state in ("FAILURE", "ERROR"):
                st = "failed"
                failed_n += 1
            else:
                st = "pending"
                pending_n += 1
        else:
            name = str(item.get("name") or item.get("workflowName") or "check")
            run_status = str(item.get("status") or "").upper()
            conclusion = str(item.get("conclusion") or "").upper()
            url = item.get("detailsUrl")
            if run_status != "COMPLETED" and not conclusion:
                st = "pending"
                pending_n += 1
            elif conclusion in ("SUCCESS", "NEUTRAL"):
                st = "passed"
                passed_n += 1
            elif conclusion == "SKIPPED":
                st = "skipped"
                passed_n += 1
            elif conclusion in (
                "FAILURE",
                "TIMED_OUT",
                "CANCELLED",
                "ACTION_REQUIRED",
                "STARTUP_FAILURE",
                "STALE",
            ):
                st = "failed"
                failed_n += 1
            else:
                st = "pending"
                pending_n += 1
        checks.append(
            {
                "name": name,
                "state": st,
                "conclusion": conclusion or "IN_PROGRESS",
                "url": url,
            }
        )

    if pr_state == "MERGED":
        ci_state = "merged"
    elif pr_state == "CLOSED":
        ci_state = "closed"
    elif not checks:
        ci_state = "no_checks"
    elif failed_n > 0:
        ci_state = "failed"
    elif pending_n > 0:
        ci_state = "pending"
    else:
        ci_state = "passed"

    can_merge = (
        pr_state == "OPEN"
        and mergeable != "CONFLICTING"
        and ci_state in ("passed", "no_checks")
    )
    is_behind = pr_state == "OPEN" and merge_state == "BEHIND"
    has_conflicts = pr_state == "OPEN" and (mergeable == "CONFLICTING" or merge_state == "DIRTY")
    can_update_branch = is_behind and not has_conflicts

    merge_commit_obj = data.get("mergeCommit") or {}
    merge_commit = merge_commit_obj.get("oid") if isinstance(merge_commit_obj, dict) else None
    return {
        "url": data.get("url"),
        "title": data.get("title"),
        "pr_state": pr_state,
        "mergeable": mergeable,
        "merge_state_status": merge_state,
        "is_behind": is_behind,
        "has_conflicts": has_conflicts,
        "can_update_branch": can_update_branch,
        "base_ref": data.get("baseRefName") or "main",
        "head_ref": data.get("headRefName"),
        "merge_commit": merge_commit,
        "merged_at": data.get("mergedAt"),
        "ci_state": ci_state,
        "can_merge": can_merge,
        "post_merge_ci": None,
        "ready_to_deploy": True,
        "checks": checks,
        "counts": {
            "total": len(checks),
            "passed": passed_n,
            "pending": pending_n,
            "failed": failed_n,
        },
    }


class DuplicatePrError(RuntimeError):
    """Raised when an open Pull Request already targets the same dependency/image update."""

    def __init__(self, message: str, existing_pr: dict[str, Any]) -> None:
        super().__init__(message)
        self.existing_pr = existing_pr


def _component_slug(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", name.strip().lower()).strip("-")[:48]


def match_duplicate_open_pr(
    job: Any, open_prs: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Return the first open PR that already covers the same component(s) as `job`."""
    if not open_prs:
        return None
    own_branch = (job.branch or "").strip()

    if job.kind == "update_batch" and job.batch_items:
        target_comps = {
            str(it.get("component") or "").strip().lower()
            for it in job.batch_items
            if str(it.get("component") or "").strip()
        }
        if not target_comps:
            return None
        for pr in open_prs:
            head = str(pr.get("headRefName") or "").strip()
            if own_branch and head == own_branch:
                continue
            pr_comps = {
                str(c).strip().lower() for c in (pr.get("components") or []) if str(c).strip()
            }
            if pr_comps:
                overlap = target_comps & pr_comps
                if overlap and len(overlap) * 2 >= min(len(target_comps), len(pr_comps)):
                    return pr
            title_l = str(pr.get("title") or "").lower()
            if len(target_comps) == 1:
                only = next(iter(target_comps))
                if re.search(rf"(?<![a-z0-9._-]){re.escape(only)}(?![a-z0-9._-])", title_l):
                    return pr
        return None

    comp = (job.component or "").strip()
    if not comp:
        return None
    comp_l = comp.lower()
    slug = _component_slug(comp)
    branch_re = (
        re.compile(rf"^hawkeye/update-{re.escape(slug)}-v?[0-9]") if slug else None
    )
    comp_re = re.compile(rf"(?<![a-z0-9._-]){re.escape(comp_l)}(?![a-z0-9._-])")

    for pr in open_prs:
        head = str(pr.get("headRefName") or "").strip()
        if own_branch and head == own_branch:
            continue
        pr_comps = {
            str(c).strip().lower() for c in (pr.get("components") or []) if str(c).strip()
        }
        if comp_l in pr_comps:
            return pr
        if branch_re and branch_re.match(head.lower()):
            return pr
        title_l = str(pr.get("title") or "").lower()
        is_dep_pr = any(
            tok in title_l
            for tok in ("chore(deps)", "bump ", "actualizar ", "update ", "deps:", "dependencies")
        )
        if is_dep_pr and comp_re.search(title_l):
            return pr
    return None


def summarize_diff_stats(diff_text: str | None) -> tuple[int, int, int]:
    """Return (files_changed, insertions, deletions) from a unified git diff."""
    if not diff_text:
        return (0, 0, 0)
    files = 0
    ins = 0
    dels = 0
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            files += 1
        elif line.startswith("+") and not line.startswith("+++ "):
            ins += 1
        elif line.startswith("-") and not line.startswith("--- "):
            dels += 1
    return (files, ins, dels)


_COUPLED_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}
_COUPLED_SKIP_FILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "cargo.lock",
    "go.sum",
}
_GENERIC_COMP_PARTS = {
    "test",
    "tests",
    "testing",
    "core",
    "cli",
    "sdk",
    "client",
    "server",
    "plugin",
    "types",
    "ui",
    "common",
    "utils",
}


def _extract_component_tokens(component: str) -> list[str]:
    raw = component.strip().lower()
    if not raw:
        return []
    # Strip container registry prefix if present (e.g. mcr.microsoft.com/playwright -> playwright)
    if "/" in raw and not raw.startswith("@"):
        first = raw.split("/", 1)[0]
        if "." in first or ":" in first or first in ("library", "docker.io"):
            raw = raw.rsplit("/", 1)[-1]
    parts = [p for p in re.split(r"[@/_.-]+", raw) if len(p) >= 3]
    specific = [p for p in parts if p not in _GENERIC_COMP_PARTS]
    return specific or parts


def _extract_core_version(version: str | None) -> str | None:
    if not version:
        return None
    v = version.strip().lstrip("vV")
    m = re.match(r"^(\d+\.\d+(?:\.\d+)?)", v)
    if not m:
        return None
    return m.group(1)


def _is_coupled_candidate_file(rel_path: str, file_name: str) -> bool:
    low_name = file_name.lower()
    if low_name in _COUPLED_SKIP_FILES:
        return False
    low_rel = rel_path.lower()
    if low_rel.startswith(".github/workflows/") and low_name.endswith((".yml", ".yaml")):
        return True
    if low_name in ("makefile", "gnumakefile", ".gitlab-ci.yml", "package.json", "pyproject.toml"):
        return True
    if low_name.startswith("dockerfile") or "compose" in low_name and low_name.endswith((".yml", ".yaml")):
        return True
    if low_name.endswith((".mk", ".sh", ".env", ".env.example")) or "versions.env" in low_name:
        return True
    return False


def find_coupled_version_references(
    repo_root: Path,
    component: str,
    from_version: str | None,
    diff_text: str = "",
    *,
    max_results: int = 10,
) -> list[dict[str, Any]]:
    """Scan automation/infra files in `repo_root` for untouched references coupling `component` + `from_version`."""
    core_ver = _extract_core_version(from_version)
    tokens = _extract_component_tokens(component)
    if not core_ver or not tokens or not repo_root.is_dir():
        return []

    modified_files = {
        m.group(1).strip().removeprefix("./")
        for m in _DIFF_FILE_RE.finditer(diff_text or "")
        if m.group(1).strip()
    }
    ver_re = re.compile(rf"(?<![0-9.])v?{re.escape(core_ver)}(?![0-9])", re.IGNORECASE)
    tok_res = [re.compile(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", re.IGNORECASE) for t in tokens]

    findings: list[dict[str, Any]] = []
    stack = [repo_root]
    while stack and len(findings) < max_results:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name not in _COUPLED_SKIP_DIRS:
                    stack.append(entry)
                continue
            rel = str(entry.relative_to(repo_root))
            if rel in modified_files or not _is_coupled_candidate_file(rel, entry.name):
                continue
            try:
                if entry.stat().st_size > 200_000:
                    continue
                content = entry.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if core_ver not in content:
                continue
            for idx, line in enumerate(content.splitlines(), start=1):
                if ver_re.search(line) and any(tr.search(line) for tr in tok_res):
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "component": component,
                            "version": core_ver,
                            "snippet": line.strip()[:160],
                        }
                    )
                    if len(findings) >= max_results:
                        break
    return findings


def _cve_reference_url(vuln_id: str) -> str:
    vid = vuln_id.strip()
    if vid.upper().startswith("CVE-"):
        return f"https://www.cve.org/CVERecord?id={vid}"
    if vid.upper().startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    return f"https://osv.dev/vulnerability/{vid}"


def effective_wait_workflow(repo: Path, configured: str | None) -> str | None:
    """Resolve post-merge build workflow strictly from deploy.wait_workflow."""
    _ = repo
    if configured:
        clean = configured.strip()
        return None if clean.lower() == "none" else clean
    return None


def parse_post_merge_runs(
    runs: list[dict[str, Any]],
    workflow: str,
    *,
    merged_at: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Summarize post-merge workflow runs (e.g. main image build) for a merge commit."""
    if not runs:
        if merged_at:
            try:
                dt = datetime.fromisoformat(merged_at.replace("Z", "+00:00"))
                age = (now_ts if now_ts is not None else time.time()) - dt.timestamp()
                if age < 45:
                    return {
                        "workflow": workflow,
                        "state": "pending",
                        "status": "queued",
                        "conclusion": None,
                        "url": None,
                        "name": workflow,
                    }
            except ValueError:
                pass
        return {
            "workflow": workflow,
            "state": "none",
            "status": None,
            "conclusion": None,
            "url": None,
            "name": workflow,
        }

    run = runs[0]
    st = str(run.get("status") or "").lower()
    conc = str(run.get("conclusion") or "").lower()
    if st != "completed":
        state = "pending"
    elif conc in ("success", "neutral", "skipped"):
        state = "passed"
    else:
        state = "failed"
    return {
        "workflow": workflow,
        "state": state,
        "status": st or None,
        "conclusion": conc or None,
        "url": run.get("url"),
        "name": run.get("name") or run.get("displayTitle") or workflow,
    }
