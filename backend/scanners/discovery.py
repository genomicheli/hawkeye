from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from backend.settings import HAWKEYE_APP_ROOT, WorkspaceEntry

PROJECTS_ROOT = Path(os.environ.get("HAWKEYE_PROJECTS_DIR", str(Path.home() / "Projects")))

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".kotlin",
    ".mypy_cache",
    ".next",
    ".nuxt",
    "target",
    "vendor",
    "test-results",
    "playwright-report",
}

GitHostKind = Literal["github", "gitlab", "local", "other"]

_REMOTE_RE = re.compile(
    r"^(?:https?://|ssh://(?:[^@]+@)?|git@)(?P<host>[^/:]+)(?::\d+)?[/:](?P<path>.+?)(?:\.git)?/?$"
)


@dataclass
class DiscoveredProject:
    name: str
    path: Path
    is_composite: bool = False
    subprojects: list[Path] = field(default_factory=list)
    git_branch: str | None = None
    git_last_commit: str | None = None
    git_last_commit_date: str | None = None
    git_remote_url: str | None = None
    git_host: GitHostKind = "local"
    git_owners: list[str] = field(default_factory=list)
    internal_prefixes: tuple[str, ...] = ()
    workspace_root: Path | None = None


def _run_git(repo_path: Path, args: list[str]) -> str | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_path), *args],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0:
            val = res.stdout.strip()
            return val or None
    except Exception:
        return None
    return None


def parse_git_remote_url(raw_url: str | None) -> tuple[GitHostKind, str | None]:
    """Extract (host_kind, owner_lowercase) from an SSH or HTTPS git remote URL."""
    if not raw_url:
        return "local", None
    m = _REMOTE_RE.match(raw_url.strip())
    if not m:
        return "other", None
    host = m.group("host").lower()
    path_parts = [p for p in m.group("path").split("/") if p]
    owner = path_parts[0].lower() if len(path_parts) >= 2 else None
    if host == "github.com" or host.endswith(".github.com"):
        return "github", owner
    if host == "gitlab.com" or "gitlab" in host:
        return "gitlab", owner
    return "other", owner


def infer_internal_prefixes_from_remotes(remotes: list[tuple[GitHostKind, str | None]]) -> tuple[str, ...]:
    """Derive container registry prefixes owned by the project's git org/user (no hardcoded orgs)."""
    prefixes: list[str] = []
    seen: set[str] = set()
    for host_kind, owner in remotes:
        if not owner:
            continue
        if host_kind == "github":
            pref = f"ghcr.io/{owner}/"
        elif host_kind == "gitlab":
            pref = f"registry.gitlab.com/{owner}/"
        else:
            continue
        if pref not in seen:
            seen.add(pref)
            prefixes.append(pref)
    return tuple(prefixes)


def _git_metadata(path: Path) -> tuple[str | None, str | None, str | None, str | None, GitHostKind, str | None]:
    if not (path / ".git").exists():
        return None, None, None, None, "local", None
    branch = _run_git(path, ["rev-parse", "--abbrev-ref", "HEAD"])
    commit_hash = _run_git(path, ["log", "-1", "--format=%h"])
    commit_date = _run_git(path, ["log", "-1", "--format=%cI"])
    remote_url = _run_git(path, ["remote", "get-url", "origin"])
    host_kind, owner = parse_git_remote_url(remote_url)
    return branch, commit_hash, commit_date, remote_url, host_kind, owner


def _build_project_for_dir(
    entry: Path,
    workspace_root: Path,
    *,
    force_single: bool = False,
) -> DiscoveredProject:
    has_own_git = (entry / ".git").exists()
    child_git_repos = (
        []
        if (force_single or has_own_git)
        else [
            child
            for child in sorted(entry.iterdir(), key=lambda p: p.name.lower())
            if child.is_dir() and not child.name.startswith(".") and (child / ".git").exists()
        ]
    )

    is_composite = (not has_own_git) and len(child_git_repos) > 0
    if is_composite:
        latest_date: str | None = None
        latest_commit: str | None = None
        branches: set[str] = set()
        remotes: list[tuple[GitHostKind, str | None]] = []
        first_remote_url: str | None = None
        hosts: set[GitHostKind] = set()
        owners: list[str] = []
        for sub in child_git_repos:
            b, h, d, rurl, rhost, rowner = _git_metadata(sub)
            if b:
                branches.add(b)
            if d and (latest_date is None or d > latest_date):
                latest_date = d
                latest_commit = f"{sub.name}@{h}" if h else sub.name
            if rurl and not first_remote_url:
                first_remote_url = rurl
            hosts.add(rhost)
            remotes.append((rhost, rowner))
            if rowner and rowner not in owners:
                owners.append(rowner)

        host_kind: GitHostKind = (
            "github"
            if "github" in hosts
            else ("gitlab" if "gitlab" in hosts else ("other" if "other" in hosts else "local"))
        )
        return DiscoveredProject(
            name=entry.name,
            path=entry,
            is_composite=True,
            subprojects=child_git_repos,
            git_branch=", ".join(sorted(branches)) if branches else None,
            git_last_commit=latest_commit,
            git_last_commit_date=latest_date,
            git_remote_url=first_remote_url,
            git_host=host_kind,
            git_owners=owners,
            internal_prefixes=infer_internal_prefixes_from_remotes(remotes),
            workspace_root=workspace_root,
        )

    branch, commit_hash, commit_date, remote_url, host_kind, owner = _git_metadata(entry)
    owners = [owner] if owner else []
    return DiscoveredProject(
        name=entry.name,
        path=entry,
        is_composite=False,
        subprojects=[],
        git_branch=branch,
        git_last_commit=commit_hash,
        git_last_commit_date=commit_date,
        git_remote_url=remote_url,
        git_host=host_kind,
        git_owners=owners,
        internal_prefixes=infer_internal_prefixes_from_remotes([(host_kind, owner)]),
        workspace_root=workspace_root,
    )


def discover_projects_from_workspaces(
    workspaces: list[WorkspaceEntry],
    ignored_projects: set[str] | None = None,
) -> list[DiscoveredProject]:
    """Discover repositories across one or more directories or standalone repository paths."""
    ignored = {x.strip().lower() for x in (ignored_projects or set()) if x.strip()}
    self_root = HAWKEYE_APP_ROOT.resolve()
    projects: list[DiscoveredProject] = []
    seen_paths: set[Path] = set()
    used_names: set[str] = set()

    def _register(proj: DiscoveredProject) -> None:
        resolved = proj.path.resolve()
        if resolved in seen_paths:
            return
        if proj.name.lower() in ignored:
            return
        seen_paths.add(resolved)
        # Disambiguate colliding folder names across different workspaces
        if proj.name in used_names:
            parent_tag = proj.path.parent.name or "ws"
            candidate = f"{proj.name} ({parent_tag})"
            idx = 2
            while candidate in used_names:
                candidate = f"{proj.name} ({parent_tag}-{idx})"
                idx += 1
            proj.name = candidate
        used_names.add(proj.name)
        projects.append(proj)

    for ws in workspaces:
        root = Path(ws.path).expanduser()
        if not root.exists() or not root.is_dir():
            continue
        resolved_root = root.resolve()

        is_single_repo = ws.mode == "repo" or (ws.mode == "auto" and (resolved_root / ".git").exists())
        if is_single_repo:
            if resolved_root == self_root:
                continue
            _register(_build_project_for_dir(resolved_root, resolved_root, force_single=True))
            continue

        for entry in sorted(resolved_root.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if entry.resolve() == self_root:
                continue
            _register(_build_project_for_dir(entry, resolved_root))

    return projects


def discover_projects(root: Path = PROJECTS_ROOT) -> list[DiscoveredProject]:
    """Discover all repositories and multi-repo stacks under a single root directory."""
    return discover_projects_from_workspaces([WorkspaceEntry(path=str(root), mode="directory")])


def walk_project_files(base: Path, max_depth: int = 5) -> list[Path]:
    """Walk files inside a project while pruning ignored directories."""
    results: list[Path] = []
    base_depth = len(base.parts)
    for current_root, dirs, files in os.walk(base):
        curr_path = Path(current_root)
        depth = len(curr_path.parts) - base_depth
        # Prune ignored directories and deep trees (keep .github for workflow scanning)
        dirs[:] = [
            d
            for d in dirs
            if d not in IGNORED_DIRS and d != ".git" and depth < max_depth
        ]
        for fname in files:
            results.append(curr_path / fname)
    return results


def subproject_of(project: DiscoveredProject, file_path: Path) -> str | None:
    if not project.is_composite:
        return None
    try:
        rel = file_path.relative_to(project.path)
        if len(rel.parts) >= 2:
            return rel.parts[0]
    except ValueError:
        pass
    return None
