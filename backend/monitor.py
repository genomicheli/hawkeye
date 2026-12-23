from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections import deque
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import httpx
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from backend.cache import HawkeyeCache
from backend.contract import (
    IgnoredCveRule,
    RepoContract,
    canonical_component_name,
    is_iso_date_expired,
    iso_date_days_left,
    remove_vex_rule_from_yaml,
    render_hawkeye_yaml,
    resolve_repo_contract,
    upsert_vex_rule_in_yaml,
)
from backend.doctor import run_environment_doctor
from backend.executor import WORKTREE_BASE, UpdateExecutor
from backend.models import ProjectReport, VersionDriftItem, VersionDriftOccurrence, VexRuleStatus
from backend.scaffolder import scaffold_hawkeye_yaml
from backend.scanners.changelog import fetch_changelog_report
from backend.scanners.cve_fetcher import fetch_official_cve_record
from backend.scanners.deps import (
    _compare_versions,
    detect_dependency_peer_conflicts,
    enrich_dependencies_latest,
    parse_lockfile_transitive_packages,
    parse_project_dependencies,
)
from backend.scanners.discovery import (
    IGNORED_DIRS,
    PROJECTS_ROOT,
    DiscoveredProject,
    discover_projects_from_workspaces,
)
from backend.scanners.docker import (
    assess_docker_migration,
    docker_tag_risk,
    enrich_docker_releases,
    normalize_docker_tag,
    parse_project_docker_images,
)
from backend.scanners.eol import enrich_docker_eol
from backend.scanners.oci_os import scan_oci_image_os_layers
from backend.scanners.vulns import enrich_vulnerabilities
from backend.settings import (
    HAWKEYE_APP_ROOT,
    HawkeyeSettings,
    WorkspaceEntry,
    compact_home_path,
    default_settings_from_env,
    normalize_workspace_path,
)

WATCHED_FILE_RE = re.compile(
    r"^(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|"
    r"pyproject\.toml|requirements.*\.txt|uv\.lock|poetry\.lock|"
    r"go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|"
    r"Dockerfile.*|(?:docker-)?compose(?:\.[^.]+)?\.ya?ml|versions\.env|\.env(?:\.example)?)$",
    re.IGNORECASE,
)


def is_release_in_cooldown(
    published_iso: str | None, cooldown_days: int, now: datetime | None = None
) -> bool:
    """Return True when a release was published more recently than `cooldown_days` ago."""
    if cooldown_days <= 0 or not published_iso:
        return False
    try:
        dt = datetime.fromisoformat(published_iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
    except ValueError:
        return False
    ref = now or datetime.now(UTC)
    return (ref - dt) < timedelta(days=cooldown_days)

REFRESH_INTERVAL_SECONDS = int(os.environ.get("HAWKEYE_REFRESH_SECONDS", "900"))


class _ManifestWatcher(FileSystemEventHandler):
    """Watches a workspace root (directory of repos or standalone repo) for manifest edits."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        callback: Any,
        root: Path,
        *,
        is_single_repo: bool = False,
        project_name: str | None = None,
    ) -> None:
        self._loop = loop
        self._callback = callback
        self._root = root.resolve()
        self._is_single_repo = is_single_repo
        self._project_name = project_name or self._root.name
        self._self_root = HAWKEYE_APP_ROOT.resolve()

    def _handle(self, src_path: str) -> None:
        p = Path(src_path)
        is_gha_wf = (
            p.suffix.lower() in (".yml", ".yaml")
            and p.parent.name == "workflows"
            and p.parent.parent.name == ".github"
        )
        if not is_gha_wf and not WATCHED_FILE_RE.match(p.name):
            return
        try:
            resolved = p.resolve()
            if resolved == self._self_root or self._self_root in resolved.parents:
                return
            rel = resolved.relative_to(self._root)
        except ValueError:
            return
        if not rel.parts:
            return
        if any(part in IGNORED_DIRS for part in rel.parts):
            return
        if self._is_single_repo:
            self._loop.call_soon_threadsafe(self._callback, self._project_name, str(rel))
            return
        top = rel.parts[0]
        if top.startswith("."):
            return
        self._loop.call_soon_threadsafe(self._callback, top, str(rel))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(str(event.src_path))

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(str(event.src_path))


class HawkeyeMonitor:
    """Real-time monitor coordinating repo scans, fs watching, periodic checks, and SSE."""

    def __init__(self, projects_root: Path | None = None, cache: HawkeyeCache | None = None) -> None:
        self.cache = cache or HawkeyeCache()
        self.settings: HawkeyeSettings = self._load_settings(projects_root)
        self.projects_root: Path = (
            Path(self.settings.workspaces[0].path)
            if self.settings.workspaces
            else (projects_root or PROJECTS_ROOT)
        )
        self.projects: dict[str, ProjectReport] = {}
        self.scanning: bool = False
        self.scanning_target: str | None = None
        self.scan_current: int = 0
        self.scan_total: int = 0
        self.last_scan_errors: list[str] = []
        self.last_full_scan: str | None = None
        self.activity_log: deque[dict[str, Any]] = deque(maxlen=40)
        self.pr_statuses: dict[str, dict[str, Any]] = {}
        self._pr_status_fetched_at: dict[str, float] = {}
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._scan_lock = asyncio.Lock()
        self._observer: Observer | None = None
        self._periodic_task: asyncio.Task[None] | None = None
        self._pr_watch_task: asyncio.Task[None] | None = None
        self._debounce_tasks: dict[str, asyncio.Task[None]] = {}
        self._http: httpx.AsyncClient | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.executor = UpdateExecutor(
            cache=self.cache,
            on_broadcast=self._broadcast,
            on_activity=self._record_event,
        )

        # Hydrate immediately from SQLite snapshot so UI has instant data
        for payload in self.cache.load_all_projects():
            try:
                rep = ProjectReport(**payload)
                if Path(rep.path).exists():
                    rep.version_drifts = self.compute_version_drifts(rep)
                    self._apply_pins_to_report(rep)
                self.projects[rep.name] = rep
                if rep.last_scanned and (
                    self.last_full_scan is None or rep.last_scanned > self.last_full_scan
                ):
                    self.last_full_scan = rep.last_scanned
            except Exception:
                continue

    def _load_settings(self, explicit_root: Path | None) -> HawkeyeSettings:
        if explicit_root is not None:
            return default_settings_from_env(fallback_root=explicit_root)
        saved = self.cache.get_setting("global")
        if isinstance(saved, dict):
            try:
                return HawkeyeSettings.model_validate(saved)
            except Exception:
                pass
        return default_settings_from_env()

    def _discover(self) -> list[DiscoveredProject]:
        return discover_projects_from_workspaces(
            self.settings.workspaces,
            ignored_projects=set(self.settings.ignored_projects),
        )

    def _projects_root_label(self) -> str:
        ws = self.settings.workspaces
        if not ws:
            return "Sin workspaces"
        if len(ws) == 1:
            return ws[0].label or compact_home_path(ws[0].path)
        return f"{len(ws)} workspaces"

    def _start_fs_watchers(self) -> None:
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=2)
            except Exception:
                pass
            self._observer = None
        if not self._loop:
            return
        try:
            obs = Observer()
            watched: list[str] = []
            for ws in self.settings.workspaces:
                root = Path(ws.path).expanduser()
                if not root.is_dir():
                    continue
                is_single = ws.mode == "repo" or (ws.mode == "auto" and (root / ".git").exists())
                handler = _ManifestWatcher(
                    self._loop,
                    self._on_fs_change,
                    root,
                    is_single_repo=is_single,
                    project_name=root.name,
                )
                obs.schedule(handler, str(root), recursive=True)
                watched.append(compact_home_path(str(root)))
            if watched:
                obs.daemon = True
                obs.start()
                self._observer = obs
                self._record_event(
                    "watcher_ready",
                    f"Observando cambios en {', '.join(watched)}",
                )
        except Exception as exc:
            self._record_event("watcher_warn", f"Watcher FS deshabilitado: {exc}")

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._http = httpx.AsyncClient(
            headers={"User-Agent": "Hawkeye-Dependency-Monitor/2.0 (+local)"},
            follow_redirects=True,
        )
        self._start_fs_watchers()

        # Trigger initial scan in background if cache is empty or stale
        self.executor.start()
        asyncio.create_task(self.scan_all(force=False))
        self._periodic_task = asyncio.create_task(self._periodic_loop())
        self._pr_watch_task = asyncio.create_task(self._pr_ci_watch_loop())

    async def stop(self) -> None:
        await self.executor.stop()
        if self._periodic_task:
            self._periodic_task.cancel()
        if self._pr_watch_task:
            self._pr_watch_task.cancel()
        for t in self._debounce_tasks.values():
            t.cancel()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)
        if self._http:
            await self._http.aclose()

    def subscribe(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=2000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self._subscribers.discard(q)

    def _broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        msg = f"event: {event_type}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        for q in list(self._subscribers):
            if q.full():
                # Never drop a live subscriber silently; evict the oldest buffered message instead
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    def _record_event(self, kind: str, message: str, project: str | None = None) -> None:
        entry = {
            "ts": datetime.now(UTC).isoformat(),
            "kind": kind,
            "message": message,
            "project": project,
        }
        self.activity_log.appendleft(entry)
        self._broadcast("activity", entry)

    def _on_fs_change(self, project_name: str, rel_file: str) -> None:
        existing = self._debounce_tasks.get(project_name)
        if existing and not existing.done():
            existing.cancel()

        async def _delayed() -> None:
            await asyncio.sleep(1.5)
            self._record_event(
                "fs_change",
                f"Cambio detectado en {rel_file}; re-escaneando {project_name}",
                project=project_name,
            )
            await self.scan_single(project_name)

        self._debounce_tasks[project_name] = asyncio.create_task(_delayed())

    async def _periodic_loop(self) -> None:
        while True:
            await asyncio.sleep(max(60, self.settings.scan_interval_seconds))
            self._record_event("scheduled", "Ejecutando chequeo periódico programado")
            await self.scan_all(force=False)

    def record_pr_status(self, job_id: str, status: dict[str, Any]) -> None:
        prev = self.pr_statuses.get(job_id)
        self.pr_statuses[job_id] = status
        self._pr_status_fetched_at[job_id] = time.monotonic()
        if prev != status:
            self._broadcast("pr_status", {"job_id": job_id, "status": status})

    async def _poll_watched_pr_statuses_once(self) -> None:
        now_m = time.monotonic()
        now_dt = datetime.now(UTC)
        targets: list[str] = []
        for j in list(self.executor.jobs.values()):
            if not j.pr_url:
                continue
            cached = self.pr_statuses.get(j.id)
            age_s = now_m - self._pr_status_fetched_at.get(j.id, 0.0)
            if j.status == "pr_opened":
                ci_st = cached.get("ci_state") if isinstance(cached, dict) else None
                if cached is None or ci_st == "pending":
                    targets.append(j.id)
                elif ci_st == "no_checks":
                    # Recently opened PRs (< 3 min) poll every 10s while GitHub registers checks
                    try:
                        created_dt = datetime.fromisoformat(j.created_at.replace("Z", "+00:00"))
                        is_fresh = (now_dt - created_dt).total_seconds() < 180
                    except Exception:
                        is_fresh = False
                    if is_fresh or age_s >= 45.0:
                        targets.append(j.id)
                elif age_s >= 45.0:
                    targets.append(j.id)
            elif j.status == "merged" and not j.deploy_not_needed:
                pm = cached.get("post_merge_ci") if isinstance(cached, dict) else None
                is_stale_open = isinstance(cached, dict) and cached.get("pr_state") != "MERGED"
                if is_stale_open or (isinstance(pm, dict) and pm.get("state") == "pending"):
                    targets.append(j.id)
                elif cached is None:
                    ts_raw = j.finished_at or j.created_at
                    try:
                        dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                        is_recent = (now_dt - dt).total_seconds() <= 86400
                    except Exception:
                        is_recent = True
                    if is_recent:
                        targets.append(j.id)

        for job_id in targets[:6]:
            try:
                st = await self.executor.get_pr_status(job_id)
                self.record_pr_status(job_id, st)
            except Exception:
                self._pr_status_fetched_at[job_id] = time.monotonic()

    async def _pr_ci_watch_loop(self) -> None:
        await asyncio.sleep(2.0)
        while True:
            try:
                await self._poll_watched_pr_statuses_once()
            except Exception:
                pass
            await asyncio.sleep(10.0)

    def _collect_pin_map(self, project_name: str, base_path: Path, subprojects: list[str]) -> dict[tuple[str | None, str, str], str]:
        """Merge pins from .hawkeye.yml contracts and SQLite pinned_rules."""
        pin_map: dict[tuple[str | None, str, str], str] = {}

        # 1. Pins declared in .hawkeye.yml
        targets: list[tuple[str | None, Path]] = (
            [(sp, base_path / sp) for sp in subprojects] if subprojects else [(None, base_path)]
        )
        for sp, rpath in targets:
            c = resolve_repo_contract(rpath, sp or project_name)
            for p in c.pinned:
                kind = "docker" if p.get("kind") == "docker" else "dep"
                comp = p.get("component", "").lower()
                if comp:
                    pin_map[(sp, kind, comp)] = p.get("reason") or "Fijado en .hawkeye.yml"

        # 2. Local SQLite pins (can override reason or apply wildcard subproject=None)
        for p in self.cache.list_pins(project=project_name):
            pin_map[(p["subproject"], p["kind"], p["component"].lower())] = p["reason"]

        return pin_map

    def _apply_pins_to_report(self, report: ProjectReport) -> None:
        pin_map = self._collect_pin_map(report.name, Path(report.path), report.subprojects)

        def _find_pin(sub: str | None, kind: str, comp: str) -> str | None:
            low = comp.lower()
            if (sub, kind, low) in pin_map:
                return pin_map[(sub, kind, low)]
            if (None, kind, low) in pin_map:
                return pin_map[(None, kind, low)]
            return None

        pinned_count = 0
        for d in report.dependencies:
            reason = _find_pin(d.subproject, "dep", d.name)
            if reason is not None:
                d.pinned = True
                d.pin_reason = reason
                d.status = "pinned"
                d.risk = "FIJADA"
                pinned_count += 1
            else:
                d.pinned = False
                d.pin_reason = None
                if d.latest_version:
                    st, rk = _compare_versions(d.current_version, d.latest_version)
                    d.status = st  # type: ignore[assignment]
                    d.risk = rk
                else:
                    d.status = "unknown"
                    d.risk = "DESCONOCIDO"

        for img in report.docker_images:
            if img.status == "internal":
                continue
            reason = _find_pin(img.subproject, "docker", img.image)
            if reason is not None:
                img.pinned = True
                img.pin_reason = reason
                img.status = "pinned"
                img.risk = "FIJADA"
                pinned_count += 1
            else:
                img.pinned = False
                img.pin_reason = None
                if img.latest_tag and img.latest_tag != img.current_tag:
                    img.status = "outdated"
                    img.risk = docker_tag_risk(img.current_tag, img.latest_tag)
                elif img.latest_tag == img.current_tag:
                    img.status = "up_to_date"
                    img.risk = "AL_DIA"
                else:
                    img.status = "unknown"
                    img.risk = "DESCONOCIDO"

        # 2. Apply .hawkeye.yml v2 contracts: policy (lts_only / allow_major), groups, migrations, VEX security
        contract_targets: list[tuple[str | None, Path]] = (
            [(sp, Path(report.path) / sp) for sp in report.subprojects]
            if report.subprojects
            else [(None, Path(report.path))]
        )
        contracts_by_sub: dict[str | None, RepoContract] = {
            sp: resolve_repo_contract(rpath, sp or report.name)
            for sp, rpath in contract_targets
        }

        def _contract_for(sub: str | None) -> RepoContract | None:
            return contracts_by_sub.get(sub) or contracts_by_sub.get(None)

        def _is_lts_tag(canon: str, tag: str) -> bool:
            norm = normalize_docker_tag(tag)
            if not norm or not norm[1]:
                return True
            major = norm[1][0]
            if canon == "node":
                return major % 2 == 0
            if canon in {"eclipse-temurin", "amazoncorretto"}:
                return major in {8, 11, 17, 21, 25, 29}
            return True

        def _major_allowed(policy: Any, canon: str) -> bool:
            if policy.allow_major is True:
                return True
            if policy.allow_major is False:
                return False
            if isinstance(policy.allow_major, list):
                return any(canonical_component_name(x) == canon for x in policy.allow_major)
            return True

        def _is_ignored_path(c: RepoContract | None, sub: str | None, rel_path: str | None) -> bool:
            if c is None or not c.policy.ignore_paths or not rel_path:
                return False
            p = rel_path
            if sub and p.startswith(f"{sub}/"):
                p = p[len(sub) + 1 :]
            for pat in c.policy.ignore_paths:
                norm_pat = pat.rstrip("/")
                if norm_pat.endswith("/**"):
                    prefix = norm_pat[:-3]
                    if p == prefix or p.startswith(f"{prefix}/"):
                        return True
                elif fnmatch(p, norm_pat) or fnmatch(p, f"*/{norm_pat}"):
                    return True
            return False

        # Filter out paths explicitly excluded via policy.ignore_paths in .hawkeye.yml v2
        report.dependencies = [
            d for d in report.dependencies
            if not _is_ignored_path(_contract_for(d.subproject), d.subproject, d.manifest_file)
        ]
        report.docker_images = [
            img for img in report.docker_images
            if not _is_ignored_path(_contract_for(img.subproject), img.subproject, img.source_file)
        ]

        for img in report.docker_images:
            if img.status == "internal":
                continue
            c = _contract_for(img.subproject)
            canon = canonical_component_name(img.image)

            # Reset group & cooldown metadata before re-applying
            img.group_name = None
            img.group_atomic = False
            img.group_members = []
            img.cooldown_skipped_tag = None
            img.cooldown_days_applied = 0

            effective_cooldown = (
                c.policy.cooldown_days
                if (c is not None and c.policy.cooldown_days > 0)
                else self.settings.default_cooldown_days
            )

            if not img.pinned and img.newer_tags:
                filtered_tags = list(img.newer_tags)
                if c is not None:
                    lts_set = {canonical_component_name(x) for x in c.policy.lts_only}
                    cur_n = normalize_docker_tag(img.current_tag)
                    if canon in lts_set:
                        filtered_tags = [t for t in filtered_tags if _is_lts_tag(canon, t)]
                    if not _major_allowed(c.policy, canon) and cur_n and cur_n[1]:
                        cur_maj = cur_n[1][0]
                        filtered_tags = [
                            t
                            for t in filtered_tags
                            if (nt := normalize_docker_tag(t)) is not None and nt[1][0] == cur_maj
                        ]
                if effective_cooldown > 0 and filtered_tags:
                    newest_before_cd = filtered_tags[0]
                    mature_tags = [
                        t
                        for t in filtered_tags
                        if not is_release_in_cooldown(img.tag_published_at.get(t), effective_cooldown)
                    ]
                    if len(mature_tags) < len(filtered_tags):
                        img.cooldown_skipped_tag = newest_before_cd
                        img.cooldown_days_applied = effective_cooldown
                        filtered_tags = mature_tags
                if filtered_tags != img.newer_tags:
                    img.newer_tags = filtered_tags
                    if filtered_tags:
                        img.latest_tag = filtered_tags[0]
                        img.status = "outdated"
                        img.risk = docker_tag_risk(img.current_tag, filtered_tags[0])
                    else:
                        img.latest_tag = img.current_tag
                        img.status = "up_to_date"
                        img.risk = "AL_DIA"

            # Recompute built-in migration classification after policy filtering
            req_m, m_reason, m_strat, m_test = assess_docker_migration(img)
            img.requires_migration = req_m
            img.migration_reason = m_reason
            img.migration_strategy = m_strat
            img.migration_testable = m_test
            img.migration_runbook = None

            if c is None:
                continue

            # Apply atomic group membership
            for grp in c.groups:
                g_members = [canonical_component_name(x) for x in grp.components]
                if canon in g_members:
                    img.group_name = grp.name
                    img.group_atomic = grp.atomic
                    img.group_members = list(grp.components)
                    break

            # Apply declarative migration rules from .hawkeye.yml (skip dev/test-only Compose services)
            if img.status == "outdated" and img.latest_tag and not img.is_dev_service:
                for rule in c.migrations:
                    if canonical_component_name(rule.component) != canon:
                        continue
                    cur_n = normalize_docker_tag(img.current_tag)
                    lat_n = normalize_docker_tag(img.latest_tag)
                    triggers = rule.trigger == "any"
                    if not triggers and cur_n and lat_n:
                        maj_diff = cur_n[1][0] != lat_n[1][0]
                        min_diff = maj_diff or (
                            len(cur_n[1]) > 1 and len(lat_n[1]) > 1 and cur_n[1][1] != lat_n[1][1]
                        )
                        triggers = maj_diff if rule.trigger == "major" else min_diff
                    if triggers:
                        img.requires_migration = True
                        img.migration_runbook = rule.runbook
                        if rule.test or rule.strategy in {"pg_dumpall_restore", "volume_upgrade_smoke"}:
                            img.migration_testable = True
                            img.migration_strategy = rule.strategy or "custom"
                        if rule.notes:
                            img.migration_reason = rule.notes
                        elif not img.migration_reason:
                            img.migration_reason = f"Migración declarada en .hawkeye.yml ({img.migration_strategy or 'manual'})."
                    break

        # Apply groups & maturity cooldown to dependencies too
        for d in report.dependencies:
            d.group_name = None
            d.group_atomic = False
            d.group_members = []
            d.cooldown_skipped_version = None
            d.cooldown_days_applied = 0
            c = _contract_for(d.subproject)
            effective_cd = (
                c.policy.cooldown_days
                if (c is not None and c.policy.cooldown_days > 0)
                else self.settings.default_cooldown_days
            )
            if not d.pinned and effective_cd > 0 and d.newer_versions:
                newest_before_cd = d.newer_versions[0]
                mature_vers = [
                    v
                    for v in d.newer_versions
                    if not is_release_in_cooldown(d.version_published_at.get(v), effective_cd)
                ]
                if len(mature_vers) < len(d.newer_versions):
                    d.cooldown_skipped_version = newest_before_cd
                    d.cooldown_days_applied = effective_cd
                    d.newer_versions = mature_vers
                    if mature_vers:
                        d.latest_version = mature_vers[0]
                        st, rk = _compare_versions(d.current_version, mature_vers[0])
                        d.status = st  # type: ignore[assignment]
                        d.risk = rk
                    else:
                        d.latest_version = d.current_version
                        d.status = "up_to_date"
                        d.risk = "AL_DIA"
            if c is None:
                continue
            d_canon = canonical_component_name(d.name)
            for grp in c.groups:
                if d_canon in [canonical_component_name(x) for x in grp.components]:
                    d.group_name = grp.name
                    d.group_atomic = grp.atomic
                    d.group_members = list(grp.components)
                    break

        # Apply VEX security.ignore_cves suppressions (only non-expired rules)
        suppressed = 0
        active_ignores: dict[str | None, list[tuple[str, str | None]]] = {}
        vex_statuses: list[VexRuleStatus] = []
        for sp, c in contracts_by_sub.items():
            rules = []
            for ig in c.security.ignore_cves:
                expired = is_iso_date_expired(ig.expires)
                vex_statuses.append(
                    VexRuleStatus(
                        id=ig.id.strip().upper(),
                        component=ig.component,
                        reason=ig.reason,
                        expires=ig.expires,
                        subproject=sp,
                        is_expired=expired,
                        days_left=iso_date_days_left(ig.expires),
                    )
                )
                if not expired:
                    rules.append((ig.id.strip().upper(), canonical_component_name(ig.component) if ig.component else None))
            if rules:
                active_ignores[sp] = rules
        report.vex_rules = vex_statuses

        if active_ignores:
            def _is_suppressed(sub: str | None, comp: str, vuln: Any) -> bool:
                rules = active_ignores.get(sub, []) + (active_ignores.get(None, []) if sub is not None else [])
                if not rules:
                    return False
                ids = {vuln.id.upper()} | ({vuln.cve_id.upper()} if vuln.cve_id else set()) | {a.upper() for a in vuln.aliases}
                c_norm = canonical_component_name(comp)
                for ig_id, ig_comp in rules:
                    if ig_id in ids and (ig_comp is None or ig_comp == c_norm):
                        return True
                return False

            for d in report.dependencies:
                before = len(d.vulnerabilities)
                d.vulnerabilities = [v for v in d.vulnerabilities if not _is_suppressed(d.subproject, d.name, v)]
                suppressed += before - len(d.vulnerabilities)
            for img in report.docker_images:
                before = len(img.vulnerabilities)
                img.vulnerabilities = [v for v in img.vulnerabilities if not _is_suppressed(img.subproject, img.image, v)]
                suppressed += before - len(img.vulnerabilities)
            report.vulnerabilities = [
                v for v in report.vulnerabilities if not _is_suppressed(v.subproject, v.affected_component, v)
            ]
            report.vuln_count = len(report.vulnerabilities)
            report.critical_vuln_count = sum(1 for v in report.vulnerabilities if v.severity == "CRITICAL")
        report.suppressed_vuln_count = suppressed

        detect_dependency_peer_conflicts(Path(report.path), report.dependencies, self.cache)

        risk_order = {"ALTO": 0, "MEDIO": 1, "BAJO": 2, "DESCONOCIDO": 3, "FIJADA": 4, "AL_DIA": 5, "INTERNA": 6}
        report.dependencies.sort(
            key=lambda d: (
                0 if d.vulnerabilities else 1,
                3 if d.peer_blocked else risk_order.get(d.risk, 9),
                d.name.lower(),
            )
        )
        report.docker_images.sort(
            key=lambda i: (0 if i.vulnerabilities else 1, risk_order.get(i.risk, 9), i.image.lower())
        )
        report.outdated_deps_count = sum(
            1 for d in report.dependencies if d.status == "outdated" and not d.peer_blocked
        )
        report.outdated_docker_count = sum(1 for i in report.docker_images if i.status == "outdated")
        report.pinned_count = pinned_count

    @staticmethod
    def compute_version_drifts(report: ProjectReport) -> list[VersionDriftItem]:
        """Detect same library or Docker image pinned at different versions across subprojects/manifests."""
        drifts: list[VersionDriftItem] = []

        dep_buckets: dict[tuple[str, str], list[VersionDriftOccurrence]] = {}
        dep_names: dict[tuple[str, str], str] = {}
        for d in report.dependencies:
            key = (d.ecosystem, d.name.lower())
            dep_names[key] = d.name
            dep_buckets.setdefault(key, []).append(
                VersionDriftOccurrence(
                    subproject=d.subproject,
                    source_file=d.manifest_file,
                    version=d.current_version,
                )
            )
        for key, occs in sorted(dep_buckets.items()):
            distinct = sorted({o.version for o in occs})
            if len(distinct) > 1:
                drifts.append(
                    VersionDriftItem(
                        kind="dep",
                        ecosystem=key[0],
                        component=dep_names[key],
                        versions=distinct,
                        occurrences=occs,
                    )
                )

        img_buckets: dict[str, list[VersionDriftOccurrence]] = {}
        img_names: dict[str, str] = {}
        for img in report.docker_images:
            if img.status == "internal":
                continue
            key = img.image.lower()
            img_names[key] = img.image
            img_buckets.setdefault(key, []).append(
                VersionDriftOccurrence(
                    subproject=img.subproject,
                    source_file=img.version_source or img.source_file,
                    version=img.current_tag,
                )
            )
        for key, occs in sorted(img_buckets.items()):
            distinct = sorted({o.version for o in occs})
            if len(distinct) > 1:
                drifts.append(
                    VersionDriftItem(
                        kind="docker",
                        ecosystem="Docker",
                        component=img_names[key],
                        versions=distinct,
                        occurrences=occs,
                    )
                )

        return drifts

    async def _scan_project(self, proj: DiscoveredProject) -> ProjectReport:
        assert self._http is not None
        deps = parse_project_dependencies(proj)
        transitive_pkgs = parse_lockfile_transitive_packages(proj, deps)
        images = parse_project_docker_images(
            proj,
            extra_internal_prefixes=tuple(self.settings.internal_image_prefixes),
        )

        # Fetch latest versions, Docker releases & EOL dates concurrently
        await asyncio.gather(
            enrich_dependencies_latest(deps, self._http, self.cache),
            enrich_docker_releases(images, self._http, self.cache),
            enrich_docker_eol(images, self._http, self.cache),
        )

        vulns = await enrich_vulnerabilities(
            deps, images, self._http, self.cache, transitive_pkgs=transitive_pkgs
        )

        ecosystems: list[str] = []
        if images:
            ecosystems.append("Docker")
        for eco in sorted({d.ecosystem for d in deps}):
            ecosystems.append(eco)

        crit_vulns = sum(1 for v in vulns if v.severity in ("CRITICAL", "HIGH"))
        trans_vulns = sum(1 for v in vulns if v.is_transitive)
        eol_count = sum(1 for i in images if i.is_eol)

        report = ProjectReport(
            name=proj.name,
            path=str(proj.path),
            workspace_root=str(proj.workspace_root) if proj.workspace_root else None,
            is_composite=proj.is_composite,
            subprojects=[s.name for s in proj.subprojects],
            ecosystems=ecosystems,
            git_branch=proj.git_branch,
            git_last_commit=proj.git_last_commit,
            git_last_commit_date=proj.git_last_commit_date,
            git_remote_url=proj.git_remote_url,
            git_host=proj.git_host,
            git_owners=list(proj.git_owners),
            dependencies=deps,
            docker_images=images,
            vulnerabilities=vulns,
            transitive_packages_scanned=len(transitive_pkgs),
            transitive_vuln_count=trans_vulns,
            eol_count=eol_count,
            vuln_count=len(vulns),
            critical_vuln_count=crit_vulns,
            last_scanned=datetime.now(UTC).isoformat(),
        )
        report.version_drifts = self.compute_version_drifts(report)
        self._apply_pins_to_report(report)
        return report

    async def scan_all(self, force: bool = False) -> None:
        if self._scan_lock.locked():
            return
        async with self._scan_lock:
            if force:
                self.cache.clear_kv()
            self.scanning = True
            self.scanning_target = "todos los repositorios"
            self._broadcast("scan_state", {"scanning": True, "target": self.scanning_target})
            self._record_event("scan_start", f"Iniciando escaneo ({self._projects_root_label()})")

            started = time.monotonic()
            discovered = self._discover()
            self.scan_total = len(discovered)
            self.scan_current = 0
            self.last_scan_errors = []
            active_names = {p.name for p in discovered}
            for stale in list(self.projects.keys()):
                if stale not in active_names:
                    del self.projects[stale]
            self.cache.delete_missing_projects(active_names)

            for idx, proj in enumerate(discovered, start=1):
                self.scan_current = idx
                self.scanning_target = f"{proj.name} ({idx}/{len(discovered)})"
                self._broadcast(
                    "scan_state",
                    {
                        "scanning": True,
                        "target": self.scanning_target,
                        "current": idx,
                        "total": len(discovered),
                    },
                )
                try:
                    report = await self._scan_project(proj)
                    self.projects[proj.name] = report
                    self.cache.save_project(proj.name, report.model_dump())
                    self._broadcast("project_updated", report.model_dump())
                except Exception as exc:
                    msg = f"{proj.name}: {exc}"
                    if len(self.last_scan_errors) < 5:
                        self.last_scan_errors.append(msg)
                    self._record_event("error", f"Error escaneando {msg}", project=proj.name)

            self.last_full_scan = datetime.now(UTC).isoformat()
            self.scanning = False
            self.scanning_target = None
            self.scan_current = 0
            self.scan_total = 0
            elapsed = round(time.monotonic() - started, 1)
            self._record_event(
                "scan_done",
                f"Escaneo completo de {len(discovered)} proyectos en {elapsed}s",
            )
            self._broadcast(
                "scan_state",
                {
                    "scanning": False,
                    "target": None,
                    "current": 0,
                    "total": 0,
                    "last_full_scan": self.last_full_scan,
                    "scan_errors": list(self.last_scan_errors),
                    "summary": self.summary(),
                },
            )

    async def scan_single(self, project_name: str, force: bool = False) -> ProjectReport | None:
        discovered = {p.name: p for p in self._discover()}
        proj = discovered.get(project_name)
        if not proj:
            return None

        async with self._scan_lock:
            if force:
                self.cache.clear_kv()
            self.scanning = True
            self.scanning_target = project_name
            self._broadcast("scan_state", {"scanning": True, "target": project_name})
            try:
                report = await self._scan_project(proj)
                self.projects[proj.name] = report
                self.cache.save_project(proj.name, report.model_dump())
                self._broadcast("project_updated", report.model_dump())
                self._record_event(
                    "project_done",
                    f"{proj.name} actualizado ({report.outdated_docker_count} Docker, {report.outdated_deps_count} libs, {report.vuln_count} CVEs)",
                    project=proj.name,
                )
                return report
            finally:
                self.scanning = False
                self.scanning_target = None
                self._broadcast(
                    "scan_state",
                    {
                        "scanning": False,
                        "target": None,
                        "last_full_scan": self.last_full_scan,
                        "summary": self.summary(),
                    },
                )

    async def get_official_cve(self, vuln_id: str, force_refresh: bool = False) -> dict[str, Any]:
        assert self._http is not None
        record = await fetch_official_cve_record(
            vuln_id, self._http, self.cache, force_refresh=force_refresh
        )
        return record.model_dump()

    async def get_changelog(
        self, ecosystem: str, name: str, from_version: str, to_version: str
    ) -> dict[str, Any]:
        assert self._http is not None
        report = await fetch_changelog_report(
            ecosystem=ecosystem,
            name=name,
            from_version=from_version,
            to_version=to_version,
            client=self._http,
            cache=self.cache,
        )
        return report.model_dump()

    async def scan_docker_os_layers(
        self,
        *,
        image: str,
        tag: str,
        registry: str,
        namespace: str,
        repository: str,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        from backend.scanners.docker import validate_registry_host

        validate_registry_host(registry)
        assert self._http is not None
        report = await scan_oci_image_os_layers(
            image=image,
            tag=tag,
            registry=registry,
            namespace=namespace,
            repository=repository,
            client=self._http,
            cache=self.cache,
            force_refresh=force_refresh,
        )
        return report.model_dump()

    def summary(self) -> dict[str, Any]:
        items = list(self.projects.values())
        return {
            "total_projects": len(items),
            "projects_with_updates": sum(
                1 for p in items if p.outdated_deps_count > 0 or p.outdated_docker_count > 0
            ),
            "outdated_deps_total": sum(p.outdated_deps_count for p in items),
            "outdated_docker_total": sum(p.outdated_docker_count for p in items),
            "vuln_total": sum(p.vuln_count for p in items),
            "critical_vuln_total": sum(p.critical_vuln_count for p in items),
            "last_full_scan": self.last_full_scan,
            "scanning": self.scanning,
            "scanning_target": self.scanning_target,
            "scan_current": self.scan_current,
            "scan_total": self.scan_total,
            "scan_errors": list(self.last_scan_errors),
        }

    def get_settings_payload(self) -> dict[str, Any]:
        ws_view = []
        for ws in self.settings.workspaces:
            p = Path(ws.path).expanduser()
            exists = p.is_dir()
            detected_mode = (
                ws.mode
                if ws.mode != "auto"
                else ("repo" if exists and (p / ".git").exists() else "directory")
            )
            ws_view.append(
                {
                    "path": ws.path,
                    "display_path": compact_home_path(ws.path),
                    "mode": ws.mode,
                    "detected_mode": detected_mode,
                    "label": ws.label,
                    "exists": exists,
                }
            )
        return {
            **self.settings.model_dump(),
            "workspaces_detail": ws_view,
            "projects_root_label": self._projects_root_label(),
        }

    def update_settings(self, new_settings: HawkeyeSettings) -> dict[str, Any]:
        # Deduplicate & normalize workspace paths
        dedup_ws: list[WorkspaceEntry] = []
        seen_paths: set[str] = set()
        for ws in new_settings.workspaces:
            norm = normalize_workspace_path(ws.path)
            if not norm or norm in seen_paths:
                continue
            seen_paths.add(norm)
            dedup_ws.append(WorkspaceEntry(path=norm, mode=ws.mode, label=ws.label))

        cleaned = HawkeyeSettings(
            workspaces=dedup_ws,
            ignored_projects=sorted({x.strip() for x in new_settings.ignored_projects if x.strip()}),
            internal_image_prefixes=sorted(
                {x.strip().lower() for x in new_settings.internal_image_prefixes if x.strip()}
            ),
            scan_interval_seconds=new_settings.scan_interval_seconds,
            default_merge_method=new_settings.default_merge_method,
            default_cooldown_days=new_settings.default_cooldown_days,
            schema_url=(new_settings.schema_url or "").strip() or None,
        )
        self.settings = cleaned
        if cleaned.workspaces:
            self.projects_root = Path(cleaned.workspaces[0].path)
        self.cache.set_setting("global", cleaned.model_dump())
        self._start_fs_watchers()

        # Immediately prune projects no longer in active workspaces
        active_names = {p.name for p in self._discover()}
        for stale in list(self.projects.keys()):
            if stale not in active_names:
                del self.projects[stale]
        self.cache.delete_missing_projects(active_names)

        payload = self.get_settings_payload()
        self._broadcast("settings_updated", payload)
        self._record_event(
            "settings_updated",
            f"Configuración actualizada ({self._projects_root_label()})",
        )
        return payload

    def add_workspace(
        self, raw_path: str, mode: str = "auto", label: str | None = None
    ) -> dict[str, Any]:
        norm = normalize_workspace_path(raw_path)
        if not norm:
            raise ValueError("La ruta del workspace no puede estar vacía.")
        p = Path(norm)
        if not p.exists() or not p.is_dir():
            raise ValueError(f"El directorio no existe: {raw_path}")
        if mode not in ("auto", "directory", "repo"):
            raise ValueError(f"Modo de workspace inválido: {mode}")
        if any(ws.path == norm for ws in self.settings.workspaces):
            return self.get_settings_payload()
        updated = self.settings.model_copy(
            update={
                "workspaces": [
                    *self.settings.workspaces,
                    WorkspaceEntry(path=norm, mode=mode, label=(label or "").strip() or None),  # type: ignore[arg-type]
                ]
            }
        )
        return self.update_settings(updated)

    def remove_workspace(self, raw_path: str) -> dict[str, Any]:
        norm = normalize_workspace_path(raw_path)
        remaining = [ws for ws in self.settings.workspaces if ws.path != norm and ws.path != raw_path]
        if len(remaining) == len(self.settings.workspaces):
            raise ValueError(f"Workspace no encontrado: {raw_path}")
        updated = self.settings.model_copy(update={"workspaces": remaining})
        return self.update_settings(updated)

    async def get_doctor(self) -> dict[str, Any]:
        return await run_environment_doctor(
            settings=self.settings,
            discovered_count=len(self._discover()),
            worktree_base=WORKTREE_BASE,
            active_job_ids=self.executor.active_worktree_job_ids(),
        )

    def snapshot_payload(self) -> dict[str, Any]:
        ordered = sorted(
            self.projects.values(),
            key=lambda p: (
                -p.vuln_count,
                -(p.outdated_docker_count + p.outdated_deps_count),
                p.name.lower(),
            ),
        )
        return {
            "projects_root": str(self.projects_root),
            "projects_root_label": self._projects_root_label(),
            "settings": self.get_settings_payload(),
            "summary": self.summary(),
            "projects": [p.model_dump() for p in ordered],
            "activity": list(self.activity_log),
            "jobs": self.executor.list_jobs()[:50],
            "pr_statuses": dict(self.pr_statuses),
        }

    def resolve_target_repo_path(self, project_name: str, subproject: str | None = None) -> Path:
        proj = self.projects.get(project_name)
        if not proj:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        base = Path(proj.path).resolve()
        if subproject:
            cleaned = subproject.strip()
            if not cleaned or cleaned in (".", "..") or "\\" in cleaned:
                raise ValueError(f"Subproyecto inválido '{subproject}' en '{project_name}'")
            sub = (base / cleaned).resolve()
            if sub == base or not sub.is_relative_to(base):
                raise ValueError(f"Subproyecto fuera de los límites del proyecto '{project_name}'")
            if proj.subprojects and cleaned not in proj.subprojects:
                raise ValueError(f"Subproyecto '{subproject}' no registrado en '{project_name}'")
            if not sub.exists() or not sub.is_dir():
                raise ValueError(f"Subproyecto '{subproject}' no encontrado en '{project_name}'")
            return sub
        return base

    def _historical_jobs_for(self, project_name: str, subproject: str | None) -> list[dict[str, Any]]:
        return [
            j.model_dump()
            for j in self.executor.jobs.values()
            if j.project == project_name and (j.subproject or None) == (subproject or None)
        ]

    def get_project_contracts(self, project_name: str) -> list[dict[str, Any]]:
        proj = self.projects.get(project_name)
        if not proj:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        base = Path(proj.path)
        targets: list[tuple[str | None, Path]] = []
        if proj.is_composite and proj.subprojects:
            for sp in proj.subprojects:
                targets.append((sp, base / sp))
        else:
            targets.append((None, base))

        sql_pins = self.cache.list_pins(project=project_name)
        result: list[dict[str, Any]] = []
        for sp, rpath in targets:
            c: RepoContract = resolve_repo_contract(rpath, sp or project_name)
            merged_pins = {(p["kind"], p["component"].lower()): p for p in c.pinned}
            for p in sql_pins:
                if p["subproject"] in (sp, None):
                    merged_pins[(p["kind"], p["component"].lower())] = {
                        "kind": p["kind"],
                        "component": p["component"],
                        "reason": p["reason"],
                    }
            c.pinned = list(merged_pins.values())
            cfg_file = rpath / ".hawkeye.yml"
            yaml_text = (
                cfg_file.read_text(encoding="utf-8", errors="ignore")
                if cfg_file.exists()
                else scaffold_hawkeye_yaml(
                    rpath,
                    sp or project_name,
                    extra_pins=c.pinned or None,
                    schema_url=self.settings.schema_url,
                    historical_jobs=self._historical_jobs_for(project_name, sp),
                )
            )
            result.append(
                {
                    "subproject": sp,
                    "contract": c.model_dump(),
                    "yaml_preview": yaml_text,
                }
            )
        return result

    def pin_component(
        self, project_name: str, subproject: str | None, kind: str, component: str, reason: str
    ) -> dict[str, Any]:
        report = self.projects.get(project_name)
        if not report:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        rule = self.cache.set_pin(
            project_name, subproject, kind, component, reason.strip() or "Fijado a propósito"
        )
        self._apply_pins_to_report(report)
        self.cache.save_project(project_name, report.model_dump())
        self._broadcast("project_updated", report.model_dump())
        self._broadcast("scan_state", {"scanning": self.scanning, "summary": self.summary()})
        self._record_event(
            "pin_set",
            f"Fijado {component} en {subproject or project_name}: {rule['reason']}",
            project_name,
        )
        return {"rule": rule, "project": report.model_dump()}

    def unpin_component(
        self, project_name: str, subproject: str | None, kind: str, component: str
    ) -> dict[str, Any]:
        report = self.projects.get(project_name)
        if not report:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        self.cache.delete_pin(project_name, subproject, kind, component)

        # Also remove matching pin from .hawkeye.yml if the contract file persisted it
        base = Path(report.path)
        targets = (
            [base / subproject]
            if subproject
            else ([base / sp for sp in report.subprojects] if report.subprojects else [base])
        )
        for rpath in targets:
            cfg_file = rpath / ".hawkeye.yml"
            if not cfg_file.exists():
                continue
            c = resolve_repo_contract(rpath, rpath.name)
            filtered = [
                p
                for p in c.pinned
                if not (p.get("kind") == kind and p.get("component", "").lower() == component.lower())
            ]
            if len(filtered) != len(c.pinned):
                c.pinned = filtered
                cfg_file.write_text(render_hawkeye_yaml(c), encoding="utf-8")

        self._apply_pins_to_report(report)
        self.cache.save_project(project_name, report.model_dump())
        self._broadcast("project_updated", report.model_dump())
        self._broadcast("scan_state", {"scanning": self.scanning, "summary": self.summary()})
        self._record_event(
            "pin_removed",
            f"Desfijado {component} en {subproject or project_name}",
            project_name,
        )
        return {"project": report.model_dump()}

    def add_vex_rule(
        self,
        project_name: str,
        subproject: str | None,
        cve_id: str,
        component: str | None,
        reason: str,
        expires: str | None = None,
    ) -> dict[str, Any]:
        report = self.projects.get(project_name)
        if not report:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        clean_id = cve_id.strip().upper()
        if not clean_id:
            raise ValueError("El identificador de CVE/advisory no puede estar vacío.")
        clean_reason = reason.strip()
        if not clean_reason:
            raise ValueError("Debés indicar una justificación VEX (motivo).")
        clean_exp = (expires or "").strip() or None
        if clean_exp:
            # Validate ISO date format YYYY-MM-DD
            datetime.strptime(clean_exp, "%Y-%m-%d")

        rpath = self.resolve_target_repo_path(project_name, subproject)
        scaffold = (
            scaffold_hawkeye_yaml(
                rpath,
                subproject or project_name,
                schema_url=self.settings.schema_url,
                historical_jobs=self._historical_jobs_for(project_name, subproject),
            )
            if not (rpath / ".hawkeye.yml").exists()
            else None
        )
        rule = IgnoredCveRule(
            id=clean_id,
            component=(component or "").strip() or None,
            reason=clean_reason,
            expires=clean_exp,
        )
        cfg_file = upsert_vex_rule_in_yaml(rpath, rule, scaffold_yaml=scaffold)
        self._apply_pins_to_report(report)
        self.cache.save_project(project_name, report.model_dump())
        self._broadcast("project_updated", report.model_dump())
        self._broadcast("scan_state", {"scanning": self.scanning, "summary": self.summary()})
        self._record_event(
            "vex_added",
            f"VEX registrado para {clean_id} en {subproject or project_name}"
            + (f" (vence {clean_exp})" if clean_exp else ""),
            project_name,
        )
        return {"path": str(cfg_file), "rule": rule.model_dump(), "project": report.model_dump()}

    async def remove_vex_rule(
        self,
        project_name: str,
        subproject: str | None,
        cve_id: str,
        component: str | None = None,
    ) -> dict[str, Any]:
        report = self.projects.get(project_name)
        if not report:
            raise ValueError(f"Proyecto '{project_name}' no encontrado")
        rpath = self.resolve_target_repo_path(project_name, subproject)
        removed = remove_vex_rule_from_yaml(rpath, cve_id, component=component)
        if not removed:
            raise ValueError(f"Regla VEX '{cve_id}' no encontrada en {rpath / '.hawkeye.yml'}")
        self._record_event(
            "vex_removed",
            f"VEX eliminado para {cve_id.upper()} en {subproject or project_name}",
            project_name,
        )
        # Fast cached re-scan so the unsuppressed CVE immediately reappears in the report
        refreshed = await self.scan_single(project_name, force=False)
        return {"project": (refreshed or report).model_dump()}

    def write_project_contract(self, project_name: str, subproject: str | None = None) -> dict[str, Any]:
        rpath = self.resolve_target_repo_path(project_name, subproject)
        cfg_file = rpath / ".hawkeye.yml"
        if cfg_file.exists():
            # Never silently overwrite an existing human-authored .hawkeye.yml
            yaml_text = cfg_file.read_text(encoding="utf-8")
            updated = resolve_repo_contract(rpath, subproject or project_name)
            return {
                "path": str(cfg_file),
                "contract": updated.model_dump(),
                "yaml_preview": yaml_text,
            }

        sql_pins = [
            {
                "kind": p["kind"],
                "component": p["component"],
                "reason": p["reason"],
            }
            for p in self.cache.list_pins(project=project_name)
            if p["subproject"] in (subproject, None)
        ]
        yaml_text = scaffold_hawkeye_yaml(
            rpath,
            subproject or project_name,
            extra_pins=sql_pins or None,
            schema_url=self.settings.schema_url,
            historical_jobs=self._historical_jobs_for(project_name, subproject),
        )
        cfg_file.write_text(yaml_text, encoding="utf-8")
        self._record_event(
            "contract_saved",
            f"Contrato .hawkeye.yml v2 generado en {subproject or project_name}",
            project_name,
        )
        updated = resolve_repo_contract(rpath, subproject or project_name)
        return {
            "path": str(cfg_file),
            "contract": updated.model_dump(),
            "yaml_preview": yaml_text,
        }
