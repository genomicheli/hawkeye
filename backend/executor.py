from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import shutil
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from backend.cache import DB_PATH, HawkeyeCache
from backend.contract import (
    RepoContract,
    canonical_component_name,
    resolve_repo_contract,
)
from backend.executor_deploy import (
    SAFE_ENV_VAR_RE as SAFE_ENV_VAR_RE,
)
from backend.executor_deploy import (
    SAFE_GIT_REF_RE as SAFE_GIT_REF_RE,
)
from backend.executor_deploy import (
    SAFE_HOST_RE as SAFE_HOST_RE,
)
from backend.executor_deploy import (
    SAFE_TAG_RE as SAFE_TAG_RE,
)
from backend.executor_deploy import (
    SEMVER_TAG_RE as SEMVER_TAG_RE,
)
from backend.executor_deploy import (
    _build_release_steps as _build_release_steps,
)
from backend.executor_deploy import (
    _compose_cmd_str as _compose_cmd_str,
)
from backend.executor_deploy import (
    _compose_has_build as _compose_has_build,
)
from backend.executor_deploy import (
    _rel_in_repo as _rel_in_repo,
)
from backend.executor_deploy import (
    _run_capture as _run_capture,
)
from backend.executor_deploy import (
    _validate_tag as _validate_tag,
)
from backend.executor_deploy import (
    build_deploy_plan as build_deploy_plan,
)
from backend.executor_deploy import (
    check_post_deploy_urls as check_post_deploy_urls,
)
from backend.executor_deploy import (
    ensure_release_tag as ensure_release_tag,
)
from backend.executor_deploy import (
    job_touches_downtime_migration as job_touches_downtime_migration,
)
from backend.executor_deploy import (
    list_repo_tags as list_repo_tags,
)
from backend.executor_deploy import (
    normalize_deploy_tag as normalize_deploy_tag,
)
from backend.executor_deploy import (
    parse_remote_deploy_probe as parse_remote_deploy_probe,
)
from backend.executor_deploy import ssh_failure_hint
from backend.executor_deploy import (
    suggest_next_semver_tags as suggest_next_semver_tags,
)
from backend.executor_pr import (
    GITHUB_PR_URL_RE as GITHUB_PR_URL_RE,
)
from backend.executor_pr import (
    DuplicatePrError as DuplicatePrError,
)
from backend.executor_pr import (
    _cve_reference_url as _cve_reference_url,
)
from backend.executor_pr import (
    diff_touches_only_non_runtime as diff_touches_only_non_runtime,
)
from backend.executor_pr import (
    effective_wait_workflow as effective_wait_workflow,
)
from backend.executor_pr import (
    extract_github_pr_url as extract_github_pr_url,
)
from backend.executor_pr import (
    find_coupled_version_references as find_coupled_version_references,
)
from backend.executor_pr import (
    match_duplicate_open_pr as match_duplicate_open_pr,
)
from backend.executor_pr import (
    parse_post_merge_runs as parse_post_merge_runs,
)
from backend.executor_pr import (
    parse_pr_status_payload as parse_pr_status_payload,
)
from backend.executor_pr import (
    summarize_diff_stats as summarize_diff_stats,
)
from backend.platform_utils import (
    default_worktree_base,
    docker_user_flag,
    host_python_command,
    resolve_bash_executable,
    shell_execution_env,
    subprocess_session_kwargs,
    terminate_process_tree,
    venv_bin_dir,
    venv_is_healthy,
    venv_pip_path,
)
from backend.scanners.deps import resolve_github_action_commit_sha
from backend.scanners.docker import (
    VOLUME_SMOKE_IMAGES,
    is_dev_compose_service,
    normalize_docker_tag,
    resolve_docker_manifest_digest,
)
from backend.scanners.npm_compat import (
    parse_npm_eresolve_conflict,
    resolve_highest_compatible_npm,
)

JobKind = Literal[
    "update_docker",
    "update_dep",
    "update_transitive",
    "update_batch",
    "test_only",
    "deploy",
    "release",
]
JobStatus = Literal[
    "queued",
    "running",
    "passed",
    "failed",
    "committed",
    "pr_opened",
    "merged",
    "deploy_queued",
    "deploying",
    "deployed",
    "deploy_failed",
    "discarded",
]

MAX_LOG_LINES = 1500
WORKTREE_BASE = default_worktree_base()


class ExecutionJob(BaseModel):
    id: str
    kind: JobKind
    project: str
    subproject: str | None = None
    repo_path: str
    component: str
    service: str | None = None
    ecosystem: str | None = None
    source_file: str | None = None
    extra_source_files: list[str] = Field(default_factory=list)
    batch_items: list[dict[str, Any]] = Field(default_factory=list)
    version_source: str | None = None
    from_version: str | None = None
    to_version: str | None = None
    branch: str | None = None
    worktree_path: str | None = None
    status: JobStatus = "queued"
    command_executed: str | None = None
    exit_code: int | None = None
    diff: str = ""
    logs: list[str] = Field(default_factory=list)
    commit_hash: str | None = None
    pr_url: str | None = None
    deploy_target: str | None = None
    deploy_tag: str | None = None
    deploy_prev_ref: str | None = None
    is_rollback: bool = False
    rollback_ref: str | None = None
    source_job_id: str | None = None
    dry_run: bool = False
    create_release: bool = False
    deploy_dry_run_passed: bool = False
    deploy_not_needed: bool = False
    deployed_at: str | None = None
    post_check_results: list[dict[str, Any]] = Field(default_factory=list)
    coupled_refs: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None



def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _slug(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", text.strip().lower()).strip("-")
    return s[:40] or "pkg"



def _dockerfile_uses_root_context(df_text: str, ctx: str) -> bool:
    """Return True only if a COPY/ADD instruction's SOURCE path starts with `{ctx}/` (ignoring destinations/comments/--from)."""
    prefix = f"{ctx.strip('/')}/"
    for line in df_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:COPY|ADD)\s+(.+)$", s, re.IGNORECASE)
        if not m:
            continue
        rest = m.group(1)
        if re.search(r"--from=", rest, re.IGNORECASE):
            continue
        tokens = [t for t in rest.split() if not t.startswith("--")]
        sources = tokens[:-1] if len(tokens) >= 2 else []
        if any(src.lstrip("./").startswith(prefix) for src in sources):
            return True
    return False


class UpdateExecutor:
    """Safe single-worker FIFO queue executing updates & tests inside isolated git worktrees."""

    def __init__(
        self,
        cache: HawkeyeCache,
        on_broadcast: Callable[[str, dict[str, Any]], None],
        on_activity: Callable[[str, str, str | None], None],
        worktree_base: Path | None = None,
    ) -> None:
        self.cache = cache
        self._broadcast = on_broadcast
        self._record_activity = on_activity
        self.jobs: dict[str, ExecutionJob] = {}
        self._queue: asyncio.Queue[str] = asyncio.Queue()
        self._worker_task: asyncio.Task[None] | None = None
        self._active_proc: asyncio.subprocess.Process | None = None
        self._active_job_id: str | None = None
        self._pr_in_flight: set[str] = set()

        if worktree_base is not None:
            cand_base = worktree_base
        elif cache.db_path.resolve() == DB_PATH.resolve():
            cand_base = WORKTREE_BASE
        else:
            # Isolated DB (e.g. unit tests) -> never touch the live daemon's /tmp/hawkeye-worktrees
            cand_base = cache.db_path.parent / "worktrees"
        self.worktree_base = self._ensure_secure_worktree_base(cand_base)

        # Retroactively consolidate legacy split deploy jobs into their parent threads (idempotent)
        self.consolidate_legacy_deploy_jobs()

        # Hydrate persisted jobs; mark any interrupted 'running'/'queued'/'deploying' jobs cleanly
        for raw in self.cache.load_jobs(limit=50):
            try:
                job = ExecutionJob(**raw)
                if job.status in ("queued", "running"):
                    job.status = "failed"
                    job.error = "Interrumpido al reiniciar Hawkeye."
                    job.finished_at = job.finished_at or _now_iso()
                    self.cache.save_job(job.id, job.model_dump())
                elif job.status in ("deploy_queued", "deploying"):
                    job.status = "deploy_failed"
                    job.error = "Despliegue interrumpido al reiniciar Hawkeye."
                    job.finished_at = job.finished_at or _now_iso()
                    self.cache.save_job(job.id, job.model_dump())
                if job.diff and not job.deploy_not_needed and diff_touches_only_non_runtime(job.diff):
                    job.deploy_not_needed = True
                    self.cache.save_job(job.id, job.model_dump())
                self.jobs[job.id] = job
            except Exception:
                continue

    @staticmethod
    def _ensure_secure_worktree_base(candidate: Path) -> Path:
        """Create worktree directory with 0700 permissions and guard against /tmp symlink/UID hijacking."""
        target = candidate
        if os.name != "nt":
            if target.is_symlink():
                target = target.parent / f"{target.name}-{os.getuid()}"
            elif target.exists():
                try:
                    st = target.lstat()
                    if st.st_uid != os.getuid():
                        target = target.parent / f"{target.name}-{os.getuid()}"
                except OSError:
                    pass
        if target.is_symlink():
            raise RuntimeError(f"Directorio de worktrees inseguro (symlink detectado): {target}")
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            try:
                target.chmod(0o700)
            except OSError:
                pass
        return target

    @staticmethod
    def _resolve_in_worktree(wt: Path, rel_path: str) -> Path:
        """Resolve a relative manifest/source path strictly inside `wt` (blocks `../` traversal)."""
        wt_root = wt.resolve()
        cleaned = rel_path.strip().lstrip("/\\")
        if not cleaned or ".." in Path(cleaned).parts:
            raise RuntimeError(f"Ruta fuera de los límites del worktree: {rel_path}")
        resolved = (wt_root / cleaned).resolve()
        if resolved == wt_root or not resolved.is_relative_to(wt_root):
            raise RuntimeError(f"Ruta fuera de los límites del worktree: {rel_path}")
        return resolved

    def consolidate_legacy_deploy_jobs(self) -> int:
        """Fold legacy separate `kind='deploy'` child jobs into their parent PR/update thread
        and normalize standalone deploy statuses (`passed` -> `deployed`, `failed` -> `deploy_failed`).
        Idempotent and safe to run at startup."""
        all_jobs: list[ExecutionJob] = []
        for raw in self.cache.load_all_jobs():
            try:
                all_jobs.append(ExecutionJob(**raw))
            except Exception:
                continue
        if not all_jobs:
            return 0

        by_id: dict[str, ExecutionJob] = {j.id: j for j in all_jobs}
        absorbed_ids: set[str] = set()
        modified_ids: set[str] = set()

        def _fold(parent: ExecutionJob, child: ExecutionJob) -> None:
            tag_s = f" ({child.deploy_tag})" if child.deploy_tag else ""
            sep = f"\n[hawkeye-deploy] ─── {child.component}{tag_s} ({child.created_at}) ───"
            combined = [*parent.logs, sep, *child.logs]
            if len(combined) > MAX_LOG_LINES:
                combined = combined[-MAX_LOG_LINES:]
            parent.logs = combined
            parent.deploy_target = child.deploy_target or parent.deploy_target
            parent.deploy_tag = child.deploy_tag or parent.deploy_tag
            parent.dry_run = child.dry_run
            parent.create_release = child.create_release or parent.create_release
            if child.post_check_results:
                parent.post_check_results = child.post_check_results
            parent.finished_at = child.finished_at or child.created_at or parent.finished_at

            if child.dry_run:
                if child.status == "passed":
                    parent.deploy_dry_run_passed = True
                elif child.status in ("failed", "deploy_failed") and parent.status != "deployed":
                    parent.status = "deploy_failed"
                    parent.error = child.error
            else:
                if child.status in ("passed", "deployed"):
                    parent.status = "deployed"
                    parent.deployed_at = child.deployed_at or child.finished_at or child.created_at
                    parent.error = None
                    parent.exit_code = 0
                elif child.status in ("failed", "deploy_failed"):
                    parent.status = "deploy_failed"
                    parent.error = child.error
                    parent.exit_code = child.exit_code
            modified_ids.add(parent.id)
            absorbed_ids.add(child.id)

        # 1. Fold all explicit source_job_id children chronologically into their parent thread
        for j in all_jobs:
            if j.kind == "deploy" and j.source_job_id and j.source_job_id in by_id:
                parent = by_id[j.source_job_id]
                if parent.id != j.id:
                    _fold(parent, j)

        # 2. Fold immediate standalone recovery deploys into the preceding deploy_failed thread of same repo
        last_thread_by_scope: dict[tuple[str, str | None], ExecutionJob] = {}
        for j in all_jobs:
            if j.id in absorbed_ids:
                continue
            scope = (j.project, j.subproject)
            if j.kind in ("update_docker", "update_dep", "update_batch"):
                last_thread_by_scope[scope] = j
            elif (
                j.kind == "deploy"
                and not j.source_job_id
                and not j.dry_run
                and j.status in ("passed", "deployed")
            ):
                prev = last_thread_by_scope.get(scope)
                if prev is not None and prev.status == "deploy_failed":
                    try:
                        dt_prev = datetime.fromisoformat(
                            (prev.finished_at or prev.created_at).replace("Z", "+00:00")
                        )
                        dt_cur = datetime.fromisoformat(j.created_at.replace("Z", "+00:00"))
                        delta_s = (dt_cur - dt_prev).total_seconds()
                    except Exception:
                        delta_s = -1
                    if 0 <= delta_s <= 4 * 3600:
                        _fold(prev, j)

        # 3. Normalize remaining standalone deploy jobs (`passed` -> `deployed`, `failed` -> `deploy_failed`)
        for j in all_jobs:
            if j.id in absorbed_ids or j.kind != "deploy":
                continue
            if not j.dry_run and j.status == "passed":
                j.status = "deployed"
                j.deployed_at = j.deployed_at or j.finished_at or j.created_at
                modified_ids.add(j.id)
            elif j.status == "failed":
                j.status = "deploy_failed"
                modified_ids.add(j.id)

        for jid in modified_ids:
            if jid not in absorbed_ids:
                self.cache.save_job(jid, by_id[jid].model_dump())
        for jid in absorbed_ids:
            self.cache.delete_job(jid)
        return len(absorbed_ids)

    def active_worktree_job_ids(self) -> set[str]:
        """Return job IDs whose temporary worktrees should still be preserved."""
        keep_statuses = {"queued", "running", "passed", "committed", "pr_opened"}
        return {j.id for j in self.jobs.values() if j.status in keep_statuses}

    def cleanup_orphan_worktrees(self, *, min_age_seconds: int = 0) -> list[str]:
        """Remove stale temporary worktrees belonging to dead/finished jobs."""
        removed: list[str] = []
        if not self.worktree_base.is_dir():
            return removed
        keep = self.active_worktree_job_ids()
        now_ts = time.time()
        for entry in sorted(self.worktree_base.iterdir()):
            if not entry.is_dir() or entry.name in keep:
                continue
            if min_age_seconds > 0:
                try:
                    if (now_ts - entry.stat().st_mtime) < min_age_seconds:
                        continue
                except OSError:
                    continue
            try:
                shutil.rmtree(entry, ignore_errors=True)
                removed.append(entry.name)
            except Exception:
                continue
        if removed:
            self._record_activity(
                "worktree_cleanup",
                f"Limpiados {len(removed)} worktree(s) temporales huérfanos",
                None,
            )
        return removed

    def start(self) -> None:
        self.cleanup_orphan_worktrees(min_age_seconds=300)
        self._worker_task = asyncio.create_task(self._worker_loop())

    async def stop(self) -> None:
        if self._active_proc and self._active_proc.returncode is None:
            try:
                self._active_proc.terminate()
            except Exception:
                pass
        if self._worker_task:
            self._worker_task.cancel()

    def list_jobs(self, project: str | None = None) -> list[dict[str, Any]]:
        vals = list(self.jobs.values())
        if project:
            vals = [j for j in vals if j.project == project]
        vals.sort(key=lambda j: j.created_at, reverse=True)
        return [j.model_dump() for j in vals]

    def get_job(self, job_id: str) -> ExecutionJob | None:
        return self.jobs.get(job_id)

    def _emit_job(self, job: ExecutionJob) -> None:
        self.cache.save_job(job.id, job.model_dump())
        self._broadcast("job_updated", job.model_dump())

    def _append_log(self, job: ExecutionJob, line: str) -> None:
        job.logs.append(line)
        if len(job.logs) > MAX_LOG_LINES:
            job.logs = job.logs[-MAX_LOG_LINES:]
        self._broadcast("job_log", {"job_id": job.id, "line": line})

    def enqueue_update_docker(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        image: str,
        service: str,
        source_file: str,
        version_source: str | None,
        from_tag: str,
        to_tag: str,
    ) -> ExecutionJob:
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        short_name = image.split("/")[-1]
        branch = f"hawkeye/update-{_slug(short_name)}-{_slug(to_tag)}"
        job = ExecutionJob(
            id=job_id,
            kind="update_docker",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=image,
            service=service.split(",")[0].strip(),
            ecosystem="Docker",
            source_file=source_file,
            version_source=version_source,
            from_version=from_tag,
            to_version=to_tag,
            branch=branch,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "job_queued",
            f"En cola: probar {image} {from_tag} -> {to_tag} en {subproject or project}",
            project,
        )
        return job

    def enqueue_update_dep(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        package: str,
        ecosystem: str,
        manifest_file: str,
        extra_manifest_files: list[str] | None = None,
        from_version: str,
        to_version: str,
    ) -> ExecutionJob:
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        branch = f"hawkeye/update-{_slug(package)}-{_slug(to_version)}"
        job = ExecutionJob(
            id=job_id,
            kind="update_dep",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=package,
            ecosystem=ecosystem,
            source_file=manifest_file,
            extra_source_files=list(extra_manifest_files or []),
            from_version=from_version,
            to_version=to_version,
            branch=branch,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "job_queued",
            f"En cola: probar {package} {from_version} -> {to_version} en {subproject or project}",
            project,
        )
        return job

    def enqueue_update_transitive(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        package: str,
        ecosystem: str,
        lockfile: str,
        from_version: str,
        to_version: str,
    ) -> ExecutionJob:
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        branch = f"hawkeye/security-{_slug(package)}-{_slug(to_version)}"
        job = ExecutionJob(
            id=job_id,
            kind="update_transitive",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=package,
            ecosystem=ecosystem,
            source_file=lockfile,
            from_version=from_version,
            to_version=to_version,
            branch=branch,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "job_queued",
            f"En cola: parchear transitiva {package} {from_version} -> {to_version} en {subproject or project}",
            project,
        )
        return job

    def enqueue_test_only(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
    ) -> ExecutionJob:
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        job = ExecutionJob(
            id=job_id,
            kind="test_only",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=f"suite ({subproject or project})",
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "job_queued",
            f"En cola: ejecutar suite de tests en {subproject or project}",
            project,
        )
        return job

    def enqueue_update_batch(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        items: list[dict[str, Any]],
    ) -> ExecutionJob:
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        branch = f"hawkeye/batch-{len(items)}-updates-{job_id[-4:]}"
        names = [str(it.get("component", "?")).split("/")[-1] for it in items]
        label = (
            f"Lote ({len(items)}): {', '.join(names[:3])}"
            + (f" +{len(names) - 3}" if len(names) > 3 else "")
        )
        ecos = sorted({str(it.get("ecosystem") or "") for it in items if it.get("ecosystem")})
        job = ExecutionJob(
            id=job_id,
            kind="update_batch",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=label,
            ecosystem=", ".join(ecos) or None,
            batch_items=items,
            branch=branch,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "job_queued",
            f"En cola: {label} en {subproject or project}",
            project,
        )
        return job

    def enqueue_deploy(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        confirm_target: str,
        tag: str | None = None,
        dry_run: bool = False,
        create_release: bool = False,
        source_job_id: str | None = None,
        force: bool = False,
    ) -> ExecutionJob:
        contract = resolve_repo_contract(repo_path, subproject or project)
        dep = contract.deploy
        if dep.method in ("none", "manual") and not dep.command:
            raise ValueError(
                f"'{contract.repo_name}' no tiene despliegue automatizable configurado (method='{dep.method}')."
            )
        expected_target = (dep.target or "").strip()
        if not dry_run and confirm_target.strip() != expected_target:
            raise ValueError(
                f"Confirmación inválida: escribí exactamente '{expected_target}' para autorizar el despliegue."
            )
        src: ExecutionJob | None = None
        if source_job_id:
            src = self.jobs.get(source_job_id)
            if not src:
                raise ValueError("Job de origen no encontrado.")
            if src.kind == "deploy":
                allowed_src = ("passed", "failed", "deploy_failed")
            else:
                allowed_src = ("merged", "deploy_failed")
            if src.status not in allowed_src:
                raise RuntimeError(
                    f"Solo se puede desplegar desde un PR ya mergeado (estado actual: {src.status})."
                )
            if src.kind != "deploy" and dep.block_on_migration and not force:
                reason = job_touches_downtime_migration(src, contract)
                if reason:
                    raise RuntimeError(reason)

        # Validate deploy plan eagerly before queuing (catches missing tag/remote_dir/etc.)
        bundle_rel = bool(create_release and dep.method != "github_release")
        stored_tag = (
            ensure_release_tag(tag, contract)
            if (tag and bundle_rel)
            else normalize_deploy_tag(tag, contract)
            if tag
            else None
        )
        build_deploy_plan(contract, tag=stored_tag, dry_run=dry_run, create_release=bundle_rel)

        if bundle_rel:
            mode_lbl = "Simulación release + deploy" if dry_run else "Release + Deploy"
        else:
            mode_lbl = "Simulación deploy" if dry_run else "Deploy"
        target_name = expected_target or dep.method

        # Unified single-thread traceability: attach deploy/dry-run/retry directly to the source job
        if src is not None:
            src.deploy_target = target_name
            src.deploy_tag = stored_tag
            src.dry_run = dry_run
            src.create_release = bundle_rel
            src.deploy_dry_run_passed = False
            src.post_check_results = []
            src.error = None
            src.status = "deploy_queued"
            tag_suffix = f" ({stored_tag})" if stored_tag else ""
            self._append_log(
                src,
                f"\n[hawkeye-deploy] ─── {mode_lbl} → {target_name}{tag_suffix} en cola ───",
            )
            self._emit_job(src)
            self._queue.put_nowait(src.id)
            self._record_activity(
                "deploy_queued",
                f"En cola: {mode_lbl} → {target_name} ({subproject or project})",
                project,
            )
            return src

        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        comp_lbl = f"{mode_lbl} → {target_name}"
        job = ExecutionJob(
            id=job_id,
            kind="deploy",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=comp_lbl,
            ecosystem=dep.method,
            to_version=stored_tag,
            deploy_target=target_name,
            deploy_tag=stored_tag,
            source_job_id=None,
            dry_run=dry_run,
            create_release=bundle_rel,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "deploy_queued",
            f"En cola: {comp_lbl} ({subproject or project})",
            project,
        )
        return job

    def enqueue_rollback(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        confirm_target: str,
        ref: str,
        dry_run: bool = False,
    ) -> ExecutionJob:
        clean_ref = ref.strip()
        if not clean_ref or not SAFE_GIT_REF_RE.fullmatch(clean_ref):
            raise ValueError(f"Referencia de rollback inválida: '{ref}'.")
        contract = resolve_repo_contract(repo_path, subproject or project)
        dep = contract.deploy
        if dep.method in ("none", "manual") and not dep.command:
            raise ValueError(
                f"'{contract.repo_name}' no tiene despliegue automatizable configurado."
            )
        expected_target = (dep.target or "").strip()
        if not dry_run and confirm_target.strip() != expected_target:
            raise ValueError(
                f"Confirmación inválida: escribí exactamente '{expected_target}' para autorizar el rollback."
            )
        stored_tag = (
            normalize_deploy_tag(clean_ref, contract)
            if dep.method == "ssh_docker_load"
            else clean_ref
        )
        # Validate rollback plan eagerly before queuing
        build_deploy_plan(
            contract,
            tag=stored_tag if dep.method == "ssh_docker_load" else None,
            dry_run=dry_run,
            create_release=False,
            rollback_ref=clean_ref,
        )
        target_name = expected_target or dep.method
        mode_lbl = "Simulación rollback" if dry_run else "Rollback"
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        job = ExecutionJob(
            id=job_id,
            kind="deploy",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=f"{mode_lbl} → {clean_ref}",
            ecosystem=dep.method,
            to_version=clean_ref,
            deploy_target=target_name,
            deploy_tag=stored_tag,
            is_rollback=True,
            rollback_ref=clean_ref,
            dry_run=dry_run,
            status="deploy_queued",
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "deploy_queued",
            f"En cola: {mode_lbl} a {clean_ref} en {target_name} ({subproject or project})",
            project,
        )
        return job

    async def _probe_remote_deploy_state(self, contract: RepoContract) -> tuple[bool, dict[str, Any], str | None]:
        """Run a read-only SSH probe to inspect running commit, env image tag, and compose containers."""
        dep = contract.deploy
        target = (dep.target or "").strip()
        rdir = (dep.remote_dir or "").strip()
        if not target or target == "local" or not SAFE_HOST_RE.fullmatch(target) or not rdir:
            return False, parse_remote_deploy_probe(""), "Target SSH o remote_dir no configurado."

        rdir_q = shlex.quote(rdir)
        dc = _compose_cmd_str(dep.compose_files, dep.env_file, dep.compose_profiles, dep.env_files)
        env_probe = ""
        if dep.env_image_var and dep.env_file and SAFE_ENV_VAR_RE.fullmatch(dep.env_image_var):
            ef_q = shlex.quote(dep.env_file)
            env_probe = (
                f"if [ -f {ef_q} ]; then "
                f"VAL=$(grep -E {shlex.quote(f'^{dep.env_image_var}=')} {ef_q} | tail -n 1 | cut -d= -f2-); "
                'echo "ENV_IMAGE=$VAL"; fi; '
            )

        remote_script = (
            f"cd {rdir_q} 2>/dev/null || {{ echo 'DIR_MISSING=1'; exit 2; }}; "
            "if [ -d .git ]; then "
            'echo "COMMIT_SHORT=$(git rev-parse --short HEAD 2>/dev/null || true)"; '
            'echo "COMMIT_FULL=$(git rev-parse HEAD 2>/dev/null || true)"; '
            'echo "GIT_TAG=$(git describe --tags --exact-match 2>/dev/null || true)"; '
            "fi; "
            f"{env_probe}"
            'echo "---CONTAINERS---"; '
            f"{dc} ps --format '{{{{.Name}}}}\t{{{{.Image}}}}\t{{{{.State}}}}\t{{{{.Status}}}}' 2>/dev/null || true"
        )
        rc, out = await _run_capture(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", target, remote_script],
            cwd=Path(contract.repo_path),
            timeout=14,
        )
        if rc != 0:
            err = (out or f"SSH exit code {rc}").strip().splitlines()[-1] if out else f"SSH exit code {rc}"
            return False, parse_remote_deploy_probe(""), err[:220]
        return True, parse_remote_deploy_probe(out), None

    async def inspect_deploy_status(
        self, project: str, subproject: str | None, repo_path: Path
    ) -> dict[str, Any]:
        """Compare local git HEAD / latest tag against what is currently running in production, and list rollback candidates."""
        contract = resolve_repo_contract(repo_path, subproject or project)
        dep = contract.deploy

        # Local git metadata
        local_commit = None
        local_full = None
        local_subject = None
        local_date = None
        latest_tag = None
        recent_tags: list[str] = []
        recent_commits: list[dict[str, str]] = []
        if (repo_path / ".git").exists():
            rc_h, out_h = await _run_capture(
                ["git", "log", "-1", "--format=%h|%H|%s|%cI"], cwd=repo_path, timeout=10
            )
            if rc_h == 0 and "|" in out_h:
                parts = out_h.strip().split("|", 3)
                if len(parts) == 4:
                    local_commit, local_full, local_subject, local_date = parts

            rc_t, out_t = await _run_capture(
                ["git", "tag", "--sort=-creatordate"], cwd=repo_path, timeout=10
            )
            if rc_t == 0:
                recent_tags = [ln.strip() for ln in out_t.splitlines() if ln.strip()][:8]
                latest_tag = recent_tags[0] if recent_tags else None

            rc_l, out_l = await _run_capture(
                ["git", "log", "-n", "6", "--format=%h|%s|%cI"], cwd=repo_path, timeout=10
            )
            if rc_l == 0:
                for ln in out_l.splitlines():
                    ps = ln.strip().split("|", 2)
                    if len(ps) == 3:
                        recent_commits.append({"sha": ps[0], "subject": ps[1][:80], "date": ps[2]})

        reachable, probe, ssh_error = await self._probe_remote_deploy_state(contract)
        remote_commit = probe["remote_commit"]
        remote_full = probe["remote_full_commit"]
        remote_tag = probe["remote_tag"]
        remote_env_image = probe["remote_env_image"]
        if not remote_tag and remote_env_image and ":" in remote_env_image:
            remote_tag = remote_env_image.rsplit(":", 1)[1].strip()

        commits_behind: int | None = None
        in_sync: bool | None = None
        if reachable:
            if dep.method == "ssh_docker_load":
                if remote_tag and latest_tag:
                    in_sync = normalize_deploy_tag(remote_tag, contract) == normalize_deploy_tag(
                        latest_tag, contract
                    )
            elif remote_full and local_full:
                in_sync = remote_full == local_full
                if in_sync:
                    commits_behind = 0
                elif (repo_path / ".git").exists():
                    rc_c, out_c = await _run_capture(
                        ["git", "rev-list", "--count", f"{remote_full}..HEAD"],
                        cwd=repo_path,
                        timeout=10,
                    )
                    if rc_c == 0 and out_c.strip().isdigit():
                        commits_behind = int(out_c.strip())

        # Collect rollback candidates: Hawkeye deploy history first, then git tags / commits
        candidates: list[dict[str, Any]] = []
        seen_refs: set[str] = set()
        current_running_ref = (
            normalize_deploy_tag(remote_tag, contract)
            if (dep.method == "ssh_docker_load" and remote_tag)
            else remote_commit
        )

        def _add_candidate(ref: str | None, label: str, source: str, ts: str | None = None) -> None:
            if not ref:
                return
            r = ref.strip()
            if not r or not SAFE_GIT_REF_RE.fullmatch(r):
                return
            norm_r = normalize_deploy_tag(r, contract) if dep.method == "ssh_docker_load" else r
            if current_running_ref and norm_r == current_running_ref:
                return
            if norm_r in seen_refs:
                return
            seen_refs.add(norm_r)
            candidates.append({"ref": r, "label": label, "source": source, "timestamp": ts})

        hist_jobs = sorted(
            [
                j
                for j in self.jobs.values()
                if j.project == project
                and (j.subproject or None) == (subproject or None)
                and j.status == "deployed"
            ],
            key=lambda j: j.deployed_at or j.finished_at or j.created_at,
            reverse=True,
        )
        for j in hist_jobs[:10]:
            if j.deploy_prev_ref:
                _add_candidate(
                    j.deploy_prev_ref,
                    f"{j.deploy_prev_ref} (anterior a {j.component})",
                    "hawkeye_prev",
                    j.deployed_at,
                )
            if dep.method == "ssh_docker_load" and j.deploy_tag:
                _add_candidate(
                    j.deploy_tag,
                    f"{j.deploy_tag} (desplegado anteriormente)",
                    "hawkeye_history",
                    j.deployed_at,
                )

        if dep.method == "ssh_docker_load":
            for t in recent_tags:
                _add_candidate(t, f"{t} (tag git)", "git_tag", None)
        else:
            for c_row in recent_commits:
                _add_candidate(
                    c_row["sha"],
                    f"{c_row['sha']} · {c_row['subject']}",
                    "git_commit",
                    c_row["date"],
                )

        return {
            "project": project,
            "subproject": subproject,
            "target": dep.target,
            "method": dep.method,
            "remote_dir": dep.remote_dir,
            "reachable": reachable,
            "ssh_error": ssh_error,
            "local_commit": local_commit,
            "local_subject": local_subject,
            "local_date": local_date,
            "latest_tag": latest_tag,
            "remote_commit": remote_commit,
            "remote_tag": remote_tag,
            "remote_env_image": remote_env_image,
            "in_sync": in_sync,
            "commits_behind": commits_behind,
            "containers": probe["containers"],
            "rollback_candidates": candidates[:10],
            "checked_at": _now_iso(),
        }

    def enqueue_release(
        self,
        *,
        project: str,
        subproject: str | None,
        repo_path: Path,
        tag: str,
        confirm_tag: str,
    ) -> ExecutionJob:
        clean_tag = _validate_tag(tag)
        if confirm_tag.strip() != clean_tag:
            raise ValueError(
                f"Confirmación inválida: escribí exactamente '{clean_tag}' para crear y pushear el release."
            )
        contract = resolve_repo_contract(repo_path, subproject or project)
        job_id = f"job-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        job = ExecutionJob(
            id=job_id,
            kind="release",
            project=project,
            subproject=subproject,
            repo_path=str(repo_path),
            component=f"Release {clean_tag}",
            ecosystem=contract.release.workflow or "release.yml",
            to_version=clean_tag,
            deploy_tag=clean_tag,
            created_at=_now_iso(),
        )
        self.jobs[job.id] = job
        self._emit_job(job)
        self._queue.put_nowait(job.id)
        self._record_activity(
            "release_queued",
            f"En cola: release {clean_tag} en {subproject or project}",
            project,
        )
        return job

    async def _worker_loop(self) -> None:
        while True:
            job_id = await self._queue.get()
            job = self.jobs.get(job_id)
            if job and job.status in ("queued", "deploy_queued", "deploying"):
                await self._run_job(job)
            self._queue.task_done()

    async def _create_worktree(self, job: ExecutionJob, contract: RepoContract | None = None) -> Path:
        repo = Path(job.repo_path)
        wt_path = self.worktree_base / job.id
        if wt_path.exists():
            shutil.rmtree(wt_path, ignore_errors=True)

        if not (repo / ".git").exists():
            # Non-git repo fallback: isolated temp copy
            shutil.copytree(
                repo,
                wt_path,
                ignore=shutil.ignore_patterns(".venv", "venv", "node_modules", "__pycache__", ".git"),
            )
            self._append_log(job, f"[hawkeye] Copia aislada creada en {wt_path} (sin .git)")
            return wt_path

        if job.kind == "test_only":
            rc, out = await _run_capture(
                ["git", "worktree", "add", "--detach", str(wt_path), "HEAD"],
                cwd=repo,
            )
            if rc != 0:
                raise RuntimeError(f"git worktree add falló: {out}")
            self._append_log(job, f"[hawkeye] Worktree aislado (HEAD) creado en {wt_path}")
        else:
            assert job.branch is not None
            # Ensure unique branch name if an older branch with same name exists
            rc_chk, _ = await _run_capture(
                ["git", "show-ref", "--verify", f"refs/heads/{job.branch}"], cwd=repo
            )
            if rc_chk == 0:
                job.branch = f"{job.branch}-{job.id[-4:]}"
            rc, out = await _run_capture(
                ["git", "worktree", "add", "-b", job.branch, str(wt_path), "HEAD"],
                cwd=repo,
            )
            if rc != 0:
                raise RuntimeError(f"git worktree add falló: {out}")
            self._append_log(
                job, f"[hawkeye] Worktree aislado en rama '{job.branch}' -> {wt_path}"
            )

        # Hydrate gitignored example files declared in .hawkeye.yml verify.seed_files (never committed)
        seeded_any = False
        if contract and contract.verify.seed_files:
            for sf in contract.verify.seed_files:
                src_f = wt_path / sf.from_path
                dst_f = wt_path / sf.to_path
                if src_f.exists() and not dst_f.exists():
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_f, dst_f)
                    seeded_any = True
                    self._append_log(job, f"[hawkeye] Seeded {sf.from_path} -> {sf.to_path} (gitignored)")

        # Generic fallback: auto-seed missing gitignored Compose bind-mounts that have a `.example` sibling
        if not seeded_any:
            for src_rel, dst_rel in self._auto_seed_example_mounts(wt_path):
                self._append_log(job, f"[hawkeye] Auto-seeded {src_rel} -> {dst_rel} (gitignored)")

        return wt_path

    @staticmethod
    def _auto_seed_example_mounts(wt_path: Path) -> list[tuple[str, str]]:
        """Copy missing relative Compose bind-mount files from sibling `*.example` templates."""
        seeded: list[tuple[str, str]] = []
        compose_candidates = [
            p
            for p in wt_path.iterdir()
            if p.is_file()
            and re.match(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", p.name, re.IGNORECASE)
        ]
        wt_resolved = wt_path.resolve()
        for cf in sorted(compose_candidates):
            try:
                doc = yaml.safe_load(cf.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
                continue
            for svc_cfg in doc["services"].values():
                if not isinstance(svc_cfg, dict) or not isinstance(svc_cfg.get("volumes"), list):
                    continue
                for vol in svc_cfg["volumes"]:
                    if not isinstance(vol, str) or ":" not in vol:
                        continue
                    host_raw = vol.split(":", 1)[0].strip()
                    if not host_raw.startswith("./") and not host_raw.startswith("../"):
                        continue
                    dst_f = (cf.parent / host_raw).resolve()
                    try:
                        dst_rel = dst_f.relative_to(wt_resolved).as_posix()
                    except ValueError:
                        continue
                    if dst_f.exists():
                        continue
                    ex_f = dst_f.with_name(dst_f.name + ".example")
                    if ex_f.is_file():
                        dst_f.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(ex_f, dst_f)
                        seeded.append((ex_f.relative_to(wt_resolved).as_posix(), dst_rel))
        return seeded

    @staticmethod
    def _resolve_compose_build_service(
        wt_path: Path, source_file: str | None, version_source: str | None
    ) -> str | None:
        """Infer the Compose service name that builds a Dockerfile (or consumes its ARG var)."""
        src_path = (wt_path / source_file).resolve() if source_file else None
        src_dir = src_path.parent if src_path else None
        var_name: str | None = None
        if version_source:
            m_var = re.search(r"\(([A-Za-z_][A-Za-z0-9_]*)\)", version_source)
            if m_var:
                var_name = m_var.group(1)

        compose_candidates = [
            p
            for p in wt_path.iterdir()
            if p.is_file()
            and re.match(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", p.name, re.IGNORECASE)
        ]
        for cf in sorted(compose_candidates):
            try:
                doc = yaml.safe_load(cf.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
                continue
            for svc_name, svc_cfg in doc["services"].items():
                if not isinstance(svc_cfg, dict):
                    continue
                bcfg = svc_cfg.get("build")
                if isinstance(bcfg, str) and src_dir is not None:
                    if (cf.parent / bcfg).resolve() == src_dir:
                        return str(svc_name)
                elif isinstance(bcfg, dict):
                    ctx = bcfg.get("context")
                    if isinstance(ctx, str) and src_dir is not None:
                        if (cf.parent / ctx).resolve() == src_dir:
                            return str(svc_name)
                    bargs = bcfg.get("args")
                    if var_name and isinstance(bargs, dict):
                        for ak, av in bargs.items():
                            if ak == var_name or (isinstance(av, str) and var_name in av):
                                return str(svc_name)
        return None

    async def _resolve_digest(self, image: str, tag: str) -> str | None:
        return await resolve_docker_manifest_digest(image, tag)

    async def _resolve_gha_sha(self, repo_slug: str, tag: str) -> str | None:
        return await resolve_github_action_commit_sha(repo_slug, tag)

    @staticmethod
    def _build_pg_dumpall_restore_command(
        image: str, from_tag: str, to_tag: str, source_file: str | None = None
    ) -> str:
        """Build a self-contained ephemeral PostgreSQL/pgvector major-version dump/restore rehearsal."""
        old_img = shlex.quote(f"{image}:{from_tag}")
        new_img = shlex.quote(f"{image}:{to_tag}")
        is_pgvector = "pgvector" in image.lower()
        new_norm = normalize_docker_tag(to_tag)
        to_major = new_norm[1][0] if new_norm and new_norm[1] else 0
        lines = [
            "set -euo pipefail",
        ]
        # PostgreSQL 18+ Docker images changed the required volume mount from /var/lib/postgresql/data
        # to /var/lib/postgresql (docker-library/postgres#1259). Fail fast before spinning up containers.
        if to_major >= 18:
            target_hint = shlex.quote(source_file) if source_file else ""
            if target_hint:
                lines.append(
                    f'if [ -f {target_hint} ] && grep -v "^[[:space:]]*#" {target_hint} | grep -qE ":/var/lib/postgresql/data([[:space:]:\\"'"'"']|$)"; then '
                    f'echo "[hawkeye-mig] ERROR: {image}:{to_tag} (PostgreSQL 18+) exige montar el volumen en /var/lib/postgresql en lugar de /var/lib/postgresql/data (ver docker-library/postgres#1259). Actualizá {source_file} antes de migrar." >&2; exit 1; fi'
                )
            else:
                lines.append(
                    'for cf in docker-compose.yml compose.yaml compose.yml deploy/compose.yaml deploy/docker-compose.yml; do '
                    'if [ -f "$cf" ] && grep -v "^[[:space:]]*#" "$cf" | grep -qE ":/var/lib/postgresql/data([[:space:]:\\"'"'"']|$)"; then '
                    f'echo "[hawkeye-mig] ERROR: {image}:{to_tag} (PostgreSQL 18+) exige montar el volumen en /var/lib/postgresql en lugar de /var/lib/postgresql/data (ver docker-library/postgres#1259). Actualizá $cf antes de migrar." >&2; exit 1; fi; '
                    'done'
                )
        lines.extend(
            [
                'UID_S="hwk-pg-$$"; OLD_C="${UID_S}-old"; NEW_C="${UID_S}-new"; DUMP="/tmp/${UID_S}.sql"',
                'cleanup() { docker rm -f "$OLD_C" "$NEW_C" >/dev/null 2>&1 || true; rm -f "$DUMP"; }',
                "trap cleanup EXIT",
                f'echo "[hawkeye-mig] 1/4 Levantando origen {image}:{from_tag}…"',
                f'docker run -d --name "$OLD_C" -e POSTGRES_PASSWORD=hawkeye_mig {old_img} >/dev/null',
                'for i in $(seq 1 30); do docker exec "$OLD_C" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 1; done',
                'docker exec "$OLD_C" psql -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE hawkeye_mig;"',
                "docker exec \"$OLD_C\" psql -U postgres -d hawkeye_mig -v ON_ERROR_STOP=1 -c \"CREATE TABLE sentinel (id int primary key, note text); INSERT INTO sentinel VALUES (1, 'ok');\"",
            ]
        )
        if is_pgvector:
            lines.append(
                "docker exec \"$OLD_C\" psql -U postgres -d hawkeye_mig -v ON_ERROR_STOP=1 -c \"CREATE EXTENSION IF NOT EXISTS vector; CREATE TABLE vec_t (id int, emb vector(3)); INSERT INTO vec_t VALUES (1, '[1,2,3]');\""
            )
        lines.extend(
            [
                'echo "[hawkeye-mig] 2/4 Ejecutando pg_dumpall…"',
                'docker exec "$OLD_C" pg_dumpall -U postgres | sed "/^CREATE ROLE postgres;$/d" > "$DUMP"',
                'test -s "$DUMP"',
                'docker rm -f "$OLD_C" >/dev/null',
                f'echo "[hawkeye-mig] 3/4 Levantando destino limpio {image}:{to_tag} y restaurando dump…"',
                f'docker run -d --name "$NEW_C" -e POSTGRES_PASSWORD=hawkeye_mig {new_img} >/dev/null',
                'for i in $(seq 1 30); do docker exec "$NEW_C" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 1; done',
                'docker exec -i "$NEW_C" psql -U postgres -v ON_ERROR_STOP=1 < "$DUMP" >/dev/null',
                'echo "[hawkeye-mig] 4/4 Verificando datos restaurados…"',
                'docker exec "$NEW_C" psql -U postgres -d hawkeye_mig -tAc "SELECT note FROM sentinel WHERE id=1;" | grep -qx ok',
            ]
        )
        if is_pgvector:
            lines.append(
                'docker exec "$NEW_C" psql -U postgres -d hawkeye_mig -tAc "SELECT count(*) FROM vec_t;" | grep -qx 1'
            )
        lines.append(f'echo "[hawkeye-mig] OK: ensayo pg_dumpall -> restore {from_tag} -> {to_tag} exitoso."')
        script = "\n".join(lines)
        return f"bash -c {shlex.quote(script)}"

    @staticmethod
    def _build_volume_upgrade_smoke_command(image: str, from_tag: str, to_tag: str) -> str:
        """Build a self-contained ephemeral volume in-place upgrade smoke rehearsal.
        Boots `image:from_tag` against a temp Docker volume until ready, stops cleanly,
        then boots `image:to_tag` against the same volume and verifies readiness."""
        old_img = shlex.quote(f"{image}:{from_tag}")
        new_img = shlex.quote(f"{image}:{to_tag}")
        q_from = shlex.quote(from_tag)
        q_to = shlex.quote(to_tag)
        canon = image.lower().removeprefix("docker.io/").removeprefix("library/")

        if canon == "rabbitmq":
            data_dir = "/var/lib/rabbitmq"
            env_flags = "-e RABBITMQ_DEFAULT_USER=hawkeye -e RABBITMQ_DEFAULT_PASS=hawkeye_mig"
            ready_cmd = 'docker exec "$1" rabbitmq-diagnostics -q ping >/dev/null 2>&1'
            max_wait = 60
        elif canon == "mysql":
            data_dir = "/var/lib/mysql"
            env_flags = "-e MYSQL_ROOT_PASSWORD=hawkeye_mig -e MYSQL_DATABASE=hawkeye_mig"
            ready_cmd = 'docker exec "$1" mysqladmin ping -h 127.0.0.1 -uroot -phawkeye_mig --silent >/dev/null 2>&1'
            max_wait = 60
        elif canon == "mariadb":
            data_dir = "/var/lib/mysql"
            env_flags = "-e MARIADB_ROOT_PASSWORD=hawkeye_mig -e MARIADB_DATABASE=hawkeye_mig"
            ready_cmd = 'docker exec "$1" sh -c "mariadb-admin ping -h 127.0.0.1 -uroot -phawkeye_mig --silent || mysqladmin ping -h 127.0.0.1 -uroot -phawkeye_mig --silent" >/dev/null 2>&1'
            max_wait = 60
        elif canon == "mongo":
            data_dir = "/data/db"
            env_flags = "-e MONGO_INITDB_ROOT_USERNAME=hawkeye -e MONGO_INITDB_ROOT_PASSWORD=hawkeye_mig"
            ready_cmd = 'docker exec "$1" sh -c "(mongosh --quiet --eval \'db.runCommand({ping:1}).ok\' 2>/dev/null || mongo --quiet --eval \'db.runCommand({ping:1}).ok\' 2>/dev/null) | grep -q 1"'
            max_wait = 60
        else:
            data_dir = "/data"
            env_flags = ""
            ready_cmd = 'sleep 4 && docker inspect -f "{{.State.Running}}" "$1" 2>/dev/null | grep -qx true'
            max_wait = 10

        env_part = f" {env_flags}" if env_flags else ""
        q_dir = shlex.quote(data_dir)
        lines = [
            "set -euo pipefail",
            'UID_S="hwk-vol-$$"; OLD_C="${UID_S}-old"; NEW_C="${UID_S}-new"; VOL="${UID_S}-vol"',
            'cleanup() { docker rm -f "$OLD_C" "$NEW_C" >/dev/null 2>&1 || true; docker volume rm -f "$VOL" >/dev/null 2>&1 || true; }',
            "trap cleanup EXIT",
            "wait_ready() {",
            '  local c="$1"; local ok=0',
            f"  for i in $(seq 1 {max_wait}); do",
            f"    if {ready_cmd}; then ok=1; break; fi",
            '    if [ "$(docker inspect -f "{{.State.Running}}" "$c" 2>/dev/null || echo false)" != "true" ]; then break; fi',
            "    sleep 1",
            "  done",
            '  if [ "$ok" -ne 1 ]; then',
            '    echo "[hawkeye-mig] ERROR: el contenedor $c no alcanzó estado listo; últimos logs:" >&2',
            '    docker logs --tail 40 "$c" >&2 || true',
            "    return 1",
            "  fi",
            "}",
            'docker volume create "$VOL" >/dev/null',
            f"printf '[hawkeye-mig] 1/3 Inicializando volumen efímero con origen %s…\\n' {old_img}",
            f'docker run -d --name "$OLD_C"{env_part} -v "$VOL":{q_dir} {old_img} >/dev/null',
            'wait_ready "$OLD_C"',
            'echo "[hawkeye-mig] 2/3 Deteniendo origen limpiamente…"',
            'docker stop -t 30 "$OLD_C" >/dev/null',
            'docker rm -f "$OLD_C" >/dev/null',
            f"printf '[hawkeye-mig] 3/3 Levantando destino %s sobre el mismo volumen…\\n' {new_img}",
            f'docker run -d --name "$NEW_C"{env_part} -v "$VOL":{q_dir} {new_img} >/dev/null',
            'wait_ready "$NEW_C"',
            f"printf '[hawkeye-mig] OK: ensayo volume_upgrade_smoke %s -> %s exitoso.\\n' {q_from} {q_to}",
        ]
        script = "\n".join(lines)
        return f"bash -c {shlex.quote(script)}"

    @staticmethod
    def _component_extra_commands(job: ExecutionJob, contract: RepoContract) -> list[str]:
        """Collect per-component config_overrides upstream checks and extra_test hooks from .hawkeye.yml v2."""
        if not contract.components:
            return []
        touched: list[tuple[str, str | None, bool]] = []
        if job.kind == "update_docker":
            touched.append((job.component, job.to_version, True))
        elif job.kind == "update_dep":
            touched.append((job.component, job.to_version, False))
        elif job.kind == "update_batch":
            for it in job.batch_items:
                touched.append((str(it.get("component") or ""), it.get("to_version"), it.get("kind") == "update_docker"))

        cmds: list[str] = []
        seen: set[str] = set()
        canon_rules = {canonical_component_name(k): v for k, v in contract.components.items()}
        for comp, to_ver, is_docker in touched:
            rule = canon_rules.get(canonical_component_name(comp))
            if not rule:
                continue
            if is_docker and to_ver and rule.config_overrides:
                img_ref = shlex.quote(f"{comp}:{to_ver}")
                for ov in rule.config_overrides:
                    up = shlex.quote(ov.upstream)
                    chk = (
                        f'docker run --rm --entrypoint test {img_ref} -f {up} '
                        f'|| {{ echo "[hawkeye] ERROR: override upstream desapareció en {comp}:{to_ver}: {ov.upstream} (local: {ov.local})" >&2; exit 1; }}'
                    )
                    if chk not in seen:
                        seen.add(chk)
                        cmds.append(chk)
            if rule.extra_test:
                extra = rule.extra_test.strip()
                if extra and extra not in seen:
                    seen.add(extra)
                    cmds.append(extra)
        return cmds

    @classmethod
    def _resolve_migration_command(
        cls, job: ExecutionJob, contract: RepoContract, repo_root: Path | None = None
    ) -> str | None:
        """Resolve declarative (.hawkeye.yml) or built-in migration rehearsal command for update_docker."""
        if job.kind != "update_docker" or not job.from_version or not job.to_version:
            return None

        root = repo_root or (Path(job.repo_path) if job.repo_path else None)
        rel_src = _rel_in_repo(job.source_file, job.subproject)
        if root and root.is_dir() and is_dev_compose_service(root, rel_src, job.service):
            return None

        canon = job.component.lower().removeprefix("docker.io/").removeprefix("library/")

        for rule in contract.migrations:
            rc = rule.component.lower().removeprefix("docker.io/").removeprefix("library/")
            if rc != canon:
                continue
            if rule.test:
                return rule.test.format(
                    **{
                        "from": shlex.quote(job.from_version),
                        "to": shlex.quote(job.to_version),
                        "image": shlex.quote(job.component),
                        "service": shlex.quote(job.service or ""),
                    }
                )
            if rule.strategy == "pg_dumpall_restore":
                return cls._build_pg_dumpall_restore_command(
                    job.component, job.from_version, job.to_version, rel_src
                )
            if rule.strategy == "volume_upgrade_smoke":
                return cls._build_volume_upgrade_smoke_command(
                    job.component, job.from_version, job.to_version
                )

        # Built-in major-jump rehearsals even without .hawkeye.yml
        cur_n = normalize_docker_tag(job.from_version)
        new_n = normalize_docker_tag(job.to_version)
        is_major = bool(cur_n and new_n and cur_n[1][0] != new_n[1][0])
        if not is_major:
            return None

        pg_images = {
            "postgres",
            "pgvector/pgvector",
            "postgis/postgis",
            "timescale/timescaledb",
            "timescale/timescaledb-ha",
        }
        if canon in pg_images:
            return cls._build_pg_dumpall_restore_command(
                job.component, job.from_version, job.to_version, rel_src
            )
        if canon in VOLUME_SMOKE_IMAGES:
            return cls._build_volume_upgrade_smoke_command(
                job.component, job.from_version, job.to_version
            )
        return None

    async def _apply_docker_bump(self, job: ExecutionJob, wt: Path) -> str:
        """Apply deterministic Docker tag bump inside the worktree. Returns description."""
        assert job.from_version and job.to_version
        vsrc = job.version_source or ""
        # Case 1: versions.env / .env / .env.example (VAR_NAME)
        m_var = re.search(r"([^\s,]*\.env(?:\.[A-Za-z0-9._-]+)?)\s*\(([A-Za-z0-9_]+)\)", vsrc)
        if m_var:
            rel_env = _rel_in_repo(m_var.group(1), job.subproject)
            var_name = m_var.group(2)
            env_file = self._resolve_in_worktree(wt, rel_env) if rel_env else None
            if env_file and env_file.exists():
                content = env_file.read_text(encoding="utf-8")
                new_content, count = re.subn(
                    rf"^({re.escape(var_name)}=).*$",
                    rf"\g<1>{job.to_version}",
                    content,
                    flags=re.MULTILINE,
                )
                if count > 0 and new_content != content:
                    env_file.write_text(new_content, encoding="utf-8")
                    # Also sync ${VAR:-old_tag} default in compose source_file if present
                    rel_src_sync = _rel_in_repo(job.source_file, job.subproject)
                    if rel_src_sync:
                        src_path = self._resolve_in_worktree(wt, rel_src_sync)
                        if src_path.exists():
                            src_txt = src_path.read_text(encoding="utf-8")
                        pat_def = re.compile(
                            rf"(\$\{{{re.escape(var_name)}:-){re.escape(job.from_version)}(\}})"
                        )
                        new_src, src_cnt = pat_def.subn(rf"\g<1>{job.to_version}\g<2>", src_txt)
                        if src_cnt > 0 and new_src != src_txt:
                            src_path.write_text(new_src, encoding="utf-8")
                            return f"Actualizado {var_name}={job.to_version} en {rel_env} y default en {rel_src_sync}"
                    return f"Actualizado {var_name}={job.to_version} en {rel_env}"

        # Case 2: direct image:tag or ${VAR:-old_tag} or Dockerfile ARG/FROM in source_file
        rel_src = _rel_in_repo(job.source_file, job.subproject)
        if not rel_src:
            raise RuntimeError("No se encontró el archivo fuente para aplicar el bump Docker.")
        target_file = self._resolve_in_worktree(wt, rel_src)
        if not target_file.exists():
            raise RuntimeError(f"Archivo no encontrado en worktree: {rel_src}")

        content = target_file.read_text(encoding="utf-8")
        # Try exact image:from_version (optionally pinned with @sha256:...) on non-comment lines
        old_ref = f"{job.component}:{job.from_version}"
        new_ref = f"{job.component}:{job.to_version}"
        pat_exact = re.compile(
            rf"(?<![A-Za-z0-9_./-]){re.escape(job.component)}:{re.escape(job.from_version)}"
            rf"(?:@(sha256:[0-9a-fA-F]+))?(?![A-Za-z0-9_.-])"
        )

        has_pinned_digest = False
        for line in content.splitlines(keepends=True):
            if line.lstrip().startswith("#"):
                continue
            for m in pat_exact.finditer(line):
                if m.group(1):
                    has_pinned_digest = True

        resolved_digest: str | None = None
        if has_pinned_digest:
            resolved_digest = await self._resolve_digest(job.component, job.to_version)
            if not resolved_digest:
                raise RuntimeError(
                    f"La imagen '{old_ref}' está fijada por digest (@sha256:…) en {rel_src}, "
                    f"y no se pudo resolver el nuevo digest OCI para '{new_ref}'. "
                    f"Verificá conexión o actualizalo manualmente."
                )

        new_lines: list[str] = []
        count = 0
        for line in content.splitlines(keepends=True):
            if line.lstrip().startswith("#"):
                new_lines.append(line)
                continue

            def _sub(m: re.Match[str]) -> str:
                if m.group(1) and resolved_digest:
                    return f"{new_ref}@{resolved_digest}"
                return new_ref

            replaced, n = pat_exact.subn(_sub, line)
            count += n
            new_lines.append(replaced)

        if count > 0:
            target_file.write_text("".join(new_lines), encoding="utf-8")
            if resolved_digest:
                return f"Actualizado {old_ref} -> {new_ref}@{resolved_digest[:19]}… en {rel_src}"
            return f"Actualizado {old_ref} -> {new_ref} en {rel_src}"

        # Try default interpolation ${VAR:-from_version}
        pat_def = re.compile(
            rf"({re.escape(job.component)}:\$\{{[A-Za-z0-9_]+:-){re.escape(job.from_version)}(\}})"
        )
        new_content, count = pat_def.subn(rf"\g<1>{job.to_version}\g<2>", content)
        if count > 0:
            target_file.write_text(new_content, encoding="utf-8")
            return f"Actualizado default de {job.component} -> {job.to_version} en {rel_src}"

        # Try ARG VAR=from_version (exact or with shared suffix in FROM image:${VAR}<suffix>)
        pat_arg = re.compile(
            rf"^(ARG\s+[A-Za-z0-9_]+=){re.escape(job.from_version)}(\s*)$",
            re.MULTILINE,
        )
        new_content, count = pat_arg.subn(rf"\g<1>{job.to_version}\g<2>", content)
        if count > 0:
            target_file.write_text(new_content, encoding="utf-8")
            return f"Actualizado ARG -> {job.to_version} en {rel_src}"

        # Handle FROM <component>:${VAR}<suffix> where ARG VAR=<prefix> (e.g. ARG NODE_VERSION=22 + FROM node:${NODE_VERSION}-alpine)
        m_interp = re.search(
            rf"^\s*FROM\s+{re.escape(job.component)}:\$\{{([A-Za-z0-9_]+)\}}([^\s]*)",
            content,
            re.MULTILINE,
        )
        if m_interp:
            arg_var, tag_suffix = m_interp.group(1), m_interp.group(2)
            if (
                tag_suffix
                and job.from_version.endswith(tag_suffix)
                and job.to_version.endswith(tag_suffix)
            ):
                old_core = job.from_version[: -len(tag_suffix)]
                new_core = job.to_version[: -len(tag_suffix)]
                pat_arg_core = re.compile(
                    rf"^(ARG\s+{re.escape(arg_var)}=){re.escape(old_core)}(\s*)$",
                    re.MULTILINE,
                )
                new_content, count = pat_arg_core.subn(rf"\g<1>{new_core}\g<2>", content)
                if count > 0:
                    target_file.write_text(new_content, encoding="utf-8")
                    return f"Actualizado ARG {arg_var}={old_core} -> {new_core} en {rel_src}"

        raise RuntimeError(
            f"No se pudo localizar automáticamente la referencia '{old_ref}' en {rel_src}."
        )

    def _apply_dep_bump_single(
        self,
        job: ExecutionJob,
        wt: Path,
        manifest_raw: str,
        *,
        resolved_gha_sha: str | None = None,
    ) -> str:
        assert job.from_version and job.to_version
        rel_manifest = _rel_in_repo(manifest_raw, job.subproject)
        if not rel_manifest:
            raise RuntimeError("No se encontró el manifiesto de la dependencia.")
        target_file = self._resolve_in_worktree(wt, rel_manifest)
        if not target_file.exists():
            raise RuntimeError(f"Manifiesto no encontrado en worktree: {rel_manifest}")

        content = target_file.read_text(encoding="utf-8")

        if job.ecosystem == "PyPI":
            pkg_alt = re.escape(job.component).replace(r"\-", "[-_]").replace(r"\_", "[-_]")
            pat = re.compile(
                rf"(?<![A-Za-z0-9_.-])({pkg_alt}(?:\[[^\]]+\])?\s*(?:===|==|~=|>=)\s*)"
                rf"{re.escape(job.from_version)}(?![0-9A-Za-z._-])",
                re.IGNORECASE,
            )
            new_content, count = pat.subn(rf"\g<1>{job.to_version}", content)
            if count == 0:
                # Poetry TOML syntax: pkg = "^1.2.3" or pkg = { version = "^1.2.3", ... }
                pat_poetry_str = re.compile(
                    rf'^(\s*{pkg_alt}\s*=\s*["\'][\^~>=<]*)'
                    rf"{re.escape(job.from_version)}([\"'])",
                    re.IGNORECASE | re.MULTILINE,
                )
                new_content, count = pat_poetry_str.subn(rf"\g<1>{job.to_version}\g<2>", content)
            if count == 0:
                pat_poetry_tbl = re.compile(
                    rf'^(\s*{pkg_alt}\s*=\s*\{{[^}}]*version\s*=\s*["\'][\^~>=<]*)'
                    rf"{re.escape(job.from_version)}([\"'])",
                    re.IGNORECASE | re.MULTILINE,
                )
                new_content, count = pat_poetry_tbl.subn(rf"\g<1>{job.to_version}\g<2>", content)
            if count == 0:
                raise RuntimeError(
                    f"No se encontró '{job.component}=={job.from_version}' en {rel_manifest}."
                )
            target_file.write_text(new_content, encoding="utf-8")
            return f"Actualizado {job.component} {job.from_version} -> {job.to_version} en {rel_manifest}"

        if job.ecosystem == "npm":
            data = json.loads(content)
            changed = False
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict) and job.component in deps:
                    old_spec = str(deps[job.component])
                    prefix_m = re.match(r"^([\^~>=<]*)", old_spec.strip())
                    prefix = prefix_m.group(1) if prefix_m else "^"
                    deps[job.component] = f"{prefix}{job.to_version}"
                    changed = True
            if not changed:
                raise RuntimeError(f"No se encontró '{job.component}' en {rel_manifest}.")
            target_file.write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            return f"Actualizado {job.component} -> {job.to_version} en {rel_manifest}"

        if job.ecosystem == "Go":
            old_v = f"v{job.from_version.lstrip('v')}"
            new_v = f"v{job.to_version.lstrip('v')}"
            pat_go = re.compile(
                rf"(?<![A-Za-z0-9_./-])({re.escape(job.component)}\s+){re.escape(old_v)}(?![0-9A-Za-z._-])"
            )
            new_content, count = pat_go.subn(rf"\g<1>{new_v}", content)
            if count == 0:
                raise RuntimeError(
                    f"No se encontró '{job.component} {old_v}' en {rel_manifest}."
                )
            target_file.write_text(new_content, encoding="utf-8")
            return f"Actualizado {job.component} {old_v} -> {new_v} en {rel_manifest}"

        if job.ecosystem == "Cargo":
            crate_re = re.escape(job.component)
            pat_str = re.compile(
                rf'^(\s*{crate_re}\s*=\s*["\'][\^~>=<]*){re.escape(job.from_version)}(["\'])',
                re.MULTILINE,
            )
            new_content, count = pat_str.subn(rf"\g<1>{job.to_version}\g<2>", content)
            if count == 0:
                pat_tbl = re.compile(
                    rf'^(\s*{crate_re}\s*=\s*\{{[^}}]*version\s*=\s*["\'][\^~>=<]*){re.escape(job.from_version)}(["\'])',
                    re.MULTILINE,
                )
                new_content, count = pat_tbl.subn(rf"\g<1>{job.to_version}\g<2>", content)
            if count == 0:
                raise RuntimeError(
                    f"No se encontró '{job.component} = \"{job.from_version}\"' en {rel_manifest}."
                )
            target_file.write_text(new_content, encoding="utf-8")
            return f"Actualizado {job.component} {job.from_version} -> {job.to_version} en {rel_manifest}"

        if job.ecosystem == "GitHub Actions":
            pat_gha = re.compile(
                rf'(uses:\s*["\']?{re.escape(job.component)}(?:/[^\s@\'"]+)?@){re.escape(job.from_version)}(["\']?(?:\s|$|#))'
            )
            new_content, count = pat_gha.subn(rf"\g<1>{job.to_version}\g<2>", content)
            if count > 0:
                target_file.write_text(new_content, encoding="utf-8")
                return f"Actualizado {job.component}@{job.from_version} -> @{job.to_version} en {rel_manifest}"

            pat_gha_sha = re.compile(
                rf'(uses:\s*["\']?{re.escape(job.component)}(?:/[^\s@\'"]+)?@)[0-9a-fA-F]{{40}}'
                rf'(["\']?\s*#\s*){re.escape(job.from_version)}(?![0-9A-Za-z._-])'
            )
            if pat_gha_sha.search(content):
                if not resolved_gha_sha:
                    raise RuntimeError(
                        f"'{job.component}' está fijada por commit SHA en {rel_manifest}, "
                        f"y no se pudo resolver el nuevo SHA de '{job.to_version}' vía GitHub API."
                    )
                new_content, sha_count = pat_gha_sha.subn(
                    rf"\g<1>{resolved_gha_sha}\g<2>{job.to_version}", content
                )
                if sha_count > 0:
                    target_file.write_text(new_content, encoding="utf-8")
                    return (
                        f"Actualizado {job.component}@{resolved_gha_sha[:10]}… "
                        f"(# {job.from_version} -> # {job.to_version}) en {rel_manifest}"
                    )

            raise RuntimeError(
                f"No se encontró 'uses: {job.component}@{job.from_version}' en {rel_manifest}."
            )

        raise RuntimeError(f"Actualización automática no soportada aún para ecosistema {job.ecosystem}.")

    def _apply_dep_bump(
        self, job: ExecutionJob, wt: Path, *, resolved_gha_sha: str | None = None
    ) -> str:
        manifests = [m for m in [job.source_file, *job.extra_source_files] if m]
        msgs = [
            self._apply_dep_bump_single(job, wt, m, resolved_gha_sha=resolved_gha_sha)
            for m in dict.fromkeys(manifests)
        ]
        return "; ".join(msgs)

    async def _maybe_resolve_gha_sha(self, job: ExecutionJob, wt: Path) -> str | None:
        """If a GitHub Actions bump targets any SHA-pinned workflow line, resolve the new commit SHA."""
        if job.ecosystem != "GitHub Actions" or not job.from_version or not job.to_version:
            return None
        pat_gha_sha = re.compile(
            rf'uses:\s*["\']?{re.escape(job.component)}(?:/[^\s@\'"]+)?@[0-9a-fA-F]{{40}}'
            rf'["\']?\s*#\s*{re.escape(job.from_version)}(?![0-9A-Za-z._-])'
        )
        for m_raw in dict.fromkeys(m for m in [job.source_file, *job.extra_source_files] if m):
            rel = _rel_in_repo(m_raw, job.subproject)
            if not rel:
                continue
            cand = self._resolve_in_worktree(wt, rel)
            if not cand.is_file():
                continue
            txt = cand.read_text(encoding="utf-8", errors="ignore")
            if pat_gha_sha.search(txt):
                return await self._resolve_gha_sha(job.component, job.to_version)
        return None

    @staticmethod
    def _terminate_proc_group(proc: asyncio.subprocess.Process, force: bool = False) -> None:
        terminate_process_tree(proc, force=force)

    async def _stream_command(
        self,
        job: ExecutionJob,
        cmd: str,
        cwd: Path,
        env: dict[str, str] | None = None,
        idle_timeout: float = 900,
    ) -> int:
        """Stream stdout/stderr live with NO hard wall-clock cutoff; only cuts on true inactivity."""
        self._append_log(job, f"$ {cmd}")
        run_env = shell_execution_env(extra_env=env)
        bash_bin = resolve_bash_executable()

        proc = await asyncio.create_subprocess_exec(
            bash_bin,
            "-c",
            cmd,
            cwd=str(cwd),
            env=run_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            **subprocess_session_kwargs(),
        )
        self._active_proc = proc

        try:
            assert proc.stdout is not None
            while True:
                raw = await asyncio.wait_for(proc.stdout.readline(), timeout=idle_timeout)
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                self._append_log(job, line)
            rc = await proc.wait()
        except TimeoutError:
            self._terminate_proc_group(proc, force=True)
            await proc.wait()
            self._append_log(
                job,
                f"[hawkeye] TIMEOUT por inactividad ({int(idle_timeout)}s sin salida) — grupo de procesos detenido.",
            )
            rc = 124
        finally:
            self._active_proc = None
        return rc

    @staticmethod
    def _venv_is_healthy(venv_dir: Path) -> bool:
        return venv_is_healthy(venv_dir)

    async def _prepare_python_env(
        self, job: ExecutionJob, wt: Path, contract: RepoContract
    ) -> dict[str, str]:
        """Prepare isolated Python venv inside worktree for testing Python repos."""
        py_rel = contract.python_test_dir or "."
        py_dir = wt / py_rel
        orig_venv = Path(job.repo_path) / py_rel / ".venv"
        wt_venv = py_dir / ".venv"

        needs_fresh_pypi_venv = (
            (job.kind in ("update_dep", "update_transitive") and job.ecosystem == "PyPI")
            or (job.kind == "update_batch" and any(it.get("ecosystem") == "PyPI" for it in job.batch_items))
        )

        # Fast path: when Python dependencies were not bumped, reuse a healthy local .venv via symlink
        if not needs_fresh_pypi_venv and orig_venv.exists() and self._venv_is_healthy(orig_venv):
            symlink_ok = True
            if not wt_venv.exists():
                try:
                    wt_venv.symlink_to(orig_venv, target_is_directory=True)
                except OSError:
                    # Windows without Developer Mode may disallow unprivileged symlinks; fall back cleanly
                    symlink_ok = False
            if symlink_ok:
                vbin = venv_bin_dir(wt_venv)
                return {"PATH": f"{vbin}{os.pathsep}{os.environ.get('PATH', '')}"}

        has_py_manifest = (py_dir / "pyproject.toml").exists() or any(
            (py_dir / req_rel).exists()
            for req_rel in ("requirements.txt", "worker/requirements.txt", "app/requirements.txt", "requirements-dev.txt")
        )
        if needs_fresh_pypi_venv or has_py_manifest:
            self._append_log(
                job,
                f"[hawkeye] Creando .venv efímero en {py_rel} e instalando dependencias…",
            )
            host_py = host_python_command()
            q_wt_venv = shlex.quote(str(wt_venv))
            rc = await self._stream_command(
                job, f"{host_py} -m venv {q_wt_venv}", cwd=py_dir, idle_timeout=180
            )
            if rc != 0:
                raise RuntimeError("No se pudo crear .venv temporal para probar dependencias Python.")

            pip_bin = str(venv_pip_path(wt_venv))
            q_pip = shlex.quote(pip_bin)
            install_parts: list[str] = []
            pyproj = py_dir / "pyproject.toml"
            if pyproj.exists() and "[project]" in pyproj.read_text(encoding="utf-8", errors="ignore"):
                install_parts.append(f'({q_pip} install -q -e ".[dev]" || {q_pip} install -q -e .)')
            for req_rel in ("requirements.txt", "worker/requirements.txt", "app/requirements.txt", "requirements-dev.txt"):
                if (py_dir / req_rel).exists():
                    install_parts.append(f"{q_pip} install -q -r {req_rel}")
            if not install_parts:
                install_parts.append(f"{q_pip} install -q pytest")
            install_cmd = " && ".join(install_parts)
            rc = await self._stream_command(job, install_cmd, cwd=py_dir, idle_timeout=600)
            if rc != 0:
                raise RuntimeError("Falló la instalación/resolución de dependencias en el .venv efímero.")
            # Verify strict cross-library version compatibility via pip check
            self._append_log(job, "[hawkeye] Verificando compatibilidad cruzada entre librerías (pip check)…")
            chk_rc = await self._stream_command(job, f"{q_pip} check", cwd=py_dir, idle_timeout=180)
            if chk_rc != 0:
                raise RuntimeError("Conflicto de compatibilidad detectado por `pip check` entre librerías.")
            vbin = venv_bin_dir(wt_venv)
            return {"PATH": f"{vbin}{os.pathsep}{os.environ.get('PATH', '')}"}

        return {}

    @staticmethod
    def _dockerfile_build_commands(wt: Path, touched_dockerfiles: list[str]) -> list[str]:
        """Build verification commands for bumped Dockerfiles (via compose service if mapped, else docker build)."""
        if not touched_dockerfiles:
            return []

        compose_name: str | None = None
        df_to_service: dict[str, str] = {}
        for cname in ("docker-compose.yml", "compose.yaml"):
            cpath = wt / cname
            if not cpath.exists():
                continue
            compose_name = cname
            try:
                data = yaml.safe_load(cpath.read_text(encoding="utf-8")) or {}
                services = data.get("services") if isinstance(data, dict) else None
                if isinstance(services, dict):
                    for svc_name, svc_cfg in services.items():
                        if not isinstance(svc_cfg, dict) or "build" not in svc_cfg:
                            continue
                        build_cfg = svc_cfg["build"]
                        if isinstance(build_cfg, str):
                            norm = str((Path(build_cfg) / "Dockerfile").as_posix()).lstrip("./")
                            df_to_service[norm] = str(svc_name)
                        elif isinstance(build_cfg, dict):
                            ctx = str(build_cfg.get("context") or ".")
                            df = str(build_cfg.get("dockerfile") or "Dockerfile")
                            norm = str((Path(ctx) / df).as_posix()).lstrip("./")
                            df_to_service[norm] = str(svc_name)
            except Exception:
                pass
            break

        env_parts: list[str] = []
        if (wt / ".env.example").exists():
            env_parts.append("--env-file .env.example")
        if (wt / "versions.env").exists():
            env_parts.append("--env-file versions.env")
        env_flag = (" ".join(env_parts) + " ") if env_parts else ""
        cmds: list[str] = []
        seen_cmds: set[str] = set()
        for rel_df in dict.fromkeys(touched_dockerfiles):
            norm_df = Path(rel_df).as_posix().lstrip("./")
            if compose_name and norm_df in df_to_service:
                svc = df_to_service[norm_df]
                c = f"docker compose {env_flag}-f {shlex.quote(compose_name)} build --pull {shlex.quote(svc)}"
            else:
                df_path = wt / norm_df
                parent = str(Path(norm_df).parent)
                ctx = "." if parent in ("", ".") else parent
                if ctx != "." and df_path.exists():
                    try:
                        txt = df_path.read_text(encoding="utf-8", errors="ignore")
                        if _dockerfile_uses_root_context(txt, ctx):
                            ctx = "."
                    except Exception:
                        pass
                c = f"docker build --pull -f {shlex.quote(norm_df)} {shlex.quote(ctx)}"
            if c not in seen_cmds:
                seen_cmds.add(c)
                cmds.append(c)
        return cmds

    @staticmethod
    def _read_npm_specs(pkg_json: Path) -> dict[str, str]:
        specs: dict[str, str] = {}
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for k, v in deps.items():
                        specs[str(k)] = str(v)
        except Exception:
            pass
        return specs

    @staticmethod
    def _set_npm_spec(pkg_json: Path, package: str, new_version: str | None, exact_spec: str | None = None) -> str | None:
        """Update a package version in package.json preserving its prefix (^/~). Returns previous version."""
        data = json.loads(pkg_json.read_text(encoding="utf-8"))
        prev: str | None = None
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if isinstance(deps, dict) and package in deps:
                old_spec = str(deps[package])
                prev = re.sub(r"^[\^~>=<\s]+", "", old_spec)
                if exact_spec is not None:
                    deps[package] = exact_spec
                elif new_version is not None:
                    m = re.match(r"^([\^~>=<]*)", old_spec.strip())
                    prefix = m.group(1) if m else "^"
                    deps[package] = f"{prefix}{new_version}"
        if prev is not None:
            pkg_json.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return prev

    async def _sync_npm_lock_with_auto_resolve(
        self,
        job: ExecutionJob,
        wt: Path,
        pkg_dir: Path,
        rel_manifest: str,
        original_specs: dict[str, str],
    ) -> None:
        """Run npm install --package-lock-only and automatically step down peer-conflicting
        packages to the highest compatible stable version instead of aborting the batch."""
        pkg_json = pkg_dir / "package.json"
        uflag = docker_user_flag()
        lock_cmd = (
            f'docker run --rm {uflag}-e HOME=/tmp -e npm_config_cache=/tmp/.npm '
            '-v "$PWD:/app" -w /app node:22-alpine '
            'npm install --package-lock-only --no-audit --no-fund'
        )
        tried_adjustments: set[tuple[str, str]] = set()

        for attempt in range(1, 7):
            log_start = len(job.logs)
            self._append_log(
                job,
                f"[hawkeye] Resolviendo peerDependencies y package-lock.json en {pkg_dir.relative_to(wt)} (intento {attempt})…",
            )
            lock_rc = await self._stream_command(job, lock_cmd, cwd=pkg_dir, idle_timeout=600)
            attempt_logs = job.logs[log_start:]
            has_eresolve_warn = any(
                "ERESOLVE overriding peer dependency" in ln
                or "Could not resolve dependency:" in ln
                for ln in attempt_logs
            )
            if lock_rc == 0 and not has_eresolve_warn:
                return

            conflict = parse_npm_eresolve_conflict(attempt_logs)
            if not conflict or not pkg_json.exists():
                if lock_rc == 0:
                    return
                raise RuntimeError(
                    f"Conflicto de dependencias / peerDependencies detectado por npm en {rel_manifest}."
                )

            conflict_pkg, req_range, requester = conflict
            cur_specs = self._read_npm_specs(pkg_json)

            if conflict_pkg in cur_specs:
                cur_ver = re.sub(r"^[\^~>=<\s]+", "", cur_specs[conflict_pkg])
                best_compat = await resolve_highest_compatible_npm(
                    conflict_pkg, req_range, cur_ver, self.cache
                )
                orig_spec = original_specs.get(conflict_pkg)
                orig_ver = re.sub(r"^[\^~>=<\s]+", "", orig_spec) if orig_spec else None

                if (
                    best_compat
                    and best_compat != cur_ver
                    and (conflict_pkg, best_compat) not in tried_adjustments
                ):
                    tried_adjustments.add((conflict_pkg, best_compat))
                    self._set_npm_spec(pkg_json, conflict_pkg, best_compat)
                    self._append_log(
                        job,
                        f"[hawkeye] Auto-resolución peer: {requester} exige {conflict_pkg}@\"{req_range}\" "
                        f"→ ajustando {conflict_pkg} {cur_ver} → {best_compat} y reintentando…",
                    )
                    continue

                if (
                    orig_spec
                    and orig_ver != cur_ver
                    and (conflict_pkg, orig_ver or "") not in tried_adjustments
                ):
                    tried_adjustments.add((conflict_pkg, orig_ver or ""))
                    self._set_npm_spec(pkg_json, conflict_pkg, None, exact_spec=orig_spec)
                    self._append_log(
                        job,
                        f"[hawkeye] Auto-resolución peer: {conflict_pkg} sin versión más nueva compatible "
                        f"con {requester} (\"{req_range}\") → conservando {orig_spec} para continuar el lote.",
                    )
                    continue

            if lock_rc == 0:
                return

            raise RuntimeError(
                f"Conflicto peer no auto-resoluble en {rel_manifest}: {requester} exige {conflict_pkg}@\"{req_range}\"."
            )

        raise RuntimeError(
            f"No se pudo resolver el árbol npm tras múltiples ajustes en {rel_manifest}."
        )

    @staticmethod
    def _inject_npm_override(pkg_json_path: Path, package: str, min_version: str) -> bool:
        """Add or tighten `overrides.<package> = ^<min_version>` in package.json (bounded to same major)."""
        if not pkg_json_path.is_file():
            return False
        data = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False
        overrides = data.get("overrides")
        if not isinstance(overrides, dict):
            overrides = {}
        clean_v = min_version.strip().lstrip("^~>= ")
        spec = f"^{clean_v}"
        if overrides.get(package) == spec:
            return False
        overrides[package] = spec
        data["overrides"] = overrides
        pkg_json_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return True

    async def _apply_transitive_bump(self, job: ExecutionJob, wt: Path) -> str:
        """Upgrade a vulnerable transitive dependency in its lockfile inside the isolated worktree."""
        rel_lock = _rel_in_repo(job.source_file, job.subproject)
        if not rel_lock:
            raise RuntimeError("No se indicó el lockfile de la dependencia transitiva.")
        lock_path = self._resolve_in_worktree(wt, rel_lock)
        if not lock_path.exists():
            raise RuntimeError(f"Lockfile no encontrado en el worktree: {rel_lock}")

        pkg_dir = lock_path.parent
        lock_name = lock_path.name.lower()
        pkg = job.component.strip()
        target_ver = (job.to_version or "").strip()
        if not pkg or not target_ver:
            raise RuntimeError("Faltan paquete o versión fija objetivo para el parche transitivo.")

        q_pkg = shlex.quote(pkg)
        q_dir = shlex.quote(str(pkg_dir))
        uflag = docker_user_flag()
        node_docker = (
            f"docker run --rm {uflag}"
            f"-e HOME=/tmp -e npm_config_cache=/tmp/.npm "
            f"-v {q_dir}:/work -w /work node:22-alpine"
        )

        if lock_name == "package-lock.json":
            self._append_log(
                job,
                f"[hawkeye] Parcheando transitiva npm `{pkg}` (>= {target_ver}) en {rel_lock}…",
            )
            rc = await self._stream_command(
                job,
                f"{node_docker} npm update {q_pkg} --package-lock-only",
                cwd=pkg_dir,
                idle_timeout=180,
            )
            _, diff_check = await _run_capture(
                ["git", "diff", "--", str(lock_path.relative_to(wt))], cwd=wt
            )
            if rc != 0 or not diff_check.strip():
                self._append_log(
                    job,
                    f"[hawkeye] El rango padre retuvo `{pkg}`; aplicando `overrides.{pkg}: ^{target_ver}` en package.json…",
                )
                self._inject_npm_override(pkg_dir / "package.json", pkg, target_ver)
                rc2 = await self._stream_command(
                    job,
                    f"{node_docker} npm install --package-lock-only",
                    cwd=pkg_dir,
                    idle_timeout=240,
                )
                if rc2 != 0:
                    raise RuntimeError(f"npm install --package-lock-only falló para override de {pkg}.")
            return f"Transitiva npm `{pkg}` parcheada a ^{target_ver} ({rel_lock})."

        if lock_name == "pnpm-lock.yaml":
            rc = await self._stream_command(
                job,
                f"{node_docker} sh -c {shlex.quote(f'corepack enable && pnpm update {q_pkg}')}",
                cwd=pkg_dir,
                idle_timeout=240,
            )
            if rc != 0:
                raise RuntimeError(f"pnpm update {pkg} falló (exit {rc}).")
            return f"Transitiva pnpm `{pkg}` actualizada ({rel_lock})."

        if lock_name == "yarn.lock":
            rc = await self._stream_command(
                job,
                f"{node_docker} sh -c {shlex.quote(f'corepack enable && yarn up {q_pkg}')}",
                cwd=pkg_dir,
                idle_timeout=240,
            )
            if rc != 0:
                raise RuntimeError(f"yarn up {pkg} falló (exit {rc}).")
            return f"Transitiva yarn `{pkg}` actualizada ({rel_lock})."

        if lock_name == "uv.lock":
            if shutil.which("uv"):
                cmd = f"uv lock --upgrade-package {q_pkg}"
            else:
                cmd = (
                    f"docker run --rm {uflag}-e HOME=/tmp "
                    f"-v {q_dir}:/work -w /work ghcr.io/astral-sh/uv:latest "
                    f"uv lock --upgrade-package {q_pkg}"
                )
            rc = await self._stream_command(job, cmd, cwd=pkg_dir, idle_timeout=240)
            if rc != 0:
                raise RuntimeError(f"uv lock --upgrade-package {pkg} falló (exit {rc}).")
            return f"Transitiva uv `{pkg}` actualizada en {rel_lock}."

        if lock_name == "poetry.lock":
            if not shutil.which("poetry"):
                raise RuntimeError("`poetry` no está instalado en el host para parchear poetry.lock.")
            rc = await self._stream_command(
                job, f"poetry update {q_pkg} --lock", cwd=pkg_dir, idle_timeout=240
            )
            if rc != 0:
                raise RuntimeError(f"poetry update {pkg} --lock falló (exit {rc}).")
            return f"Transitiva Poetry `{pkg}` actualizada en {rel_lock}."

        if lock_name in ("go.sum", "go.mod"):
            ver_tag = target_ver if target_ver.startswith("v") else f"v{target_ver}"
            spec = shlex.quote(f"{pkg}@{ver_tag}")
            if shutil.which("go"):
                cmd = f"go get {spec} && go mod tidy"
            else:
                cmd = (
                    f"docker run --rm {uflag}-e HOME=/tmp -e GOPATH=/tmp/go "
                    f"-v {q_dir}:/work -w /work golang:1.24-alpine "
                    f"sh -c {shlex.quote(f'go get {spec} && go mod tidy')}"
                )
            rc = await self._stream_command(job, cmd, cwd=pkg_dir, idle_timeout=240)
            if rc != 0:
                raise RuntimeError(f"go get {pkg}@{ver_tag} falló (exit {rc}).")
            return f"Transitiva Go `{pkg}` actualizada a {ver_tag} ({rel_lock})."

        if lock_name == "cargo.lock":
            q_ver = shlex.quote(target_ver)
            if shutil.which("cargo"):
                cmd = f"cargo update -p {q_pkg} --precise {q_ver} || cargo update -p {q_pkg}"
            else:
                cmd = (
                    f"docker run --rm {uflag}-e HOME=/tmp -e CARGO_HOME=/tmp/cargo "
                    f"-v {q_dir}:/work -w /work rust:alpine "
                    f"sh -c {shlex.quote(f'cargo update -p {q_pkg} --precise {q_ver} || cargo update -p {q_pkg}')}"
                )
            rc = await self._stream_command(job, cmd, cwd=pkg_dir, idle_timeout=240)
            if rc != 0:
                raise RuntimeError(f"cargo update -p {pkg} falló (exit {rc}).")
            return f"Transitiva Cargo `{pkg}` actualizada ({rel_lock})."

        raise RuntimeError(
            f"Parche transitivo automático no soportado para `{lock_name}` "
            "(soportados: package-lock.json, pnpm-lock.yaml, yarn.lock, uv.lock, poetry.lock, go.sum, Cargo.lock)."
        )

    async def _run_job(self, job: ExecutionJob) -> None:
        self._active_job_id = job.id
        is_deploy_phase = (job.kind == "deploy") or (job.status in ("deploy_queued", "deploying"))
        job.status = "deploying" if is_deploy_phase else "running"
        if not (is_deploy_phase and job.started_at):
            job.started_at = _now_iso()
        self._emit_job(job)

        wt: Path | None = None
        try:
            contract = resolve_repo_contract(
                Path(job.repo_path), job.subproject or job.project
            )
            if is_deploy_phase:
                await self._run_deploy_job(job, contract)
                return
            if job.kind == "release":
                await self._run_release_job(job, contract)
                return
            wt = await self._create_worktree(job, contract)
            job.worktree_path = str(wt)

            # Step 1: Apply version bump (if not test_only)
            touched_npm_manifests: list[str] = []
            touched_go_manifests: list[str] = []
            touched_gha_manifests: list[str] = []
            touched_dockerfiles: list[str] = []
            original_npm_specs_by_dir: dict[Path, dict[str, str]] = {}
            has_pypi_bump = False
            has_docker_bump = False

            # Snapshot pre-bump package.json specs so ERESOLVE auto-resolver knows original versions
            pre_manifests: list[str] = []
            if job.kind == "update_dep" and job.ecosystem == "npm":
                pre_manifests.extend(m for m in [job.source_file, *job.extra_source_files] if m)
            elif job.kind == "update_batch":
                for it in job.batch_items:
                    if it.get("ecosystem") == "npm":
                        pre_manifests.extend(
                            m for m in [it.get("source_file"), *(it.get("extra_source_files") or [])] if m
                        )
            for m_raw in dict.fromkeys(pre_manifests):
                rel_m = _rel_in_repo(m_raw, job.subproject) or "package.json"
                pdir = (wt / rel_m).parent
                if (pdir / "package.json").exists() and pdir not in original_npm_specs_by_dir:
                    original_npm_specs_by_dir[pdir] = self._read_npm_specs(pdir / "package.json")

            if job.kind == "update_docker":
                has_docker_bump = True
                msg = await self._apply_docker_bump(job, wt)
                self._append_log(job, f"[hawkeye] {msg}")
                rel_df = _rel_in_repo(job.source_file, job.subproject)
                if rel_df and Path(rel_df).name.lower().startswith("dockerfile"):
                    touched_dockerfiles.append(rel_df)
            elif job.kind == "update_transitive":
                msg = await self._apply_transitive_bump(job, wt)
                self._append_log(job, f"[hawkeye] {msg}")
                if job.ecosystem == "PyPI":
                    has_pypi_bump = True
            elif job.kind == "update_dep":
                gha_sha = await self._maybe_resolve_gha_sha(job, wt)
                msg = self._apply_dep_bump(job, wt, resolved_gha_sha=gha_sha)
                self._append_log(job, f"[hawkeye] {msg}")
                if job.ecosystem == "npm":
                    touched_npm_manifests.extend(
                        m for m in [job.source_file, *job.extra_source_files] if m
                    )
                elif job.ecosystem == "PyPI":
                    has_pypi_bump = True
                elif job.ecosystem == "Go":
                    touched_go_manifests.extend(
                        m for m in [job.source_file, *job.extra_source_files] if m
                    )
                elif job.ecosystem == "GitHub Actions":
                    touched_gha_manifests.extend(
                        m for m in [job.source_file, *job.extra_source_files] if m
                    )
            elif job.kind == "update_batch":
                self._append_log(
                    job,
                    f"[hawkeye] Aplicando lote de {len(job.batch_items)} actualizaciones en el mismo worktree…",
                )
                for item in job.batch_items:
                    sub_job = ExecutionJob(
                        id=job.id,
                        kind=item["kind"],
                        project=job.project,
                        subproject=job.subproject,
                        repo_path=job.repo_path,
                        component=item["component"],
                        service=item.get("service"),
                        ecosystem=item.get("ecosystem"),
                        source_file=item.get("source_file"),
                        extra_source_files=list(item.get("extra_source_files") or []),
                        version_source=item.get("version_source"),
                        from_version=item.get("from_version"),
                        to_version=item.get("to_version"),
                        created_at=job.created_at,
                    )
                    if sub_job.kind == "update_docker":
                        has_docker_bump = True
                        msg = await self._apply_docker_bump(sub_job, wt)
                        self._append_log(job, f"[hawkeye] {msg}")
                        rel_df = _rel_in_repo(sub_job.source_file, sub_job.subproject)
                        if rel_df and Path(rel_df).name.lower().startswith("dockerfile"):
                            touched_dockerfiles.append(rel_df)
                    else:
                        gha_sha = await self._maybe_resolve_gha_sha(sub_job, wt)
                        msg = self._apply_dep_bump(sub_job, wt, resolved_gha_sha=gha_sha)
                        self._append_log(job, f"[hawkeye] {msg}")
                        if sub_job.ecosystem == "npm":
                            touched_npm_manifests.extend(
                                m for m in [sub_job.source_file, *sub_job.extra_source_files] if m
                            )
                        elif sub_job.ecosystem == "PyPI":
                            has_pypi_bump = True
                        elif sub_job.ecosystem == "Go":
                            touched_go_manifests.extend(
                                m for m in [sub_job.source_file, *sub_job.extra_source_files] if m
                            )
                        elif sub_job.ecosystem == "GitHub Actions":
                            touched_gha_manifests.extend(
                                m for m in [sub_job.source_file, *sub_job.extra_source_files] if m
                            )

            # Sync JS lockfiles (package-lock.json / pnpm-lock.yaml / yarn.lock) via non-root Docker node
            if touched_npm_manifests:
                seen_dirs: set[Path] = set()
                for m_raw in dict.fromkeys(touched_npm_manifests):
                    rel_manifest = _rel_in_repo(m_raw, job.subproject) or "package.json"
                    pkg_dir = (wt / rel_manifest).parent
                    if pkg_dir in seen_dirs:
                        continue
                    seen_dirs.add(pkg_dir)
                    if (pkg_dir / "package-lock.json").exists():
                        await self._sync_npm_lock_with_auto_resolve(
                            job,
                            wt,
                            pkg_dir,
                            rel_manifest,
                            original_npm_specs_by_dir.get(pkg_dir, {}),
                        )
                    elif (pkg_dir / "pnpm-lock.yaml").exists():
                        self._append_log(job, f"[hawkeye] Sincronizando pnpm-lock.yaml ({rel_manifest})…")
                        uflag = docker_user_flag()
                        pnpm_cmd = (
                            f"docker run --rm {uflag}-e HOME=/tmp -e COREPACK_HOME=/tmp/.corepack "
                            f"-v {shlex.quote(str(pkg_dir))}:/app -w /app node:22-alpine "
                            f'sh -c "corepack enable --install-directory /tmp/bin && PATH=/tmp/bin:$PATH pnpm install --lockfile-only"'
                        )
                        rc_p = await self._stream_command(job, pnpm_cmd, cwd=wt, idle_timeout=300)
                        if rc_p != 0:
                            raise RuntimeError(f"Sincronización pnpm-lock.yaml falló (exit code {rc_p}).")
                    elif (pkg_dir / "yarn.lock").exists():
                        self._append_log(job, f"[hawkeye] Sincronizando yarn.lock ({rel_manifest})…")
                        uflag = docker_user_flag()
                        yarn_cmd = (
                            f"docker run --rm {uflag}-e HOME=/tmp -e COREPACK_HOME=/tmp/.corepack "
                            f"-v {shlex.quote(str(pkg_dir))}:/app -w /app node:22-alpine "
                            f'sh -c "corepack enable --install-directory /tmp/bin && PATH=/tmp/bin:$PATH yarn install --mode=update-lockfile || yarn install"'
                        )
                        rc_y = await self._stream_command(job, yarn_cmd, cwd=wt, idle_timeout=300)
                        if rc_y != 0:
                            raise RuntimeError(f"Sincronización yarn.lock falló (exit code {rc_y}).")

            # Sync Go go.sum via go mod tidy (host go or non-root golang:1.24-alpine)
            if touched_go_manifests:
                seen_go_dirs: set[Path] = set()
                for m_raw in dict.fromkeys(touched_go_manifests):
                    rel_gm = _rel_in_repo(m_raw, job.subproject) or "go.mod"
                    go_dir = (wt / rel_gm).parent
                    if go_dir in seen_go_dirs:
                        continue
                    seen_go_dirs.add(go_dir)
                    self._append_log(job, f"[hawkeye] Ejecutando go mod tidy ({rel_gm})…")
                    if shutil.which("go"):
                        tidy_cmd = "go mod tidy"
                    else:
                        uflag = docker_user_flag()
                        tidy_cmd = (
                            f"docker run --rm {uflag}-e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go "
                            f"-v {shlex.quote(str(go_dir))}:/app -w /app golang:1.24-alpine go mod tidy"
                        )
                    rc_go = await self._stream_command(job, tidy_cmd, cwd=go_dir, idle_timeout=300)
                    if rc_go != 0:
                        raise RuntimeError(f"go mod tidy falló (exit code {rc_go}).")

            # Validate YAML syntax of bumped GitHub Actions workflow files
            if touched_gha_manifests:
                for m_raw in dict.fromkeys(touched_gha_manifests):
                    rel_wf = _rel_in_repo(m_raw, job.subproject)
                    if rel_wf and (wt / rel_wf).is_file():
                        try:
                            yaml.safe_load((wt / rel_wf).read_text(encoding="utf-8"))
                        except Exception as exc:
                            raise RuntimeError(f"YAML inválido tras bump en {rel_wf}: {exc}") from exc

            # Custom or native Python lockfile regeneration (verify.relock_command / uv.lock / poetry.lock)
            if (
                contract.verify.relock_command
                and job.kind != "test_only"
                and (has_pypi_bump or touched_dockerfiles)
            ):
                self._append_log(
                    job,
                    f"[hawkeye] Regenerando lockfiles ({contract.verify.relock_command})…",
                )
                relock_rc = await self._stream_command(
                    job,
                    contract.verify.relock_command,
                    cwd=wt,
                    idle_timeout=max(300, int(contract.verify.idle_timeout or 600)),
                )
                if relock_rc != 0:
                    raise RuntimeError(
                        f"El comando verify.relock_command falló con exit code {relock_rc}."
                    )
            elif has_pypi_bump and not contract.verify.relock_command:
                if (wt / "uv.lock").is_file() and shutil.which("uv"):
                    self._append_log(job, "[hawkeye] Sincronizando uv.lock…")
                    rc_uv = await self._stream_command(job, "uv lock", cwd=wt, idle_timeout=300)
                    if rc_uv != 0:
                        raise RuntimeError(f"uv lock falló (exit code {rc_uv}).")
                elif (wt / "poetry.lock").is_file() and shutil.which("poetry"):
                    self._append_log(job, "[hawkeye] Sincronizando poetry.lock…")
                    rc_po = await self._stream_command(
                        job, "poetry lock --no-update", cwd=wt, idle_timeout=300
                    )
                    if rc_po != 0:
                        raise RuntimeError(f"poetry lock falló (exit code {rc_po}).")

            # Capture git diff before test artifacts
            if (wt / ".git").exists():
                _, diff_txt = await _run_capture(["git", "diff"], cwd=wt)
                job.diff = diff_txt
                job.deploy_not_needed = diff_touches_only_non_runtime(diff_txt)
                if job.kind != "test_only" and not diff_txt.strip():
                    raise RuntimeError("El bump no produjo cambios en git diff.")
                if job.kind != "test_only":
                    pairs = (
                        [
                            (str(it.get("component") or ""), it.get("from_version"))
                            for it in job.batch_items
                        ]
                        if job.kind == "update_batch" and job.batch_items
                        else [(job.component, job.from_version)]
                    )
                    coupled: list[dict[str, Any]] = []
                    seen_loc: set[tuple[str, int]] = set()
                    for comp_name, from_v in pairs:
                        for hit in find_coupled_version_references(wt, comp_name, from_v, diff_txt):
                            loc = (hit["file"], int(hit["line"]))
                            if loc not in seen_loc:
                                seen_loc.add(loc)
                                coupled.append(hit)
                    job.coupled_refs = coupled[:10]
                    if job.coupled_refs:
                        self._append_log(
                            job,
                            f"[hawkeye] AVISO: se detectaron {len(job.coupled_refs)} referencia(s) acopladas "
                            "a la versión anterior en otros archivos del repo:",
                        )
                        for hit in job.coupled_refs:
                            self._append_log(
                                job,
                                f"[hawkeye]   - {hit['file']}:{hit['line']} → {hit['snippet']}",
                            )
                self._emit_job(job)

            # Step 2: Determine verification command from contract
            cmd: str | None = None
            extra_env: dict[str, str] = {}

            if contract.skip_tests:
                self._append_log(
                    job, f"[hawkeye] Contrato marca skip_tests=true ({contract.notes})."
                )
                job.exit_code = 0
                job.status = "passed"
                job.finished_at = _now_iso()
                self._emit_job(job)
                return

            if (
                job.kind != "test_only"
                and touched_gha_manifests
                and job.deploy_not_needed
                and not has_docker_bump
                and not has_pypi_bump
                and not touched_npm_manifests
                and not touched_go_manifests
            ):
                self._append_log(
                    job,
                    "[hawkeye] Solo se modificaron workflows de GitHub Actions (.github/workflows/*.yml); "
                    "sintaxis YAML validada OK (omitida la suite pesada de runtime).",
                )
                job.command_executed = "validación YAML (.github/workflows)"
                job.exit_code = 0
                job.status = "passed"
                job.finished_at = _now_iso()
                self._emit_job(job)
                return

            if (
                job.kind == "update_docker"
                and contract.docker_update_test_command
                and "{service}" in contract.docker_update_test_command
                and job.version_source
                and "versions.env" in job.version_source
            ):
                svc = job.service or ""
                if svc.endswith("(base)"):
                    resolved_svc = self._resolve_compose_build_service(
                        wt, _rel_in_repo(job.source_file, job.subproject), job.version_source
                    )
                    if resolved_svc:
                        svc = resolved_svc
                cmd = contract.docker_update_test_command.format(
                    service=shlex.quote(svc), tag=shlex.quote(job.to_version or "")
                )
            elif (
                job.kind == "update_docker"
                and contract.docker_update_test_command
                and "{service}" not in contract.docker_update_test_command
            ):
                cmd = contract.docker_update_test_command
            elif (
                job.kind == "update_batch"
                and contract.docker_update_test_command
                and "{service}" in contract.docker_update_test_command
            ):
                # In a versions.env batch, versions.env already holds ALL bumped tags;
                # run update-test.sh for the first versions.env service so the whole ephemeral stack boots together!
                ver_item = next(
                    (
                        it
                        for it in job.batch_items
                        if it.get("kind") == "update_docker"
                        and "versions.env" in str(it.get("version_source") or "")
                    ),
                    None,
                )
                if ver_item:
                    svc = str(ver_item.get("service") or "").split(",")[0].strip()
                    if svc.endswith("(base)"):
                        resolved_svc = self._resolve_compose_build_service(
                            wt,
                            _rel_in_repo(str(ver_item.get("source_file") or "") or None, job.subproject),
                            str(ver_item.get("version_source") or "") or None,
                        )
                        if resolved_svc:
                            svc = resolved_svc
                    cmd = contract.docker_update_test_command.format(
                        service=shlex.quote(svc), tag=shlex.quote(str(ver_item.get("to_version") or ""))
                    )
                else:
                    cmd = contract.test_command
            elif touched_npm_manifests and contract.node_test_dirs:
                rel_dirs = list(
                    dict.fromkeys(
                        str(Path(_rel_in_repo(m, job.subproject) or "package.json").parent)
                        for m in touched_npm_manifests
                    )
                )
                if contract.test_command and "make test" in contract.test_command and rel_dirs == ["portal"]:
                    cmd = contract.test_command
                else:
                    dir_cmds: list[str] = []
                    allowed_test_dirs = set(contract.node_test_dirs)
                    for rel_dir in rel_dirs:
                        sub = "" if rel_dir == "." else f"/{rel_dir}"
                        pkg_json_path = wt / rel_dir / "package.json"
                        extra_checks = ""
                        if pkg_json_path.exists():
                            try:
                                scripts = json.loads(pkg_json_path.read_text(encoding="utf-8")).get("scripts") or {}
                                if "typecheck" in scripts:
                                    extra_checks += " && npm run typecheck"
                                if "build" in scripts:
                                    extra_checks += " && npm run build"
                            except Exception:
                                pass
                        run_tests = " && npm test" if rel_dir in allowed_test_dirs else ""
                        uflag = docker_user_flag()
                        dir_cmds.append(
                            f"docker run --rm {uflag}-e HOME=/tmp -e npm_config_cache=/tmp/.npm "
                            f'-v "$PWD{sub}:/app" -w /app node:22-alpine '
                            f'sh -c "npm install --no-audit --no-fund && npm ls --depth=0{extra_checks}{run_tests}"'
                        )
                    cmd = " && ".join(dir_cmds)
            elif has_docker_bump and contract.docker_update_test_command and "{service}" not in contract.docker_update_test_command:
                cmd = contract.docker_update_test_command
            else:
                cmd = contract.test_command

            if not cmd:
                raise RuntimeError("No hay comando de test definido para este repositorio.")

            # If this Docker bump has a declarative or built-in migration rehearsal (e.g. pg_dumpall_restore / volume_upgrade_smoke), run it first
            migration_cmd = self._resolve_migration_command(job, contract, repo_root=wt)
            if migration_cmd:
                self._append_log(
                    job,
                    "[hawkeye] Ejecutando ensayo de migración antes de la suite estándar…",
                )
                cmd = f"{migration_cmd} && {cmd}"

            # When a Dockerfile base image was bumped and build_dockerfiles != "never", build it before running tests
            should_build_df = (
                contract.verify.build_dockerfiles == "always"
                or (
                    contract.verify.build_dockerfiles == "auto"
                    and (contract.source == "auto" or contract.schema_version >= 2)
                )
            )
            if (
                should_build_df
                and touched_dockerfiles
                and "update-test.sh" not in cmd
                and "docker build" not in cmd
                and " build " not in cmd
            ):
                build_cmds = self._dockerfile_build_commands(wt, touched_dockerfiles)
                if build_cmds:
                    cmd = " && ".join([*build_cmds, cmd])

            # Append per-component config_overrides verification & extra_test hooks from .hawkeye.yml v2
            comp_cmds = self._component_extra_commands(job, contract)
            if comp_cmds:
                cmd = " && ".join([cmd, *comp_cmds])

            if contract.python_test_dir or has_pypi_bump:
                extra_env = await self._prepare_python_env(job, wt, contract)

            job.command_executed = cmd
            self._emit_job(job)

            idle_s = max(
                int(contract.verify.idle_timeout or 600),
                900 if contract.heavy else 600,
            )
            rc = await self._stream_command(job, cmd, cwd=wt, env=extra_env, idle_timeout=idle_s)
            job.exit_code = rc

            # Remove temporary symlink/venv inside worktree after tests so worktree stays clean
            py_rel = contract.python_test_dir or "."
            tmp_venv = wt / py_rel / ".venv"
            if tmp_venv.is_symlink():
                tmp_venv.unlink()
            elif tmp_venv.exists() and (contract.python_test_dir or has_pypi_bump):
                shutil.rmtree(tmp_venv, ignore_errors=True)

            if job.status == "discarded":
                await self._cleanup_worktree(job, delete_branch=(job.kind != "test_only"))
            elif rc == 0:
                job.status = "passed"
                self._append_log(job, "[hawkeye] VERIFICACIÓN EXITOSA (exit code 0).")
                self._record_activity(
                    "job_passed",
                    f"OK: {job.component} en {job.subproject or job.project} pasó los tests",
                    job.project,
                )
            else:
                job.status = "failed"
                job.error = f"El comando de verificación finalizó con exit code {rc}."
                self._append_log(job, f"[hawkeye] VERIFICACIÓN FALLIDA (exit code {rc}).")
                self._record_activity(
                    "job_failed",
                    f"FALLÓ: {job.component} en {job.subproject or job.project} (exit {rc})",
                    job.project,
                )

            # Auto-cleanup detached/temporary worktree on test_only or failed runs (logs & diff are persisted in SQLite)
            if job.kind == "test_only" or job.status == "failed":
                is_hwk_branch = bool(job.branch and job.branch.startswith("hawkeye/"))
                await self._cleanup_worktree(job, delete_branch=(job.kind != "test_only" and is_hwk_branch))
                if job.status == "failed" and job.kind not in ("deploy", "release"):
                    self._append_log(job, "[hawkeye] Worktree y rama temporal eliminados automáticamente.")

        except Exception as exc:
            if job.status != "discarded":
                job.status = "deploy_failed" if is_deploy_phase else "failed"
                job.error = str(exc)
                self._append_log(job, f"[hawkeye] ERROR: {exc}")
                self._record_activity(
                    "deploy_failed" if is_deploy_phase else "job_failed",
                    f"Error {'desplegando' if is_deploy_phase else 'en'} {job.component} ({job.subproject or job.project}): {exc}",
                    job.project,
                )
            if not is_deploy_phase and (
                job.kind == "test_only" or job.status in ("discarded", "failed")
            ):
                is_hwk_branch = bool(job.branch and job.branch.startswith("hawkeye/"))
                await self._cleanup_worktree(job, delete_branch=(job.kind != "test_only" and is_hwk_branch))
        finally:
            job.finished_at = _now_iso()
            self._active_job_id = None
            self._emit_job(job)

    async def _run_deploy_job(self, job: ExecutionJob, contract: RepoContract) -> None:
        repo = Path(job.repo_path)
        if not job.dry_run and not job.deploy_prev_ref:
            try:
                ok_probe, probe, _ = await self._probe_remote_deploy_state(contract)
                if ok_probe:
                    if contract.deploy.method == "ssh_docker_load":
                        env_img = probe.get("remote_env_image") or ""
                        if ":" in env_img:
                            job.deploy_prev_ref = env_img.rsplit(":", 1)[1].strip()
                    elif probe.get("remote_commit"):
                        job.deploy_prev_ref = str(probe["remote_commit"])
            except Exception:
                pass
        steps = build_deploy_plan(
            contract,
            tag=job.deploy_tag,
            dry_run=job.dry_run,
            create_release=job.create_release,
            rollback_ref=job.rollback_ref,
        )
        verb = "rollback" if job.is_rollback else contract.deploy.method
        job.command_executed = f"{verb} → {contract.deploy.target}" + (
            f" ({job.rollback_ref})" if job.rollback_ref else ""
        ) + (" (dry-run)" if job.dry_run else "")
        idle_to = max(300, int(contract.verify.idle_timeout or 600))
        self._append_log(
            job,
            f"[hawkeye-deploy] Iniciando {'simulación ' if job.dry_run else ''}despliegue de "
            f"{job.subproject or job.project} en {job.deploy_target} ({len(steps)} pasos)…",
        )
        for idx, (label, cmd) in enumerate(steps, start=1):
            self._append_log(job, f"\n[hawkeye-deploy] [{idx}/{len(steps)}] {label}")
            rc = await self._stream_command(job, cmd, cwd=repo, idle_timeout=idle_to)
            if job.status == "discarded":
                return
            if rc != 0:
                job.exit_code = rc
                hint = ssh_failure_hint("\n".join(job.logs[-40:]), str(job.deploy_target or contract.deploy.target))
                if hint:
                    self._append_log(job, f"[hawkeye-deploy] Sugerencia: {hint}")
                raise RuntimeError(f"Paso '{label}' falló con exit code {rc}.")

        if not job.dry_run and contract.deploy.post_checks:
            self._append_log(
                job,
                f"\n[hawkeye-deploy] Verificando {len(contract.deploy.post_checks)} post-checks HTTP…",
            )
            results = await check_post_deploy_urls(contract.deploy.post_checks)
            job.post_check_results = results
            failed = [r for r in results if not r["ok"]]
            for r in results:
                mark = "OK" if r["ok"] else "FALLA"
                self._append_log(
                    job,
                    f"[hawkeye-deploy]   {mark}: {r['url']} (esperado {r['expected']}, obtuvo {r['actual']})",
                )
            if failed:
                job.exit_code = 1
                summary = "; ".join(f"{f['url']} ({f['error']})" for f in failed)
                raise RuntimeError(f"Post-checks de despliegue fallaron: {summary}")

        job.exit_code = 0
        if job.dry_run:
            job.deploy_dry_run_passed = True
            job.status = "merged" if job.kind != "deploy" else "passed"
        else:
            job.status = "deployed"
            job.deployed_at = _now_iso()
        self._append_log(
            job,
            f"[hawkeye-deploy] {'SIMULACIÓN OK' if job.dry_run else 'DESPLIEGUE EXITOSO'} en {job.deploy_target}.",
        )
        self._record_activity(
            "deploy_passed",
            f"{'Dry-run OK' if job.dry_run else 'Desplegado'} {job.subproject or job.project} → {job.deploy_target}",
            job.project,
        )

    async def _run_release_job(self, job: ExecutionJob, contract: RepoContract) -> None:
        repo = Path(job.repo_path)
        tag = _validate_tag(job.deploy_tag or "")
        wf = contract.release.workflow or "release.yml"
        tq = shlex.quote(tag)
        wf_q = shlex.quote(wf)
        job.command_executed = f"git tag -a {tag} && git push origin {tag} && gh run watch ({wf})"

        steps = [
            (
                "Verificar árbol git limpio",
                'test -z "$(git status --porcelain)" || { echo "Árbol git local con cambios sin commitear." >&2; exit 1; }',
            ),
            (
                f"Crear y pushear tag {tag}",
                f'git rev-parse -q --verify "refs/tags/{tag}" >/dev/null || git tag -a {tq} -m {shlex.quote(f"Release {tag}")}; '
                f"git push origin {tq}",
            ),
            (
                f"Esperar workflow {wf} en GitHub Actions",
                f"sleep 4; RUN_ID=$(gh run list --workflow {wf_q} --limit 5 --json databaseId,headBranch "
                f"-q {shlex.quote(f'.[] | select(.headBranch == \"{tag}\") | .databaseId')} | head -n 1); "
                f'if [ -n "$RUN_ID" ]; then gh run watch "$RUN_ID" --exit-status; '
                f'else echo "[hawkeye-release] No se encontró run automático de {wf} para {tag}; revisá GitHub Actions."; fi',
            ),
        ]
        for idx, (label, cmd) in enumerate(steps, start=1):
            self._append_log(job, f"\n[hawkeye-release] [{idx}/{len(steps)}] {label}")
            rc = await self._stream_command(job, cmd, cwd=repo, idle_timeout=600)
            if job.status == "discarded":
                return
            if rc != 0:
                job.exit_code = rc
                raise RuntimeError(f"Paso '{label}' falló con exit code {rc}.")

        job.exit_code = 0
        job.status = "passed"
        self._append_log(job, f"[hawkeye-release] Release {tag} publicado correctamente.")
        self._record_activity(
            "release_passed",
            f"Release {tag} publicado en {job.subproject or job.project}",
            job.project,
        )

    async def _cleanup_worktree(self, job: ExecutionJob, delete_branch: bool) -> None:
        repo = Path(job.repo_path)
        wt = Path(job.worktree_path) if job.worktree_path else None
        if wt and wt.exists():
            if (repo / ".git").exists():
                await _run_capture(["git", "worktree", "remove", "--force", str(wt)], cwd=repo)
            if wt.exists():
                shutil.rmtree(wt, ignore_errors=True)
        if delete_branch and job.branch and (repo / ".git").exists():
            await _run_capture(["git", "branch", "-D", job.branch], cwd=repo)
        job.worktree_path = None

    async def commit_job(self, job_id: str, *, emit: bool = True) -> ExecutionJob:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if job.status not in ("passed",):
            raise ValueError(f"Solo se pueden commitear jobs aprobados (estado actual: {job.status})")
        if not job.worktree_path or not Path(job.worktree_path).exists():
            raise ValueError("El worktree temporal ya no existe.")

        wt = Path(job.worktree_path)
        repo = Path(job.repo_path)
        if not (repo / ".git").exists():
            raise ValueError("El repositorio no está inicializado con git.")

        rc_add, out_add = await _run_capture(["git", "add", "-u"], cwd=wt)
        if rc_add != 0:
            raise RuntimeError(f"git add falló: {out_add}")

        if job.kind == "update_batch":
            title = f"chore(deps): actualizar lote de {len(job.batch_items)} dependencias"
            lines = [
                f"- {it.get('component')}: {it.get('from_version')} -> {it.get('to_version')}"
                for it in job.batch_items
            ]
            body = (
                "Lote verificado automáticamente en worktree aislado por Hawkeye:\n"
                + "\n".join(lines)
                + f"\n\nComando ejecutado: {job.command_executed or 'N/A'}"
            )
        else:
            title = f"chore(deps): actualizar {job.component} a {job.to_version}"
            body = (
                f"Actualización verificada automáticamente en worktree aislado por Hawkeye.\n"
                f"Anterior: {job.from_version}\n"
                f"Nueva: {job.to_version}\n"
                f"Comando ejecutado: {job.command_executed or 'N/A'}"
            )
        rc_c, out_c = await _run_capture(["git", "commit", "-m", title, "-m", body], cwd=wt)
        if rc_c != 0:
            raise RuntimeError(f"git commit falló: {out_c}")

        _, sha = await _run_capture(["git", "rev-parse", "--short", "HEAD"], cwd=wt)
        job.commit_hash = sha
        await self._cleanup_worktree(job, delete_branch=False)
        job.status = "committed"
        self._append_log(job, f"[hawkeye] Commit {sha} guardado en rama '{job.branch}'.")
        self._record_activity(
            "job_committed",
            f"Rama {job.branch} ({sha}) guardada en {job.subproject or job.project}",
            job.project,
        )
        if emit:
            self._emit_job(job)
        else:
            self.cache.save_job(job.id, job.model_dump())
        return job

    async def _gh_pr_list_open_json(self, repo: Path) -> list[dict[str, Any]]:
        fields = "number,title,url,headRefName"
        proc = await asyncio.create_subprocess_exec(
            "gh",
            "pr",
            "list",
            "--state",
            "open",
            "--limit",
            "30",
            "--json",
            fields,
            cwd=str(repo),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20)
        except TimeoutError:
            proc.kill()
            return []
        if (proc.returncode or 0) != 0:
            return []
        stdout = stdout_b.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(stdout)
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            bracket = stdout.find("[")
            if bracket != -1:
                try:
                    parsed = json.loads(stdout[bracket:])
                    return parsed if isinstance(parsed, list) else []
                except json.JSONDecodeError:
                    pass
            return []

    def _collect_open_prs_for_duplicate_check(
        self, job: ExecutionJob, remote_prs: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        merged: list[dict[str, Any]] = []
        by_url: dict[str, dict[str, Any]] = {}
        for pr in remote_prs:
            url = str(pr.get("url") or "").strip()
            entry = {
                "number": pr.get("number"),
                "title": pr.get("title") or "",
                "url": url,
                "headRefName": pr.get("headRefName") or "",
                "components": [],
                "local_job_id": None,
            }
            if url:
                by_url[url] = entry
            merged.append(entry)

        for other in self.jobs.values():
            if other.id == job.id or other.status != "pr_opened" or not other.pr_url:
                continue
            if other.repo_path != job.repo_path:
                continue
            comps = (
                [str(it.get("component") or "") for it in other.batch_items]
                if other.kind == "update_batch" and other.batch_items
                else ([other.component] if other.component else [])
            )
            existing = by_url.get(other.pr_url)
            if existing is not None:
                existing["local_job_id"] = other.id
                existing["components"] = comps
            else:
                merged.append(
                    {
                        "number": None,
                        "title": f"chore(deps): actualizar {other.component} a {other.to_version or ''}".strip(),
                        "url": other.pr_url,
                        "headRefName": other.branch or "",
                        "components": comps,
                        "local_job_id": other.id,
                    }
                )
        return merged

    def _collect_cves_and_changelogs_for_pr(
        self, job: ExecutionJob
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Read cached project vulnerabilities and release notes for the component(s) in `job`."""
        targets: list[tuple[str, str | None, str | None, str | None]] = []
        if job.kind == "update_batch" and job.batch_items:
            for it in job.batch_items:
                targets.append(
                    (
                        str(it.get("component") or "").strip(),
                        it.get("ecosystem"),
                        it.get("from_version"),
                        it.get("to_version"),
                    )
                )
        elif job.component:
            targets.append((job.component.strip(), job.ecosystem, job.from_version, job.to_version))

        target_names = {t[0].lower() for t in targets if t[0]}
        cves_seen: dict[str, dict[str, Any]] = {}
        try:
            for proj in self.cache.load_all_projects():
                if proj.get("name") != job.project:
                    continue
                for v in proj.get("vulnerabilities") or []:
                    pkg = str(v.get("package_name") or "").strip().lower()
                    vsub = v.get("subproject")
                    if job.subproject and vsub and vsub != job.subproject:
                        continue
                    if pkg in target_names:
                        vid = str(v.get("id") or "").strip()
                        if vid and vid not in cves_seen:
                            cves_seen[vid] = v
                break
        except Exception:
            pass

        changelogs: list[dict[str, Any]] = []
        for comp, eco, fver, tver in targets:
            if not (comp and eco and fver and tver):
                continue
            try:
                cached = self.cache.get_kv(f"changelog:{eco}:{comp.lower()}:{fver}:{tver}")
                if isinstance(cached, dict) and (
                    cached.get("releases") or cached.get("compare_url") or cached.get("has_breaking")
                ):
                    changelogs.append({"component": comp, **cached})
            except Exception:
                continue

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        ordered_cves = sorted(
            cves_seen.values(),
            key=lambda x: (sev_order.get(str(x.get("severity") or "").upper(), 9), str(x.get("id") or "")),
        )
        return ordered_cves, changelogs

    async def open_pr_for_job(
        self,
        job_id: str,
        *,
        supersede_existing: bool = False,
        force_new: bool = False,
    ) -> ExecutionJob:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if job_id in self._pr_in_flight:
            raise RuntimeError("Ya se está abriendo el Pull Request para este hilo.")
        self._pr_in_flight.add(job_id)
        committed_now = False
        try:
            repo = Path(job.repo_path)

            # Duplicate open PR check BEFORE committing/pushing a redundant branch
            if not force_new and (repo / ".git").exists():
                remote_prs = await self._gh_pr_list_open_json(repo)
                candidates = self._collect_open_prs_for_duplicate_check(job, remote_prs)
                dup = match_duplicate_open_pr(job, candidates)
                if dup:
                    if supersede_existing:
                        old_url = str(dup.get("url") or "")
                        if old_url:
                            target_desc = (
                                f"{job.component} → {job.to_version}"
                                if job.to_version
                                else job.component
                            )
                            await _run_capture(
                                [
                                    "gh",
                                    "pr",
                                    "close",
                                    old_url,
                                    "--delete-branch",
                                    "--comment",
                                    f"Reemplazado por nueva actualización desde Hawkeye ({target_desc}).",
                                ],
                                cwd=repo,
                                timeout=45,
                            )
                            self._append_log(
                                job, f"[hawkeye] PR anterior reemplazado y cerrado: {old_url}"
                            )
                            old_job_id = dup.get("local_job_id")
                            if old_job_id and old_job_id in self.jobs:
                                old_job = self.jobs[old_job_id]
                                old_job.status = "discarded"
                                self._append_log(
                                    old_job,
                                    f"[hawkeye] Reemplazado por nuevo hilo {job.id}.",
                                )
                                self._emit_job(old_job)
                    else:
                        num = f"#{dup['number']}" if dup.get("number") else "abierto"
                        raise DuplicatePrError(
                            f"Ya existe un Pull Request {num} abierto para {job.component}: {dup.get('title') or dup.get('url')}",
                            existing_pr=dup,
                        )

            if job.status == "passed":
                await self.commit_job(job_id, emit=False)
                committed_now = True
            if job.status != "committed" or not job.branch:
                raise ValueError("El job debe estar commiteado en una rama antes de abrir PR.")

            rc_push, out_push = await _run_capture(
                ["git", "push", "-u", "origin", job.branch], cwd=repo, timeout=60
            )
            if rc_push != 0:
                raise RuntimeError(f"git push falló: {out_push}")

            return await self._create_github_pr(job, repo)
        except Exception:
            if committed_now:
                self._emit_job(job)
            raise
        finally:
            self._pr_in_flight.discard(job_id)

    def _build_pr_title_and_body(self, job: ExecutionJob, repo: Path) -> tuple[str, str]:
        files_n, ins_n, dels_n = summarize_diff_stats(job.diff)
        diff_summary = (
            f" (`{files_n}` archivo(s), `+{ins_n}` / `-{dels_n}` líneas)" if files_n > 0 else ""
        )
        if job.kind == "update_batch":
            title = f"chore(deps): actualizar lote de {len(job.batch_items)} dependencias"
            items_md = "\n".join(
                f"- `{it.get('component')}`: `{it.get('from_version')}` → `{it.get('to_version')}`"
                for it in job.batch_items
            )
            body = (
                "Lote de actualizaciones generado y verificado en worktree aislado con **Hawkeye**.\n\n"
                f"{items_md}\n\n"
                f"- **Verificación local:** `{job.command_executed or 'OK'}` (exit code `0`){diff_summary}\n"
            )
        else:
            title = f"chore(deps): actualizar {job.component} a {job.to_version}"
            body = (
                f"Actualización generada y verificada en worktree aislado con **Hawkeye**.\n\n"
                f"- **Componente:** `{job.component}`\n"
                f"- **Versión:** `{job.from_version}` → `{job.to_version}`\n"
                f"- **Verificación local:** `{job.command_executed or 'OK'}` (exit code `0`){diff_summary}\n"
            )

        extra_sections: list[str] = []

        # Enrich with CVEs addressed & cached release notes
        cves, changelogs = self._collect_cves_and_changelogs_for_pr(job)
        if cves:
            cve_lines = []
            for v in cves[:10]:
                vid = str(v.get("id") or "")
                sev = str(v.get("severity") or "UNKNOWN").upper()
                fixed = v.get("fixed_version")
                fix_txt = f" · corregido en `{fixed}`" if fixed else ""
                cve_lines.append(f"- [`{vid}`]({_cve_reference_url(vid)}) (**{sev}**){fix_txt}")
            extra_sections.append("### Seguridad (CVEs abordados)\n" + "\n".join(cve_lines))

        if changelogs:
            cl_lines = []
            for cl in changelogs[:4]:
                comp_name = cl.get("component") or ""
                brk = " — **posibles breaking changes**" if cl.get("has_breaking") else ""
                cmp_url = cl.get("compare_url")
                if cmp_url:
                    cl_lines.append(f"- `{comp_name}`: [Comparar cambios en GitHub]({cmp_url}){brk}")
                else:
                    cl_lines.append(f"- `{comp_name}`{brk}")
                for rel in (cl.get("releases") or [])[:3]:
                    tag = rel.get("tag") or ""
                    rurl = rel.get("url")
                    if tag and rurl:
                        cl_lines.append(f"  - [{tag}]({rurl})")
            extra_sections.append("### Notas de release\n" + "\n".join(cl_lines))

        if job.coupled_refs:
            ref_lines = [
                f"- `{r.get('file')}:{r.get('line')}` — `{r.get('snippet')}`"
                for r in job.coupled_refs[:10]
            ]
            extra_sections.append(
                "### Posibles referencias acopladas (revisar)\n"
                "Se encontraron menciones a la versión anterior en archivos de infraestructura/CI no tocados por este bump:\n"
                + "\n".join(ref_lines)
            )

        # Enrich PR description with .hawkeye.yml v2 release/deploy/migration checklist
        contract = resolve_repo_contract(repo, job.subproject or job.project)
        if contract.release.downstream:
            ds_lines = [
                f"- `{d.repo}` → `{d.file}`" + (f" (`{d.var}`)" if d.var else "")
                for d in contract.release.downstream
            ]
            extra_sections.append("### Impacto downstream\n" + "\n".join(ds_lines))
        if contract.deploy.target or contract.deploy.post_checks:
            dep_lines = []
            if contract.deploy.target:
                dep_lines.append(
                    f"- **Target:** `{contract.deploy.target}` (método: `{contract.deploy.method}`)"
                    + (f" en `{contract.deploy.remote_dir}`" if contract.deploy.remote_dir else "")
                )
            for pc in contract.deploy.post_checks:
                dep_lines.append(
                    f"- [ ] Verificar `{pc.url}` (esperado HTTP `{pc.expect_status}`)"
                    + (f" — {pc.description}" if pc.description else "")
                )
            extra_sections.append("### Despliegue y verificación post-deploy\n" + "\n".join(dep_lines))
        if extra_sections:
            body = body + "\n" + "\n\n".join(extra_sections) + "\n"
        return title, body

    async def _create_github_pr(self, job: ExecutionJob, repo: Path) -> ExecutionJob:
        title, body = self._build_pr_title_and_body(job, repo)

        rc_pr, out_pr = await _run_capture(
            ["gh", "pr", "create", "--head", job.branch, "--title", title, "--body", body],
            cwd=repo,
            timeout=60,
        )
        if rc_pr != 0:
            raise RuntimeError(f"gh pr create falló: {out_pr}")

        pr_url = extract_github_pr_url(out_pr)
        job.pr_url = pr_url
        job.status = "pr_opened"
        self._append_log(job, f"[hawkeye] Pull Request creado: {pr_url}")
        self._record_activity(
            "job_pr",
            f"PR abierto para {job.component} en {job.subproject or job.project}",
            job.project,
        )
        self._emit_job(job)
        return job

    async def _gh_pr_view_json(self, pr_url: str, repo: Path) -> dict[str, Any]:
        fields = "state,mergeable,mergeStateStatus,statusCheckRollup,title,headRefName,baseRefName,url,mergeCommit,mergedAt"
        proc = await asyncio.create_subprocess_exec(
            "gh",
            "pr",
            "view",
            pr_url,
            "--json",
            fields,
            cwd=str(repo),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30)
        except TimeoutError as exc:
            proc.kill()
            raise RuntimeError("Tiempo de espera agotado consultando GitHub.") from exc
        stdout = stdout_b.decode("utf-8", errors="replace").strip()
        stderr = stderr_b.decode("utf-8", errors="replace").strip()
        if (proc.returncode or 0) != 0:
            raise RuntimeError(f"gh pr view falló: {stderr or stdout}")
        try:
            return json.loads(stdout)
        except json.JSONDecodeError as exc:
            # Defensive fallback if a wrapper injected non-JSON lines before the object
            brace = stdout.find("{")
            if brace != -1:
                try:
                    return json.loads(stdout[brace:])
                except json.JSONDecodeError:
                    pass
            raise RuntimeError(f"Respuesta inválida de gh pr view: {stdout[:200]}") from exc

    async def _gh_post_merge_runs_json(
        self, workflow: str, commit_sha: str, repo: Path
    ) -> list[dict[str, Any]]:
        proc = await asyncio.create_subprocess_exec(
            "gh",
            "run",
            "list",
            "--workflow",
            workflow,
            "--commit",
            commit_sha,
            "--limit",
            "5",
            "--json",
            "status,conclusion,url,name,displayTitle,databaseId",
            cwd=str(repo),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20)
        except TimeoutError:
            proc.kill()
            return []
        if proc.returncode != 0:
            return []
        stdout = stdout_b.decode("utf-8", errors="replace").strip()
        try:
            parsed = json.loads(stdout)
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            bracket = stdout.find("[")
            if bracket != -1:
                try:
                    parsed = json.loads(stdout[bracket:])
                    return parsed if isinstance(parsed, list) else []
                except json.JSONDecodeError:
                    pass
            return []

    async def get_pr_status(self, job_id: str) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if not job.pr_url:
            raise ValueError("Este job no tiene un Pull Request asociado.")

        repo = Path(job.repo_path)
        raw = await self._gh_pr_view_json(job.pr_url, repo)
        status = parse_pr_status_payload(raw)
        if status["pr_state"] == "MERGED" and job.status in ("pr_opened", "committed", "passed"):
            job.status = "merged"
            if job.branch and job.branch.startswith("hawkeye/") and (repo / ".git").exists():
                await _run_capture(["git", "branch", "-D", job.branch], cwd=repo)
            self._emit_job(job)
        elif status["pr_state"] == "CLOSED" and job.status == "pr_opened":
            job.status = "discarded"
            if job.branch and job.branch.startswith("hawkeye/") and (repo / ".git").exists():
                await _run_capture(["git", "branch", "-D", job.branch], cwd=repo)
            self._append_log(job, "[hawkeye] Pull Request cerrado en GitHub.")
            self._emit_job(job)
        if status["pr_state"] == "MERGED" and status.get("merge_commit"):
            contract = resolve_repo_contract(repo, job.subproject or job.project)
            wf = effective_wait_workflow(repo, contract.deploy.wait_workflow)
            if wf:
                runs = await self._gh_post_merge_runs_json(wf, str(status["merge_commit"]), repo)
                pm = parse_post_merge_runs(runs, wf, merged_at=status.get("merged_at"))
                status["post_merge_ci"] = pm
                status["ready_to_deploy"] = pm["state"] in ("passed", "none")
        return status

    async def update_pr_branch_for_job(
        self, job_id: str, *, rebase: bool = False
    ) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if not job.pr_url:
            raise ValueError("Este job no tiene un Pull Request asociado.")
        if job.status != "pr_opened":
            raise ValueError("Solo se puede actualizar la rama de un Pull Request abierto.")

        repo = Path(job.repo_path)
        cmd = ["gh", "pr", "update-branch", job.pr_url]
        if rebase:
            cmd.append("--rebase")
        rc, out = await _run_capture(cmd, cwd=repo, timeout=60)
        if rc != 0:
            raise RuntimeError(
                f"No se pudo actualizar la rama del PR (posibles conflictos manuales): {out}"
            )
        mode_lbl = "rebase" if rebase else "merge con rama base"
        self._append_log(job, f"[hawkeye] Rama del PR actualizada ({mode_lbl}): {job.pr_url}")
        self._record_activity(
            "job_pr_update",
            f"Rama de PR actualizada para {job.component} en {job.subproject or job.project}",
            job.project,
        )
        self._emit_job(job)
        try:
            pr_status = await self.get_pr_status(job_id)
        except Exception:
            pr_status = None
        return {"job": job.model_dump(), "pr_status": pr_status}

    async def close_pr_for_job(self, job_id: str, comment: str = "") -> ExecutionJob:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if not job.pr_url:
            raise ValueError("Este job no tiene un Pull Request asociado.")

        repo = Path(job.repo_path)
        note = comment.strip() or "Cerrado desde Hawkeye."
        rc, out = await _run_capture(
            ["gh", "pr", "close", job.pr_url, "--delete-branch", "--comment", note],
            cwd=repo,
            timeout=60,
        )
        if rc != 0 and "already closed" not in out.lower():
            raise RuntimeError(f"gh pr close falló: {out}")

        if job.branch and job.branch.startswith("hawkeye/") and (repo / ".git").exists():
            await _run_capture(["git", "branch", "-D", job.branch], cwd=repo)
        await self._cleanup_worktree(job, delete_branch=False)

        job.status = "discarded"
        self._append_log(job, f"[hawkeye] Pull Request cerrado en GitHub: {job.pr_url}")
        self._record_activity(
            "job_pr_closed",
            f"PR cerrado para {job.component} en {job.subproject or job.project}",
            job.project,
        )
        self._emit_job(job)
        return job

    async def merge_pr_for_job(
        self,
        job_id: str,
        method: Literal["merge", "squash", "rebase"] = "merge",
        force: bool = False,
    ) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        if not job.pr_url:
            raise ValueError("Este job no tiene un Pull Request asociado.")
        if method not in ("merge", "squash", "rebase"):
            raise ValueError(f"Método de merge inválido: {method}")

        repo = Path(job.repo_path)
        pr_status = await self.get_pr_status(job_id)
        if pr_status["pr_state"] != "MERGED":
            if pr_status["pr_state"] != "OPEN":
                raise ValueError(f"El Pull Request no está abierto (estado: {pr_status['pr_state']}).")
            if pr_status["mergeable"] == "CONFLICTING":
                raise RuntimeError("El Pull Request tiene conflictos de merge; resolverlos antes de mergear.")
            if not force and pr_status["ci_state"] == "pending":
                raise RuntimeError(
                    "Los checks de CI todavía están corriendo en GitHub. Esperá a que terminen antes de mergear."
                )
            if not force and pr_status["ci_state"] == "failed":
                raise RuntimeError(
                    "Hay checks de CI fallidos en GitHub; corregilos antes de mergear."
                )

            rc_m, out_m = await _run_capture(
                ["gh", "pr", "merge", job.pr_url, f"--{method}", "--delete-branch"],
                cwd=repo,
                timeout=60,
            )
            if rc_m != 0:
                raise RuntimeError(f"gh pr merge falló: {out_m}")
            self._append_log(job, f"[hawkeye] Pull Request mergeado en GitHub ({method}): {job.pr_url}")

        # Sync local base branch cleanly (fast-forward only, never clobbers uncommitted edits)
        base_ref = str(pr_status.get("base_ref") or "main")
        synced_local = False
        sync_note = ""
        if (repo / ".git").exists():
            rc_br, cur_br = await _run_capture(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo)
            if rc_br == 0 and cur_br.strip() == base_ref:
                rc_f, out_f = await _run_capture(["git", "fetch", "origin", base_ref], cwd=repo, timeout=45)
                if rc_f == 0:
                    rc_ff, out_ff = await _run_capture(
                        ["git", "merge", "--ff-only", f"origin/{base_ref}"], cwd=repo
                    )
                    if rc_ff == 0:
                        synced_local = True
                        self._append_log(job, f"[hawkeye] Rama local '{base_ref}' sincronizada (fast-forward).")
                    else:
                        sync_note = f"No se pudo fast-forward '{base_ref}' local: {out_ff}"
                        self._append_log(job, f"[hawkeye] Aviso: {sync_note}")
                else:
                    sync_note = f"git fetch falló: {out_f}"
            else:
                sync_note = f"Rama local actual es '{cur_br.strip()}', no '{base_ref}'; omitido git pull."

            if job.branch:
                rc_del, _ = await _run_capture(["git", "branch", "-d", job.branch], cwd=repo)
                if rc_del != 0 and job.branch.startswith("hawkeye/"):
                    await _run_capture(["git", "branch", "-D", job.branch], cwd=repo)

        job.status = "merged"
        self._record_activity(
            "job_merged",
            f"PR mergeado para {job.component} en {job.subproject or job.project}",
            job.project,
        )
        self._emit_job(job)
        return {
            "job": job.model_dump(),
            "synced_local": synced_local,
            "sync_note": sync_note,
        }

    async def discard_job(self, job_id: str) -> ExecutionJob:
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError("Job no encontrado")
        was_committed = job.status in ("committed", "pr_opened", "merged", "deployed", "deploy_failed")
        was_running = job.status in ("running", "deploying") and self._active_job_id == job_id
        job.status = "discarded"
        if was_running and self._active_proc:
            self._terminate_proc_group(self._active_proc, force=True)
        else:
            await self._cleanup_worktree(job, delete_branch=(not was_committed))
        self._append_log(job, "[hawkeye] Worktree temporal descartado.")
        self._emit_job(job)
        return job
