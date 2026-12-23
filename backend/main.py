from __future__ import annotations

import asyncio
import hmac
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.executor import DuplicatePrError
from backend.monitor import HawkeyeMonitor
from backend.platform_utils import (
    bundle_root,
    current_platform_key,
    is_packaged_app,
    resolve_data_dir,
    resolve_install_root,
)
from backend.settings import HawkeyeSettings
from backend.version import APP_VERSION, MIN_SUPPORTED_VERSION, load_embedded_update_config

FRONTEND_DIR = bundle_root() / "frontend"
SESSION_CSRF_TOKEN = secrets.token_urlsafe(32)
_ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def _extract_host_only(raw_host: str) -> str:
    h = raw_host.strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        return h[: end + 1] if end != -1 else h
    return h.split(":", 1)[0]

monitor = HawkeyeMonitor()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await monitor.start()
    try:
        yield
    finally:
        await monitor.stop()


app = FastAPI(
    title="Hawkeye — Monitor de Dependencias, Releases Docker y CVEs",
    version=APP_VERSION,
    lifespan=lifespan,
)


@app.middleware("http")
async def _security_and_cache_middleware(request: Request, call_next):
    raw_host = request.headers.get("host", "")
    host_only = _extract_host_only(raw_host)
    is_test_client = host_only == "testserver" and request.headers.get("x-hawkeye-enforce-host") != "1"

    # 1. DNS Rebinding protection: strictly accept loopback Host headers only
    if not is_test_client and host_only not in _ALLOWED_LOOPBACK_HOSTS:
        return JSONResponse(
            status_code=421,
            content={"detail": "Host no permitido (protección contra DNS Rebinding)."},
        )

    # 2. Cross-Origin Browser / Drive-By Request protection
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return JSONResponse(
            status_code=403,
            content={"detail": "Petición cross-site bloqueada."},
        )

    origin = (request.headers.get("origin") or "").strip()
    if origin:
        parsed_origin = urlparse(origin)
        origin_host = (parsed_origin.hostname or "").lower()
        allowed_origins = _ALLOWED_LOOPBACK_HOSTS | ({"testserver"} if is_test_client else set())
        if parsed_origin.scheme not in ("http", "https") or origin_host not in allowed_origins:
            return JSONResponse(
                status_code=403,
                content={"detail": "Origen externo no autorizado."},
            )

    # 3. Per-session CSRF token required on all mutating /api/* endpoints
    path = request.url.path
    if path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE", "PATCH"):
        enforce_csrf = (
            not is_test_client
            or request.headers.get("x-hawkeye-enforce-csrf") == "1"
            or bool(origin)
            or bool(sec_fetch_site)
        )
        if enforce_csrf:
            provided = request.headers.get("x-hawkeye-token", "")
            if not provided or not hmac.compare_digest(provided, SESSION_CSRF_TOKEN):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Token de sesión local inválido o ausente (X-Hawkeye-Token)."},
                )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = _CSP_POLICY
    if path == "/" or (path.startswith("/static/") and path.endswith((".js", ".mjs", ".css", ".html"))):
        response.headers["Cache-Control"] = "no-cache"
    return response


class ContractInitRequest(BaseModel):
    subproject: str | None = None


class UpdateJobRequest(BaseModel):
    kind: Literal["update_docker", "update_dep", "update_transitive"]
    project: str
    subproject: str | None = None
    component: str
    service: str | None = None
    ecosystem: str | None = None
    source_file: str
    extra_source_files: list[str] = []
    version_source: str | None = None
    from_version: str
    to_version: str


class TestJobRequest(BaseModel):
    project: str
    subproject: str | None = None


class BatchUpdateRequest(BaseModel):
    project: str
    items: list[UpdateJobRequest]


class OpenPrRequest(BaseModel):
    supersede_existing: bool = False
    force_new: bool = False


class UpdatePrBranchRequest(BaseModel):
    rebase: bool = False


class ClosePrRequest(BaseModel):
    comment: str = ""


class MergePrRequest(BaseModel):
    method: Literal["merge", "squash", "rebase"] = "merge"
    force: bool = False


class DeployRequest(BaseModel):
    subproject: str | None = None
    confirm_target: str = ""
    tag: str | None = None
    dry_run: bool = False
    create_release: bool = False
    force: bool = False


class RollbackRequest(BaseModel):
    subproject: str | None = None
    confirm_target: str = ""
    ref: str
    dry_run: bool = False


class ReleaseRequest(BaseModel):
    subproject: str | None = None
    tag: str
    confirm_tag: str


class VexAddRequest(BaseModel):
    subproject: str | None = None
    cve_id: str
    component: str | None = None
    reason: str
    expires: str | None = None  # YYYY-MM-DD


class PinRequest(BaseModel):
    project: str
    subproject: str | None = None
    kind: Literal["dep", "docker"]
    component: str
    reason: str = "Fijado a propósito"


class UnpinRequest(BaseModel):
    project: str
    subproject: str | None = None
    kind: Literal["dep", "docker"]
    component: str


class WorkspaceAddRequest(BaseModel):
    path: str
    mode: Literal["auto", "directory", "repo"] = "auto"
    label: str | None = None


class WorkspaceRemoveRequest(BaseModel):
    path: str


@app.get("/api/projects")
async def list_projects():
    return monitor.snapshot_payload()


@app.get("/api/projects/{name}")
async def get_project(name: str):
    proj = monitor.projects.get(name)
    if not proj:
        raise HTTPException(status_code=404, detail=f"Proyecto '{name}' no encontrado")
    return proj.model_dump()


@app.get("/api/projects/{name}/contracts")
async def get_project_contracts(name: str):
    try:
        return {"project": name, "contracts": monitor.get_project_contracts(name)}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/projects/{name}/tags")
async def get_project_tags(name: str, subproject: str | None = Query(default=None)):
    from backend.contract import resolve_repo_contract
    from backend.executor import list_repo_tags

    try:
        repo_path = monitor.resolve_target_repo_path(name, subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    contract = resolve_repo_contract(repo_path, subproject or name)
    return await list_repo_tags(repo_path, prefix=contract.release.tag_prefix or "v")


@app.post("/api/projects/{name}/contract/init")
async def init_project_contract(name: str, body: ContractInitRequest):
    try:
        return monitor.write_project_contract(name, body.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/scan")
async def trigger_full_scan(force: bool = Query(default=False)):
    asyncio.create_task(monitor.scan_all(force=force))
    return {"status": "started", "scanning": True}


@app.post("/api/scan/{name}")
async def trigger_project_scan(name: str, force: bool = Query(default=False)):
    asyncio.create_task(monitor.scan_single(name, force=force))
    return {"status": "started", "project": name}


@app.get("/api/cve/{vuln_id}")
async def get_official_cve(vuln_id: str, refresh: bool = Query(default=False)):
    return await monitor.get_official_cve(vuln_id, force_refresh=refresh)


@app.get("/api/changelog")
async def get_changelog(
    ecosystem: str = Query(...),
    name: str = Query(...),
    from_version: str = Query(...),
    to_version: str = Query(...),
):
    return await monitor.get_changelog(
        ecosystem=ecosystem,
        name=name,
        from_version=from_version,
        to_version=to_version,
    )


@app.get("/api/oci-scan")
async def scan_oci_os(
    image: str = Query(...),
    tag: str = Query(...),
    registry: str = Query(default="docker.io"),
    namespace: str = Query(default="library"),
    repository: str = Query(...),
    refresh: bool = Query(default=False),
):
    try:
        return await monitor.scan_docker_os_layers(
            image=image,
            tag=tag,
            registry=registry,
            namespace=namespace,
            repository=repository,
            force_refresh=refresh,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/jobs")
async def list_jobs(project: str | None = Query(default=None)):
    return {"jobs": monitor.executor.list_jobs(project=project)}


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str):
    job = monitor.executor.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Ejecución no encontrada")
    return job.model_dump()


@app.post("/api/jobs/update")
async def enqueue_update_job(req: UpdateJobRequest):
    try:
        repo_path = monitor.resolve_target_repo_path(req.project, req.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if req.kind == "update_docker":
        job = monitor.executor.enqueue_update_docker(
            project=req.project,
            subproject=req.subproject,
            repo_path=repo_path,
            image=req.component,
            service=req.service or req.component,
            source_file=req.source_file,
            version_source=req.version_source,
            from_tag=req.from_version,
            to_tag=req.to_version,
        )
    elif req.kind == "update_transitive":
        job = monitor.executor.enqueue_update_transitive(
            project=req.project,
            subproject=req.subproject,
            repo_path=repo_path,
            package=req.component,
            ecosystem=req.ecosystem or "npm",
            lockfile=req.source_file,
            from_version=req.from_version,
            to_version=req.to_version,
        )
    else:
        job = monitor.executor.enqueue_update_dep(
            project=req.project,
            subproject=req.subproject,
            repo_path=repo_path,
            package=req.component,
            ecosystem=req.ecosystem or "PyPI",
            manifest_file=req.source_file,
            extra_manifest_files=req.extra_source_files,
            from_version=req.from_version,
            to_version=req.to_version,
        )
    return job.model_dump()


@app.post("/api/jobs/batch")
async def enqueue_batch_jobs(req: BatchUpdateRequest):
    if not req.items:
        raise HTTPException(status_code=400, detail="El lote no contiene elementos.")
    # Group selected items by target git repo (subproject) -> 1 isolated worktree per git repo
    grouped: dict[str | None, list[dict]] = {}
    for it in req.items:
        grouped.setdefault(it.subproject, []).append(it.model_dump())

    created_jobs = []
    for sub, items_list in grouped.items():
        try:
            repo_path = monitor.resolve_target_repo_path(req.project, sub)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        job = monitor.executor.enqueue_update_batch(
            project=req.project,
            subproject=sub,
            repo_path=repo_path,
            items=items_list,
        )
        created_jobs.append(job.model_dump())
    return {"jobs": created_jobs}


@app.post("/api/projects/{name}/vex")
async def add_project_vex(name: str, req: VexAddRequest):
    try:
        return monitor.add_vex_rule(
            project_name=name,
            subproject=req.subproject,
            cve_id=req.cve_id,
            component=req.component,
            reason=req.reason,
            expires=req.expires,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/projects/{name}/vex/{cve_id}")
async def remove_project_vex(
    name: str,
    cve_id: str,
    subproject: str | None = Query(default=None),
    component: str | None = Query(default=None),
):
    try:
        return await monitor.remove_vex_rule(
            project_name=name,
            subproject=subproject,
            cve_id=cve_id,
            component=component,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/pins")
async def list_pins(project: str | None = Query(default=None)):
    return {"pins": monitor.cache.list_pins(project=project)}


@app.post("/api/pins")
async def set_pin(req: PinRequest):
    try:
        return monitor.pin_component(
            req.project, req.subproject, req.kind, req.component, req.reason
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/pins")
async def delete_pin(req: UnpinRequest):
    try:
        return monitor.unpin_component(req.project, req.subproject, req.kind, req.component)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/jobs/test")
async def enqueue_test_job(req: TestJobRequest):
    try:
        repo_path = monitor.resolve_target_repo_path(req.project, req.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    job = monitor.executor.enqueue_test_only(
        project=req.project,
        subproject=req.subproject,
        repo_path=repo_path,
    )
    return job.model_dump()


@app.post("/api/jobs/{job_id}/commit")
async def commit_job(job_id: str):
    try:
        job = await monitor.executor.commit_job(job_id)
        return job.model_dump()
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/jobs/{job_id}/pr")
async def pr_job(job_id: str, req: OpenPrRequest | None = None):
    payload = req or OpenPrRequest()
    try:
        job = await monitor.executor.open_pr_for_job(
            job_id,
            supersede_existing=payload.supersede_existing,
            force_new=payload.force_new,
        )
        return job.model_dump()
    except DuplicatePrError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "duplicate_pr",
                "message": str(exc),
                "existing_pr": exc.existing_pr,
            },
        ) from exc
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/jobs/{job_id}/pr-update-branch")
async def update_job_pr_branch(job_id: str, req: UpdatePrBranchRequest | None = None):
    payload = req or UpdatePrBranchRequest()
    try:
        return await monitor.executor.update_pr_branch_for_job(job_id, rebase=payload.rebase)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/jobs/{job_id}/pr-close")
async def close_job_pr(job_id: str, req: ClosePrRequest | None = None):
    payload = req or ClosePrRequest()
    try:
        job = await monitor.executor.close_pr_for_job(job_id, comment=payload.comment)
        return job.model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/jobs/{job_id}/pr-status")
async def job_pr_status(job_id: str):
    try:
        st = await monitor.executor.get_pr_status(job_id)
        monitor.record_pr_status(job_id, st)
        return st
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/jobs/{job_id}/merge")
async def merge_job_pr(job_id: str, req: MergePrRequest | None = None):
    payload = req or MergePrRequest()
    try:
        result = await monitor.executor.merge_pr_for_job(
            job_id, method=payload.method, force=payload.force
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    monitor.pr_statuses.pop(job_id, None)
    proj_name = result["job"]["project"]
    asyncio.create_task(monitor.scan_single(proj_name, force=True))
    return result


@app.post("/api/jobs/{job_id}/deploy")
async def deploy_from_job(job_id: str, req: DeployRequest):
    src = monitor.executor.get_job(job_id)
    if not src:
        raise HTTPException(status_code=404, detail="Job no encontrado")
    if src.pr_url and not req.dry_run and not req.force:
        try:
            pr_st = await monitor.executor.get_pr_status(job_id)
        except Exception as exc:
            raise HTTPException(
                status_code=409,
                detail=f"No se pudo verificar el estado de CI en GitHub antes de desplegar: {exc}",
            ) from exc
        if not pr_st.get("ready_to_deploy", True):
            pm = pr_st.get("post_merge_ci") or {}
            wf = pm.get("workflow") or "CI"
            st = pm.get("state") or "pending"
            msg = (
                f"El workflow post-merge '{wf}' falló en main; revisá el log antes de desplegar."
                if st == "failed"
                else f"Esperando que termine el workflow '{wf}' en main antes de desplegar."
            )
            raise HTTPException(status_code=409, detail=msg)
    try:
        job = monitor.executor.enqueue_deploy(
            project=src.project,
            subproject=src.subproject,
            repo_path=Path(src.repo_path),
            confirm_target=req.confirm_target,
            tag=req.tag,
            dry_run=req.dry_run,
            create_release=req.create_release,
            source_job_id=job_id,
            force=req.force,
        )
        return job.model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/projects/{name}/deploy")
async def deploy_project(name: str, req: DeployRequest):
    try:
        repo_path = monitor.resolve_target_repo_path(name, req.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        job = monitor.executor.enqueue_deploy(
            project=name,
            subproject=req.subproject,
            repo_path=repo_path,
            confirm_target=req.confirm_target,
            tag=req.tag,
            dry_run=req.dry_run,
            create_release=req.create_release,
            force=req.force,
        )
        return job.model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/projects/{name}/deploy-status")
async def get_project_deploy_status(
    name: str, subproject: str | None = Query(default=None)
):
    try:
        repo_path = monitor.resolve_target_repo_path(name, subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return await monitor.executor.inspect_deploy_status(name, subproject, repo_path)


@app.post("/api/projects/{name}/rollback")
async def rollback_project(name: str, req: RollbackRequest):
    try:
        repo_path = monitor.resolve_target_repo_path(name, req.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        job = monitor.executor.enqueue_rollback(
            project=name,
            subproject=req.subproject,
            repo_path=repo_path,
            confirm_target=req.confirm_target,
            ref=req.ref,
            dry_run=req.dry_run,
        )
        return job.model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/projects/{name}/release")
async def release_project(name: str, req: ReleaseRequest):
    try:
        repo_path = monitor.resolve_target_repo_path(name, req.subproject)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        job = monitor.executor.enqueue_release(
            project=name,
            subproject=req.subproject,
            repo_path=repo_path,
            tag=req.tag,
            confirm_tag=req.confirm_tag,
        )
        return job.model_dump()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/jobs/{job_id}/discard")
async def discard_job(job_id: str):
    try:
        job = await monitor.executor.discard_job(job_id)
        return job.model_dump()
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/doctor")
async def get_doctor():
    return await monitor.get_doctor()


@app.post("/api/doctor/cleanup-worktrees")
async def cleanup_orphan_worktrees():
    removed = monitor.executor.cleanup_orphan_worktrees()
    doctor = await monitor.get_doctor()
    return {"removed": removed, "doctor": doctor}


@app.get("/api/settings")
async def get_settings():
    return monitor.get_settings_payload()


@app.put("/api/settings")
async def update_settings(req: HawkeyeSettings):
    payload = monitor.update_settings(req)
    asyncio.create_task(monitor.scan_all(force=False))
    return payload


@app.post("/api/workspaces")
async def add_workspace(req: WorkspaceAddRequest):
    try:
        payload = monitor.add_workspace(req.path, mode=req.mode, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    asyncio.create_task(monitor.scan_all(force=False))
    return payload


@app.delete("/api/workspaces")
async def remove_workspace(req: WorkspaceRemoveRequest):
    try:
        payload = monitor.remove_workspace(req.path)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    asyncio.create_task(monitor.scan_all(force=False))
    return payload


@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "version": APP_VERSION,
        "platform": current_platform_key(),
    }


@app.get("/api/version")
async def version_info():
    upd_cfg = load_embedded_update_config()
    return {
        "version": APP_VERSION,
        "min_supported_version": upd_cfg.get("min_supported_version", MIN_SUPPORTED_VERSION),
        "channel": upd_cfg.get("channel", "stable"),
        "platform": current_platform_key(),
        "packaged": is_packaged_app(),
        "data_dir": str(resolve_data_dir()),
        "install_dir": str(resolve_install_root()),
        "manifest_url": upd_cfg.get("manifest_url") or None,
    }


@app.get("/api/events")
async def sse_events():
    queue = monitor.subscribe()

    async def event_stream():
        try:
            yield f"event: connected\ndata: {{\"scanning\": {str(monitor.scanning).lower()}}}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=20.0)
                    yield msg
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            monitor.unsubscribe(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/favicon.ico")
async def serve_favicon():
    return FileResponse(FRONTEND_DIR / "assets" / "favicon.ico", media_type="image/x-icon")


@app.get("/")
async def serve_index():
    raw_html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    meta_tag = f'  <meta name="hawkeye-csrf-token" content="{SESSION_CSRF_TOKEN}" />\n'
    if "</head>" in raw_html:
        injected = raw_html.replace("</head>", f"{meta_tag}</head>", 1)
    else:
        injected = meta_tag + raw_html
    return HTMLResponse(injected, headers={"Cache-Control": "no-cache"})
