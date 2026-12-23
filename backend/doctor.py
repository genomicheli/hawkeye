from __future__ import annotations

import asyncio
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from backend.platform_utils import resolve_bash_executable
from backend.settings import HawkeyeSettings, compact_home_path


async def _run_check(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return 124, "", "timeout"
        return (
            proc.returncode or 0,
            out_b.decode("utf-8", errors="replace").strip(),
            err_b.decode("utf-8", errors="replace").strip(),
        )
    except FileNotFoundError:
        return 127, "", "not found"
    except Exception as exc:
        return 1, "", str(exc)


async def run_environment_doctor(
    *,
    settings: HawkeyeSettings,
    discovered_count: int,
    worktree_base: Path,
    active_job_ids: set[str],
) -> dict[str, Any]:
    """Run non-invasive environment diagnostics so Hawkeye works transparently on any host."""
    checks: list[dict[str, Any]] = []

    # 1. Python runtime
    checks.append(
        {
            "id": "python",
            "name": "Python",
            "status": "ok",
            "detail": f"Python {platform.python_version()} ({sys.executable})",
            "required": True,
        }
    )

    # 2. Git
    if shutil.which("git"):
        rc, out, err = await _run_check(["git", "--version"])
        checks.append(
            {
                "id": "git",
                "name": "Git",
                "status": "ok" if rc == 0 else "error",
                "detail": out or err or "git disponible",
                "required": True,
            }
        )
    else:
        checks.append(
            {
                "id": "git",
                "name": "Git",
                "status": "error",
                "detail": "git no está instalado en PATH (necesario para worktrees y commits).",
                "required": True,
            }
        )

    # 2b. POSIX Shell / Git Bash (needed on Windows to execute isolated bash -c test commands)
    bash_bin = resolve_bash_executable()
    if shutil.which(bash_bin) or Path(bash_bin).is_file():
        rc_b, out_b, _ = await _run_check([bash_bin, "--version"])
        first_line = (out_b.splitlines()[0] if out_b else "bash disponible").strip()
        checks.append(
            {
                "id": "shell",
                "name": "Shell (Bash / Git Bash)",
                "status": "ok" if rc_b == 0 else "warn",
                "detail": first_line,
                "required": True,
            }
        )
    else:
        checks.append(
            {
                "id": "shell",
                "name": "Shell (Bash / Git Bash)",
                "status": "error",
                "detail": "No se encontró Bash (en Windows instalá Git for Windows para incluir Git Bash).",
                "required": True,
            }
        )

    # 3. Docker daemon
    if shutil.which("docker"):
        rc, out, err = await _run_check(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=4.0)
        if rc == 0 and out:
            checks.append(
                {
                    "id": "docker",
                    "name": "Docker Engine",
                    "status": "ok",
                    "detail": f"Daemon activo (v{out})",
                    "required": False,
                }
            )
        else:
            checks.append(
                {
                    "id": "docker",
                    "name": "Docker Engine",
                    "status": "warn",
                    "detail": f"CLI instalado pero daemon inaccesible ({err or 'verificá servicio/permisos'}).",
                    "required": False,
                }
            )
    else:
        checks.append(
            {
                "id": "docker",
                "name": "Docker Engine",
                "status": "warn",
                "detail": "No instalado (opcional; necesario para builds, ensayos de migración y Node aislado).",
                "required": False,
            }
        )

    # 4. GitHub CLI (gh)
    if shutil.which("gh"):
        rc_user, out_user, _ = await _run_check(["gh", "api", "user", "-q", ".login"], timeout=5.0)
        if rc_user == 0 and out_user:
            checks.append(
                {
                    "id": "gh",
                    "name": "GitHub CLI (gh)",
                    "status": "ok",
                    "detail": f"Autenticado como @{out_user}",
                    "required": False,
                }
            )
        else:
            checks.append(
                {
                    "id": "gh",
                    "name": "GitHub CLI (gh)",
                    "status": "warn",
                    "detail": "Instalado sin sesión activa (opcional; ejecutá 'gh auth login' para PRs/CI/Releases).",
                    "required": False,
                }
            )
    else:
        checks.append(
            {
                "id": "gh",
                "name": "GitHub CLI (gh)",
                "status": "warn",
                "detail": "No instalado (opcional; solo necesario para abrir PRs, ver CI y publicar releases en GitHub).",
                "required": False,
            }
        )

    # 5. Workspaces
    missing_ws = [
        compact_home_path(ws.path)
        for ws in settings.workspaces
        if not Path(ws.path).expanduser().is_dir()
    ]
    if not settings.workspaces:
        ws_status = "warn"
        ws_detail = "No hay workspaces configurados. Agregá una carpeta o repositorio local."
    elif missing_ws:
        ws_status = "warn"
        ws_detail = f"{len(settings.workspaces)} configurados ({discovered_count} proyectos); inexistentes: {', '.join(missing_ws)}"
    else:
        ws_status = "ok"
        ws_detail = f"{len(settings.workspaces)} workspace(s) activos · {discovered_count} proyecto(s) detectados"
    checks.append(
        {
            "id": "workspaces",
            "name": "Workspaces",
            "status": ws_status,
            "detail": ws_detail,
            "required": True,
        }
    )

    # 6. Orphan temporary worktrees
    orphan_dirs: list[str] = []
    if worktree_base.is_dir():
        for entry in sorted(worktree_base.iterdir()):
            if entry.is_dir() and entry.name not in active_job_ids:
                orphan_dirs.append(entry.name)
    checks.append(
        {
            "id": "worktrees",
            "name": "Worktrees temporales",
            "status": "warn" if orphan_dirs else "ok",
            "detail": (
                f"{len(orphan_dirs)} worktree(s) huérfanos en {worktree_base}"
                if orphan_dirs
                else f"Sin worktrees huérfanos en {worktree_base}"
            ),
            "orphan_count": len(orphan_dirs),
            "required": False,
        }
    )

    has_error = any(c["status"] == "error" for c in checks)
    return {
        "ready": not has_error,
        "checks": checks,
        "orphan_worktrees": orphan_dirs,
    }
