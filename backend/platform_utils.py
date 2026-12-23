from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

# Windows process creation flags (safe constants across all OSes)
WIN_CREATE_NEW_PROCESS_GROUP = 0x00000200
WIN_CREATE_NO_WINDOW = 0x08000000


def bundle_root() -> Path:
    """Return root directory containing bundled assets (`frontend/`, `docs/`, `packaging/`).

    Works both in a regular source checkout and inside a frozen PyInstaller bundle.
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


def is_packaged_app(env: Mapping[str, str] | None = None) -> bool:
    """Return True when running inside a packaged desktop installation rather than a dev repo."""
    e = env if env is not None else os.environ
    if e.get("HAWKEYE_PACKAGED", "").strip() == "1":
        return True
    return bool(getattr(sys, "frozen", False))


def current_platform_key(system: str | None = None, machine: str | None = None) -> str:
    """Return canonical `<os>-<arch>` identifier matching release manifest `platforms` keys."""
    raw_sys = (system or platform.system()).strip().lower()
    if raw_sys in ("windows", "win32", "nt") or raw_sys.startswith("msys") or raw_sys.startswith("mingw"):
        norm_os = "windows"
    elif raw_sys in ("linux", "linux2"):
        norm_os = "linux"
    elif raw_sys == "darwin":
        norm_os = "darwin"
    else:
        norm_os = raw_sys or "unknown"

    raw_arch = (machine or platform.machine()).strip().lower()
    if raw_arch in ("x86_64", "amd64", "x64"):
        norm_arch = "x86_64"
    elif raw_arch in ("aarch64", "arm64"):
        norm_arch = "aarch64"
    else:
        norm_arch = raw_arch or "x86_64"

    return f"{norm_os}-{norm_arch}"


def resolve_install_root(
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return per-user mutable installation directory (`versions/`, `current.json`, `data/`).

    Using user-space directories avoids UAC/sudo prompts during blocking pre-launch updates.
    """
    eff_os = os_name or os.name
    e = env if env is not None else os.environ
    explicit = (e.get("HAWKEYE_INSTALL_DIR") or "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()

    if eff_os == "nt":
        local_app = (e.get("LOCALAPPDATA") or "").strip()
        base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
        return (base / "Hawkeye").resolve()

    xdg_data = (e.get("XDG_DATA_HOME") or "").strip()
    base = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    return (base / "hawkeye").resolve()


def resolve_data_dir(
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
    app_root: Path | None = None,
    packaged: bool | None = None,
) -> Path:
    """Return persistent directory for `hawkeye.db` and runtime state.

    - If `HAWKEYE_DATA_DIR` is set, always honor it.
    - When packaged (`HAWKEYE_PACKAGED=1` or PyInstaller frozen), store data outside `versions/<ver>/`
      under `<install_root>/data` so auto-updates never wipe SQLite history, pins, or settings.
    - In a local dev checkout, keep `<repo>/data` for seamless local development.
    """
    e = env if env is not None else os.environ
    explicit = (e.get("HAWKEYE_DATA_DIR") or "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()

    is_pkg = is_packaged_app(e) if packaged is None else packaged
    if is_pkg:
        return resolve_install_root(os_name=os_name, env=e) / "data"

    root = app_root or bundle_root()
    return (root / "data").resolve()


def default_worktree_base(os_name: str | None = None) -> Path:
    """Return isolated temporary directory for verification git worktrees."""
    eff_os = os_name or os.name
    if eff_os == "nt":
        return Path(tempfile.gettempdir()).resolve() / "hawkeye-worktrees"
    return Path("/tmp/hawkeye-worktrees")


def docker_user_flag(os_name: str | None = None) -> str:
    """Return non-root `-u` flag for Docker bind-mounts on POSIX, or empty string on Windows.

    On Linux, `-u "$(id -u):$(id -g)"` prevents root-owned `node_modules` / build artifacts.
    On Windows Docker Desktop, bind-mount ownership maps to the host user automatically and `id -u`
    is not meaningful to the Linux VM daemon.
    """
    eff_os = os_name or os.name
    if eff_os == "nt":
        return ""
    return '-u "$(id -u):$(id -g)" '


def shell_execution_env(
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
    os_name: str | None = None,
) -> dict[str, str]:
    """Build subprocess environment, disabling MSYS2 path mangling for Docker mounts on Windows."""
    eff_os = os_name or os.name
    run_env = dict(base_env if base_env is not None else os.environ)
    if extra_env:
        run_env.update(extra_env)
    if eff_os == "nt":
        run_env.setdefault("MSYS_NO_PATHCONV", "1")
        run_env.setdefault("MSYS2_ARG_CONV_EXCL", "*")
    return run_env


def resolve_bash_executable(
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Locate POSIX `bash` on Linux/macOS or Git for Windows `bash.exe` on Windows.

    Avoids `C:\\Windows\\System32\\bash.exe` (the legacy WSL launcher stub) when Git Bash is present.
    """
    eff_os = os_name or os.name
    e = env if env is not None else os.environ
    explicit = (e.get("HAWKEYE_BASH") or "").strip()
    if explicit:
        return explicit

    if eff_os != "nt":
        return "bash"

    candidates: list[Path] = []
    git_bin = shutil.which("git")
    if git_bin:
        git_root = Path(git_bin).resolve().parent.parent
        candidates.append(git_root / "bin" / "bash.exe")
        candidates.append(git_root / "usr" / "bin" / "bash.exe")

    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        raw_dir = (e.get(env_key) or "").strip()
        if not raw_dir:
            continue
        base = Path(raw_dir)
        candidates.append(base / "Git" / "bin" / "bash.exe")
        candidates.append(base / "Programs" / "Git" / "bin" / "bash.exe")

    for cand in candidates:
        if cand.is_file():
            return str(cand)

    which_bash = shutil.which("bash")
    if which_bash:
        norm = which_bash.replace("/", "\\").lower()
        if not norm.endswith("\\windows\\system32\\bash.exe"):
            return which_bash
    return which_bash or "bash"


def subprocess_session_kwargs(os_name: str | None = None) -> dict[str, Any]:
    """Return `asyncio.create_subprocess_exec` kwargs to isolate child process groups."""
    eff_os = os_name or os.name
    if eff_os == "nt":
        return {"creationflags": WIN_CREATE_NEW_PROCESS_GROUP | WIN_CREATE_NO_WINDOW}
    return {"start_new_session": True}


def terminate_process_tree(proc: Any, force: bool = False, os_name: str | None = None) -> None:
    """Terminate a spawned command and all of its descendants cleanly on POSIX and Windows."""
    if getattr(proc, "returncode", None) is not None:
        return
    eff_os = os_name or os.name
    pid = getattr(proc, "pid", None)
    if not pid:
        return

    if eff_os == "nt":
        cmd = ["taskkill", "/T", *(["/F"] if force else []), "/PID", str(pid)]
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                creationflags=WIN_CREATE_NO_WINDOW,
            )
            return
        except Exception:
            pass
        try:
            proc.kill() if force else proc.terminate()
        except ProcessLookupError:
            pass
        return

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(os.getpgid(pid), sig)
    except ProcessLookupError:
        pass
    except (PermissionError, AttributeError, OSError):
        try:
            proc.kill() if force else proc.terminate()
        except ProcessLookupError:
            pass


def venv_bin_dir(venv_dir: Path, os_name: str | None = None) -> Path:
    eff_os = os_name or os.name
    return venv_dir / ("Scripts" if eff_os == "nt" else "bin")


def venv_python_path(venv_dir: Path, os_name: str | None = None) -> Path:
    eff_os = os_name or os.name
    bdir = venv_bin_dir(venv_dir, os_name=eff_os)
    if eff_os == "nt":
        return bdir / "python.exe"
    py3 = bdir / "python3"
    return py3 if py3.exists() else (bdir / "python")


def venv_pip_path(venv_dir: Path, os_name: str | None = None) -> Path:
    eff_os = os_name or os.name
    bdir = venv_bin_dir(venv_dir, os_name=eff_os)
    return bdir / ("pip.exe" if eff_os == "nt" else "pip")


def venv_is_healthy(venv_dir: Path, os_name: str | None = None) -> bool:
    """Validate that a local `.venv` exists and does not carry broken shebangs from moved folders."""
    eff_os = os_name or os.name
    py = venv_python_path(venv_dir, os_name=eff_os)
    if not py.exists():
        return False

    if eff_os == "nt":
        cfg = venv_dir / "pyvenv.cfg"
        if cfg.is_file():
            try:
                for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.lower().startswith("home"):
                        _, _, raw_home = line.partition("=")
                        home_dir = Path(raw_home.strip())
                        if raw_home.strip() and not home_dir.exists():
                            return False
            except Exception:
                return False
        return True

    pytest_bin = venv_bin_dir(venv_dir, os_name=eff_os) / "pytest"
    if pytest_bin.exists():
        try:
            lines = pytest_bin.read_text(encoding="utf-8", errors="ignore").splitlines()
            if lines and lines[0].startswith("#!"):
                interp = lines[0][2:].strip().split()[0]
                if not Path(interp).exists():
                    return False
        except Exception:
            return False
    return True


def host_python_command(os_name: str | None = None) -> str:
    """Return command to invoke a host Python interpreter for target-repo `.venv` creation."""
    eff_os = os_name or os.name
    if eff_os == "nt":
        if shutil.which("python"):
            return "python"
        if shutil.which("py"):
            return "py -3"
        return "python3"
    if shutil.which("python3"):
        return "python3"
    return "python"
