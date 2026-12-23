from __future__ import annotations

import argparse
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from backend.platform_utils import (
    WIN_CREATE_NO_WINDOW,
    bundle_root,
    is_packaged_app,
    resolve_data_dir,
    resolve_install_root,
)
from backend.updater import UpdateManager, UpdateOutcome, UpdateProgress
from backend.version import (
    APP_NAME,
    APP_VERSION,
    MIN_SUPPORTED_VERSION,
    load_embedded_update_config,
)
from desktop.instance_lock import check_live_instance

# Editorial Hawkeye palette (strict Anti-AI 100/100)
COLOR_BG = "#F7F6F2"
COLOR_SURFACE = "#EFECE4"
COLOR_TRACK = "#E2DFD5"
COLOR_INK = "#141517"
COLOR_MUTED = "#5C5A54"
COLOR_BRAND = "#6B238F"
COLOR_ALERT = "#B8331F"


def build_update_manager(
    *,
    install_root: Path | None = None,
    seed_dir: Path | None = None,
    config_path: Path | None = None,
) -> UpdateManager:
    cfg = load_embedded_update_config(config_path)
    eff_root = install_root or resolve_install_root()
    env_seed = (os.environ.get("HAWKEYE_SEED_DIR") or "").strip()
    eff_seed = seed_dir or (Path(env_seed) if env_seed else None)
    return UpdateManager(
        install_root=eff_root,
        bundled_version=APP_VERSION,
        bundled_min_version=str(cfg.get("min_supported_version") or MIN_SUPPORTED_VERSION),
        manifest_url=str(cfg.get("manifest_url") or ""),
        trusted_public_keys=dict(cfg.get("trusted_public_keys") or {}),
        seed_dir=eff_seed,
    )


def build_core_launch_command(
    manager: UpdateManager,
    extra_args: list[str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build command and environment to spawn the active version of `HawkeyeCore`."""
    env = os.environ.copy()
    env["HAWKEYE_INSTALL_DIR"] = str(manager.install_root)
    if is_packaged_app(env) or manager.resolve_core_executable() is not None:
        env["HAWKEYE_PACKAGED"] = "1"
    env.setdefault("HAWKEYE_DATA_DIR", str(resolve_data_dir(env=env)))

    core_bin = manager.resolve_core_executable()
    args = list(extra_args or [])
    if core_bin is not None:
        return [str(core_bin), *args], env

    # Dev checkout fallback: invoke `python -m desktop.app_window`
    return [sys.executable, "-m", "desktop.app_window", *args], env


def spawn_and_verify_core(
    manager: UpdateManager,
    outcome: UpdateOutcome,
    *,
    extra_args: list[str] | None = None,
    startup_watch_seconds: float = 6.0,
) -> tuple[bool, str]:
    """Spawn `HawkeyeCore` and watch startup health; roll back automatically if a fresh update crashes."""
    cmd, env = build_core_launch_command(manager, extra_args=extra_args)
    data_dir = Path(env["HAWKEYE_DATA_DIR"])
    popen_kwargs: dict[str, Any] = {
        "env": env,
        "cwd": str(bundle_root()),
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = WIN_CREATE_NO_WINDOW

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        if outcome.action == "updated" and manager.rollback_to_previous():
            return False, f"No se pudo iniciar v{outcome.version} ({exc}); se restauró la versión anterior."
        return False, f"No se pudo iniciar Hawkeye: {exc}"

    deadline = time.monotonic() + startup_watch_seconds
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            if rc == 0:
                return True, "ok"
            if outcome.action == "updated":
                restored = manager.rollback_to_previous()
                if restored:
                    return (
                        False,
                        f"La nueva versión v{outcome.version} falló al arrancar (código {rc}). "
                        f"Se restauró automáticamente v{restored}; tocá Reintentar.",
                    )
            return False, f"Hawkeye se cerró durante el arranque (código {rc})."
        if check_live_instance(data_dir, timeout=0.5) is not None:
            return True, "ok"
        time.sleep(0.15)

    # Process is still alive after watch window -> hand off cleanly
    return True, "ok"


def run_headless_launcher(
    manager: UpdateManager,
    *,
    spawn_core: bool = False,
    core_extra_args: list[str] | None = None,
) -> int:
    """Run blocking pre-launch update check without Tkinter UI (for CLI / CI verification)."""
    if check_live_instance() is not None:
        print("[hawkeye] Ya hay una instancia activa de Hawkeye en ejecución.")
        return 0

    def _printer(prog: UpdateProgress) -> None:
        pct_str = f" ({prog.percent:.0f}%)" if prog.percent is not None else ""
        print(f"[{prog.phase}] {prog.message}{pct_str}", flush=True)

    outcome = manager.run_prelaunch_check(progress_cb=_printer)
    if not outcome.can_launch:
        print(f"[BLOQUEADO] {outcome.reason}", file=sys.stderr)
        return 1

    if spawn_core:
        ok, err = spawn_and_verify_core(manager, outcome, extra_args=core_extra_args)
        if not ok:
            print(f"[ERROR] {err}", file=sys.stderr)
            return 1
    return 0


def run_gui_launcher(manager: UpdateManager) -> int:
    """Display native editorial pre-launch splash window that blocks launch until updated."""
    if check_live_instance() is not None:
        return 0

    try:
        import tkinter as tk
    except ImportError:
        return run_headless_launcher(manager, spawn_core=True)

    root = tk.Tk()
    root.title(f"{APP_NAME} — Actualizador")
    root.configure(bg=COLOR_BG)
    root.resizable(False, False)

    width, height = 468, 252
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    pos_x = max(0, (sw - width) // 2)
    pos_y = max(0, (sh - height) // 2)
    root.geometry(f"{width}x{height}+{pos_x}+{pos_y}")

    icon_png = bundle_root() / "frontend" / "assets" / "hawkeye-logo.png"
    logo_img = None
    if icon_png.is_file():
        try:
            raw_img = tk.PhotoImage(file=str(icon_png))
            # Scale down cleanly if source logo is large
            factor = max(1, raw_img.width() // 36)
            logo_img = raw_img.subsample(factor, factor) if factor > 1 else raw_img
            root.iconphoto(True, raw_img)
        except Exception:
            logo_img = None

    outer = tk.Frame(
        root,
        bg=COLOR_BG,
        highlightbackground=COLOR_INK,
        highlightcolor=COLOR_INK,
        highlightthickness=1,
        padx=28,
        pady=24,
    )
    outer.pack(fill="both", expand=True)

    header = tk.Frame(outer, bg=COLOR_BG)
    header.pack(fill="x")

    if logo_img is not None:
        lbl_logo = tk.Label(header, image=logo_img, bg=COLOR_BG)
        lbl_logo.image = logo_img  # type: ignore[attr-defined]
        lbl_logo.pack(side="left", padx=(0, 10))

    lbl_wordmark = tk.Label(
        header,
        text="HAWKEYE",
        bg=COLOR_BG,
        fg=COLOR_INK,
        font=("Georgia", 14, "bold"),
    )
    lbl_wordmark.pack(side="left")

    ver_var = tk.StringVar(value=f"v{manager.active_version()}")
    lbl_ver = tk.Label(
        header,
        textvariable=ver_var,
        bg=COLOR_SURFACE,
        fg=COLOR_MUTED,
        font=("Courier", 9),
        padx=7,
        pady=2,
    )
    lbl_ver.pack(side="right")

    kicker_var = tk.StringVar(value="ARRANQUE SEGURO · VERIFICACIÓN DE VERSIÓN")
    lbl_kicker = tk.Label(
        outer,
        textvariable=kicker_var,
        bg=COLOR_BG,
        fg=COLOR_BRAND,
        font=("Courier", 8, "bold"),
        anchor="w",
    )
    lbl_kicker.pack(fill="x", pady=(18, 4))

    status_var = tk.StringVar(value="Verificando actualizaciones oficiales…")
    lbl_status = tk.Label(
        outer,
        textvariable=status_var,
        bg=COLOR_BG,
        fg=COLOR_INK,
        font=("Sans", 10),
        anchor="w",
        justify="left",
        wraplength=408,
    )
    lbl_status.pack(fill="x", pady=(0, 14))

    bar_width = 410
    bar_canvas = tk.Canvas(
        outer,
        width=bar_width,
        height=8,
        bg=COLOR_TRACK,
        bd=0,
        highlightthickness=0,
    )
    bar_canvas.pack(fill="x")
    bar_rect = bar_canvas.create_rectangle(0, 0, 48, 8, fill=COLOR_BRAND, width=0)

    btn_frame = tk.Frame(outer, bg=COLOR_BG)
    btn_frame.pack(fill="x", pady=(18, 0))

    events: queue.Queue[tuple[str, Any]] = queue.Queue()
    exit_code = [0]
    indeterminate_pos = [0]
    is_indeterminate = [True]

    def _set_bar(percent: float | None, color: str = COLOR_BRAND) -> None:
        bar_canvas.itemconfig(bar_rect, fill=color)
        if percent is None:
            is_indeterminate[0] = True
            return
        is_indeterminate[0] = False
        fill_w = max(4, min(bar_width, int((bar_width * max(0.0, min(100.0, percent))) / 100.0)))
        bar_canvas.coords(bar_rect, 0, 0, fill_w, 8)

    def _start_worker() -> None:
        for child in btn_frame.winfo_children():
            child.destroy()
        lbl_kicker.configure(fg=COLOR_BRAND)
        lbl_status.configure(fg=COLOR_INK)
        kicker_var.set("ARRANQUE SEGURO · VERIFICACIÓN DE VERSIÓN")
        status_var.set("Verificando actualizaciones oficiales…")
        ver_var.set(f"v{manager.active_version()}")
        _set_bar(None, COLOR_BRAND)

        def _worker() -> None:
            outcome = manager.run_prelaunch_check(
                progress_cb=lambda p: events.put(("progress", p))
            )
            if not outcome.can_launch:
                events.put(("blocked", outcome.reason))
                return
            events.put(
                (
                    "progress",
                    UpdateProgress(
                        phase="ready",
                        message=f"Abriendo Hawkeye v{outcome.version}…",
                        percent=100.0,
                    ),
                )
            )
            ok, err = spawn_and_verify_core(manager, outcome)
            if ok:
                events.put(("launched", outcome.version))
            else:
                events.put(("blocked", err))

        threading.Thread(target=_worker, name="hawkeye-prelaunch", daemon=True).start()

    def _show_blocked(reason: str) -> None:
        exit_code[0] = 1
        lbl_kicker.configure(fg=COLOR_ALERT)
        kicker_var.set("ACTUALIZACIÓN REQUERIDA · APERTURA BLOQUEADA")
        lbl_status.configure(fg=COLOR_ALERT)
        status_var.set(reason)
        _set_bar(100.0, COLOR_ALERT)

        for child in btn_frame.winfo_children():
            child.destroy()

        btn_retry = tk.Button(
            btn_frame,
            text="Reintentar",
            command=_start_worker,
            bg=COLOR_INK,
            fg=COLOR_BG,
            activebackground=COLOR_BRAND,
            activeforeground=COLOR_BG,
            relief="flat",
            bd=0,
            padx=14,
            pady=6,
            cursor="hand2",
        )
        btn_retry.pack(side="left", padx=(0, 8))

        btn_quit = tk.Button(
            btn_frame,
            text="Salir",
            command=root.destroy,
            bg=COLOR_SURFACE,
            fg=COLOR_INK,
            activebackground=COLOR_TRACK,
            activeforeground=COLOR_INK,
            relief="flat",
            bd=0,
            padx=14,
            pady=6,
            cursor="hand2",
        )
        btn_quit.pack(side="left")

    def _pump() -> None:
        while True:
            try:
                kind, payload = events.get_nowait()
            except queue.Empty:
                break
            if kind == "progress":
                prog: UpdateProgress = payload
                status_var.set(prog.message)
                _set_bar(prog.percent, COLOR_BRAND)
            elif kind == "blocked":
                _show_blocked(str(payload))
            elif kind == "launched":
                exit_code[0] = 0
                root.destroy()
                return

        if is_indeterminate[0]:
            indeterminate_pos[0] = (indeterminate_pos[0] + 12) % (bar_width + 90)
            x1 = max(0, indeterminate_pos[0] - 90)
            x2 = min(bar_width, indeterminate_pos[0])
            bar_canvas.coords(bar_rect, x1, 0, max(x1 + 8, x2), 8)

        root.after(40, _pump)

    _start_worker()
    root.after(40, _pump)
    root.mainloop()
    return exit_code[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hawkeye Pre-Launch Updater & Desktop Bootstrapper."
    )
    parser.add_argument(
        "--headless-check",
        action="store_true",
        help="Ejecutar verificación/actualización bloqueante en consola sin ventana Tkinter.",
    )
    parser.add_argument(
        "--spawn-core",
        action="store_true",
        help="En modo --headless-check, también iniciar HawkeyeCore tras verificar la versión.",
    )
    args = parser.parse_args(argv)
    manager = build_update_manager()
    if args.headless_check:
        return run_headless_launcher(manager, spawn_core=args.spawn_core)
    return run_gui_launcher(manager)


if __name__ == "__main__":
    raise SystemExit(main())
