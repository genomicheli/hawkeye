from __future__ import annotations

import argparse
import inspect
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from typing import Any

import uvicorn

from backend.platform_utils import (
    bundle_root,
    current_platform_key,
    resolve_data_dir,
)
from backend.version import APP_NAME, APP_VERSION
from desktop.instance_lock import (
    check_live_instance as check_live_instance,
)
from desktop.instance_lock import (
    instance_file_path as instance_file_path,
)
from desktop.instance_lock import (
    remove_instance_file,
    write_instance_file,
)


def pick_loopback_port(preferred_port: int = 8787) -> int:
    """Prefer `127.0.0.1:8787` when free; otherwise bind an ephemeral loopback port."""
    for candidate in (preferred_port, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", candidate))
                return int(sock.getsockname()[1])
            except OSError:
                continue
    raise RuntimeError("No se pudo reservar un puerto local en 127.0.0.1 para Hawkeye.")


def wait_for_backend_ready(port: int, timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.12)
    return False


class DesktopBridge:
    """Native OS bridge exposed to the frontend as `window.pywebview.api`."""

    def __init__(self) -> None:
        self._window: Any = None

    def bind_window(self, window: Any) -> None:
        self._window = window

    def get_desktop_info(self) -> dict[str, Any]:
        return {
            "is_desktop": True,
            "version": APP_VERSION,
            "platform": current_platform_key(),
            "data_dir": str(resolve_data_dir()),
        }

    def open_external_url(self, url: str) -> bool:
        cleaned = (url or "").strip()
        if not cleaned.startswith(("https://", "http://")):
            return False
        return bool(webbrowser.open(cleaned))

    def pick_folder(self) -> str | None:
        """Open native OS folder selection dialog (Win32 Explorer on Windows / GTK/Qt on Linux)."""
        if self._window is None:
            return None
        try:
            import webview

            folder_mode = getattr(
                getattr(webview, "FileDialog", None),
                "FOLDER",
                getattr(webview, "FOLDER_DIALOG", 20),
            )
            selected = self._window.create_file_dialog(folder_mode)
            if not selected:
                return None
            if isinstance(selected, (list, tuple)):
                return str(selected[0]) if selected else None
            return str(selected)
        except Exception:
            return None


def run_desktop_app(*, preferred_port: int = 8787, headless_smoke_seconds: float = 0.0) -> int:
    """Launch embedded Uvicorn server and native OS window via `pywebview`."""
    existing = check_live_instance()
    if existing and headless_smoke_seconds <= 0:
        # An instance is already open and healthy
        return 0

    webview_mod: Any = None
    if headless_smoke_seconds <= 0:
        try:
            import webview as _wv

            webview_mod = _wv
        except ImportError as exc:
            print(
                "Error: falta `pywebview` para abrir la ventana nativa de escritorio de Hawkeye.\n"
                "Instalalo con: pip install pywebview\n"
                "(En Linux Debian/Ubuntu requiere también python3-gi + gir1.2-webkit2-4.1 o PyQt6-WebEngine;\n"
                " en Windows 10/11 usa Microsoft Edge WebView2 nativo del sistema).",
                file=sys.stderr,
            )
            raise SystemExit(2) from exc

    from backend.main import app as fastapi_app

    port = pick_loopback_port(preferred_port)
    config = uvicorn.Config(
        fastapi_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    # Disable Uvicorn signal hijack because pywebview owns the main GUI thread
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

    server_thread = threading.Thread(target=server.run, name="hawkeye-uvicorn", daemon=True)
    server_thread.start()

    if not wait_for_backend_ready(port, timeout=20.0):
        server.should_exit = True
        server_thread.join(timeout=5.0)
        print("Error: el motor local de Hawkeye no respondió al healthcheck inicial.", file=sys.stderr)
        return 1

    inst_path = write_instance_file(port, APP_VERSION)
    try:
        if headless_smoke_seconds > 0:
            time.sleep(headless_smoke_seconds)
            return 0

        bridge = DesktopBridge()
        window = webview_mod.create_window(
            title=f"{APP_NAME} — v{APP_VERSION}",
            url=f"http://127.0.0.1:{port}/",
            js_api=bridge,
            width=1380,
            height=880,
            min_size=(980, 640),
            background_color="#F7F6F2",
            text_select=True,
        )
        bridge.bind_window(window)

        start_kwargs: dict[str, Any] = {"debug": False}
        icon_png = bundle_root() / "frontend" / "assets" / "hawkeye-logo.png"
        icon_ico = bundle_root() / "frontend" / "assets" / "favicon.ico"
        chosen_icon = icon_ico if os.name == "nt" and icon_ico.is_file() else icon_png
        try:
            sig = inspect.signature(webview_mod.start)
            if "icon" in sig.parameters and chosen_icon.is_file():
                start_kwargs["icon"] = str(chosen_icon)
        except Exception:
            pass

        webview_mod.start(**start_kwargs)
        return 0
    finally:
        remove_instance_file(inst_path)
        server.should_exit = True
        server_thread.join(timeout=6.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hawkeye Native Desktop Application Core.")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("HAWKEYE_PORT", "8787")),
        help="Puerto local preferido en 127.0.0.1 (usa uno efímero si está ocupado).",
    )
    parser.add_argument(
        "--headless-smoke",
        type=float,
        default=0.0,
        help="Modo verificación CI sin GUI: levanta backend + healthcheck durante N segundos y sale.",
    )
    args = parser.parse_args(argv)
    return run_desktop_app(
        preferred_port=args.port,
        headless_smoke_seconds=args.headless_smoke,
    )


if __name__ == "__main__":
    raise SystemExit(main())
