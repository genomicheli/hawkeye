# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for HawkeyeCore (FastAPI/Uvicorn backend + native pywebview desktop window)."""

from pathlib import Path
import sys

ROOT = Path(SPECPATH).resolve().parent.parent
IS_WIN = sys.platform.startswith("win")
EXE_NAME = "HawkeyeCore" if IS_WIN else "hawkeye-core"
ICON_PATH = (
    str(ROOT / "frontend" / "assets" / "favicon.ico")
    if IS_WIN
    else str(ROOT / "frontend" / "assets" / "hawkeye-logo.png")
)

datas = [
    (str(ROOT / "frontend"), "frontend"),
    (str(ROOT / "docs" / "hawkeye.schema.json"), "docs"),
    (str(ROOT / "packaging" / "update_config.json"), "packaging"),
]

hiddenimports = [
    "backend.main",
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "webview",
]

a = Analysis(
    [str(ROOT / "desktop" / "app_window.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "ruff"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name=EXE_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=ICON_PATH,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="HawkeyeCore",
)
