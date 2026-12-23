# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for Hawkeye pre-launch blocking updater & native Tkinter splash."""

from pathlib import Path
import sys

ROOT = Path(SPECPATH).resolve().parent.parent
IS_WIN = sys.platform.startswith("win")
EXE_NAME = "Hawkeye" if IS_WIN else "hawkeye-launcher"
ICON_PATH = (
    str(ROOT / "frontend" / "assets" / "favicon.ico")
    if IS_WIN
    else str(ROOT / "frontend" / "assets" / "hawkeye-logo.png")
)

datas = [
    (str(ROOT / "frontend" / "assets"), "frontend/assets"),
    (str(ROOT / "packaging" / "update_config.json"), "packaging"),
]

a = Analysis(
    [str(ROOT / "desktop" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=["tkinter"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "fastapi",
        "uvicorn",
        "httpx",
        "pydantic",
        "watchdog",
        "yaml",
        "webview",
        "pytest",
    ],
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
    name="HawkeyeLauncher",
)
