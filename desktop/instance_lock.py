from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from backend.platform_utils import resolve_data_dir


def instance_file_path(data_dir: Path | None = None) -> Path:
    return (data_dir or resolve_data_dir()) / "desktop_instance.json"


def check_live_instance(data_dir: Path | None = None, timeout: float = 0.8) -> dict[str, Any] | None:
    """Return running desktop instance metadata if its local `/api/health` endpoint responds."""
    p = instance_file_path(data_dir)
    if not p.is_file():
        return None
    try:
        info = json.loads(p.read_text(encoding="utf-8"))
        port = int(info.get("port") or 0)
        if port <= 0:
            return None
        url = f"http://127.0.0.1:{port}/api/health"
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read(4096).decode("utf-8"))
                if payload.get("status") == "ok":
                    return info
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    return None


def write_instance_file(port: int, version: str, data_dir: Path | None = None) -> Path:
    path = instance_file_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".json.tmp.{os.getpid()}")
    tmp.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "port": port,
                "version": version,
                "started_at": time.time(),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)
    return path


def remove_instance_file(path: Path) -> None:
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if int(data.get("pid") or 0) == os.getpid():
                path.unlink(missing_ok=True)
    except Exception:
        pass
