from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from backend.platform_utils import bundle_root

APP_NAME = "Hawkeye"
APP_VERSION = "2.1.0"
MIN_SUPPORTED_VERSION = "2.0.0"
DEFAULT_UPDATE_KEY_ID = "hawkeye-release-ed25519-1"


def load_embedded_update_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load update channel configuration shipped inside packaging/update_config.json."""
    path = config_path or (bundle_root() / "packaging" / "update_config.json")
    data: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    manifest_url = (
        os.environ.get("HAWKEYE_UPDATE_MANIFEST_URL")
        or str(data.get("manifest_url") or "").strip()
    )
    github_repo = (
        os.environ.get("HAWKEYE_UPDATE_GITHUB_REPO")
        or str(data.get("github_repo") or "").strip()
    )
    if not manifest_url and github_repo:
        manifest_url = f"https://github.com/{github_repo}/releases/latest/download/latest.json"

    raw_keys = data.get("trusted_public_keys")
    trusted_keys: dict[str, str] = {}
    if isinstance(raw_keys, dict):
        for k, v in raw_keys.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                trusted_keys[k.strip()] = v.strip()

    env_pub = (os.environ.get("HAWKEYE_UPDATE_PUBLIC_KEY") or "").strip()
    env_kid = (os.environ.get("HAWKEYE_UPDATE_KEY_ID") or DEFAULT_UPDATE_KEY_ID).strip()
    if env_pub:
        trusted_keys[env_kid] = env_pub

    return {
        "channel": str(data.get("channel") or "stable"),
        "github_repo": github_repo,
        "manifest_url": manifest_url,
        "min_supported_version": str(data.get("min_supported_version") or MIN_SUPPORTED_VERSION),
        "trusted_public_keys": trusted_keys,
    }
