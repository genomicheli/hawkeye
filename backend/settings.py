from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from backend.platform_utils import bundle_root

HAWKEYE_APP_ROOT = bundle_root()


class WorkspaceEntry(BaseModel):
    path: str
    mode: Literal["auto", "directory", "repo"] = "auto"
    label: str | None = None


class HawkeyeSettings(BaseModel):
    workspaces: list[WorkspaceEntry] = Field(default_factory=list)
    ignored_projects: list[str] = Field(default_factory=list)
    internal_image_prefixes: list[str] = Field(default_factory=list)
    scan_interval_seconds: int = Field(default=900, ge=60, le=86400)
    default_merge_method: Literal["merge", "squash", "rebase"] = "merge"
    default_cooldown_days: int = Field(default=0, ge=0, le=365)
    schema_url: str | None = None


def normalize_workspace_path(raw: str) -> str:
    """Expand ~ and normalize a filesystem path string without requiring it to exist yet."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    return str(Path(cleaned).expanduser().resolve())


def compact_home_path(raw: str) -> str:
    """Display a path with leading `~` when inside the current user's home directory."""
    home = str(Path.home())
    if raw == home:
        return "~"
    if raw.startswith(home + os.sep):
        return "~" + raw[len(home) :]
    return raw


def default_schema_ref(schema_url: str | None = None) -> str:
    """Return the JSON Schema reference for generated .hawkeye.yml headers."""
    configured = (schema_url or os.environ.get("HAWKEYE_SCHEMA_URL") or "").strip()
    if configured:
        return configured
    return str(HAWKEYE_APP_ROOT / "docs" / "hawkeye.schema.json")


def default_settings_from_env(fallback_root: Path | None = None) -> HawkeyeSettings:
    """Build initial settings from environment variables (or ~/Projects fallback)."""
    raw_dirs = (os.environ.get("HAWKEYE_PROJECTS_DIRS") or "").strip()
    workspaces: list[WorkspaceEntry] = []
    seen: set[str] = set()

    if raw_dirs:
        for part in raw_dirs.split(os.pathsep):
            norm = normalize_workspace_path(part)
            if norm and norm not in seen:
                seen.add(norm)
                workspaces.append(WorkspaceEntry(path=norm, mode="auto"))
    else:
        single = fallback_root or Path(
            os.environ.get("HAWKEYE_PROJECTS_DIR", str(Path.home() / "Projects"))
        )
        norm = str(single.expanduser().resolve())
        workspaces.append(WorkspaceEntry(path=norm, mode="auto"))

    raw_prefixes = (os.environ.get("HAWKEYE_INTERNAL_PREFIXES") or "").strip()
    prefixes = [
        p.strip().lower()
        for p in raw_prefixes.split(",")
        if p.strip()
    ]

    raw_interval = os.environ.get("HAWKEYE_REFRESH_SECONDS", "900")
    try:
        interval = max(60, min(86400, int(raw_interval)))
    except ValueError:
        interval = 900

    raw_schema = (os.environ.get("HAWKEYE_SCHEMA_URL") or "").strip() or None

    return HawkeyeSettings(
        workspaces=workspaces,
        ignored_projects=[],
        internal_image_prefixes=prefixes,
        scan_interval_seconds=interval,
        default_merge_method="merge",
        schema_url=raw_schema,
    )
