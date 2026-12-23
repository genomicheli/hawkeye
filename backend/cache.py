from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from backend.platform_utils import resolve_data_dir

DB_PATH = resolve_data_dir() / "hawkeye.db"


class HawkeyeCache:
    """Thread-safe SQLite store for scan snapshots, registry TTL cache, and CVE records."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS project_snapshots (
                    name TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kv_cache (
                    cache_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cve_records (
                    cve_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS execution_jobs (
                    job_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pinned_rules (
                    rule_key TEXT PRIMARY KEY,
                    project TEXT NOT NULL,
                    subproject TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    component TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_settings (
                    setting_key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )

    def save_project(self, name: str, data: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO project_snapshots (name, payload, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (name, json.dumps(data, ensure_ascii=False), time.time()),
            )

    def delete_missing_projects(self, active_names: set[str]) -> None:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT name FROM project_snapshots").fetchall()
            for row in rows:
                if row["name"] not in active_names:
                    conn.execute("DELETE FROM project_snapshots WHERE name = ?", (row["name"],))

    def load_all_projects(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM project_snapshots ORDER BY name ASC"
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def get_kv(self, key: str) -> Any | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload, expires_at FROM kv_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] < now:
                conn.execute("DELETE FROM kv_cache WHERE cache_key = ?", (key,))
                return None
            return json.loads(row["payload"])

    def set_kv(self, key: str, value: Any, ttl_seconds: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO kv_cache (cache_key, payload, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload = excluded.payload,
                    expires_at = excluded.expires_at
                """,
                (key, json.dumps(value, ensure_ascii=False), time.time() + ttl_seconds),
            )

    def get_setting(self, key: str) -> Any | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload FROM app_settings WHERE setting_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["payload"])

    def set_setting(self, key: str, value: Any) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (setting_key, payload, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )

    def clear_kv(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM kv_cache")

    def get_cve(self, cve_id: str, max_age_seconds: int = 86400) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload, fetched_at FROM cve_records WHERE cve_id = ?",
                (cve_id.upper(),),
            ).fetchone()
            if not row:
                return None
            if time.time() - row["fetched_at"] > max_age_seconds:
                return None
            return json.loads(row["payload"])

    def save_cve(self, cve_id: str, data: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cve_records (cve_id, payload, fetched_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    payload = excluded.payload,
                    fetched_at = excluded.fetched_at
                """,
                (cve_id.upper(), json.dumps(data, ensure_ascii=False), time.time()),
            )

    def save_job(self, job_id: str, data: dict[str, Any], created_ts: float | None = None) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO execution_jobs (job_id, payload, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    payload = excluded.payload
                """,
                (job_id, json.dumps(data, ensure_ascii=False), created_ts or time.time()),
            )

    def load_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM execution_jobs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def load_all_jobs(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM execution_jobs ORDER BY created_at ASC"
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def delete_job(self, job_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM execution_jobs WHERE job_id = ?", (job_id,))
            return cur.rowcount > 0

    @staticmethod
    def _pin_key(project: str, subproject: str | None, kind: str, component: str) -> str:
        return f"{project}::{subproject or '*'}::{kind}::{component.lower()}"

    def set_pin(
        self, project: str, subproject: str | None, kind: str, component: str, reason: str
    ) -> dict[str, Any]:
        rk = self._pin_key(project, subproject, kind, component)
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO pinned_rules (rule_key, project, subproject, kind, component, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_key) DO UPDATE SET
                    reason = excluded.reason,
                    created_at = excluded.created_at
                """,
                (rk, project, subproject or "*", kind, component, reason, now),
            )
        return {
            "rule_key": rk,
            "project": project,
            "subproject": subproject,
            "kind": kind,
            "component": component,
            "reason": reason,
        }

    def delete_pin(
        self, project: str, subproject: str | None, kind: str, component: str
    ) -> bool:
        rk = self._pin_key(project, subproject, kind, component)
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM pinned_rules WHERE rule_key = ?", (rk,))
            # Also delete wildcard rule if removing from a specific subproject matched wildcard
            if cur.rowcount == 0 and subproject:
                rk_wild = self._pin_key(project, None, kind, component)
                cur = conn.execute("DELETE FROM pinned_rules WHERE rule_key = ?", (rk_wild,))
            return cur.rowcount > 0

    def list_pins(self, project: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if project:
                rows = conn.execute(
                    "SELECT rule_key, project, subproject, kind, component, reason FROM pinned_rules WHERE project = ?",
                    (project,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT rule_key, project, subproject, kind, component, reason FROM pinned_rules"
                ).fetchall()
        return [
            {
                "rule_key": r["rule_key"],
                "project": r["project"],
                "subproject": None if r["subproject"] == "*" else r["subproject"],
                "kind": r["kind"],
                "component": r["component"],
                "reason": r["reason"],
            }
            for r in rows
        ]
