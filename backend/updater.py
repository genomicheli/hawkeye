from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from backend.ed25519_verify import (
    decode_binary_token,
    ed25519_sign,
    ed25519_verify,
)
from backend.platform_utils import current_platform_key

UpdatePhase = Literal[
    "checking",
    "downloading",
    "verifying",
    "installing",
    "ready",
    "offline",
    "blocked",
    "error",
]
UpdateAction = Literal[
    "up_to_date",
    "updated",
    "offline_allowed",
    "unconfigured",
    "blocked",
]

_SEMVER_RE = re.compile(
    r"^v?(?P<maj>0|[1-9]\d*)\.(?P<min>0|[1-9]\d*)\.(?P<pat>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
MAX_ARCHIVE_DOWNLOAD_BYTES = 512 * 1024 * 1024  # 512 MB cap per update archive
MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024  # 1 GB cap against ZipBomb / TarBomb


@dataclass
class UpdateProgress:
    phase: UpdatePhase
    message: str
    percent: float | None = None
    downloaded_bytes: int = 0
    total_bytes: int = 0


@dataclass
class UpdateOutcome:
    action: UpdateAction
    can_launch: bool
    version: str
    previous_version: str | None = None
    min_supported_version: str | None = None
    reason: str = ""
    notes: str = ""


ProgressCallback = Callable[[UpdateProgress], None]


def parse_semver_key(raw: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse SemVer string into a comparable tuple without external libraries.

    Stable releases sort strictly higher than pre-releases of the same `X.Y.Z`
    (`is_stable=1` vs `0`).
    """
    m = _SEMVER_RE.match(raw.strip())
    if not m:
        raise ValueError(f"Versión SemVer inválida: {raw!r}")
    maj = int(m.group("maj"))
    minor = int(m.group("min"))
    pat = int(m.group("pat"))
    pre = m.group("pre")
    if not pre:
        return (maj, minor, pat, 1, ())
    parts: list[tuple[int, int | str]] = []
    for tok in pre.split("."):
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            parts.append((1, tok))
    return (maj, minor, pat, 0, tuple(parts))


def compare_versions(a: str, b: str) -> int:
    ka = parse_semver_key(a)
    kb = parse_semver_key(b)
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


def canonical_manifest_payload(manifest: dict[str, Any]) -> bytes:
    """Serialize all manifest fields except `signature` deterministically for Ed25519 signing."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sign_release_manifest(
    manifest: dict[str, Any],
    private_seed_raw: str | bytes,
    key_id: str = "hawkeye-release-ed25519-1",
) -> dict[str, Any]:
    """Attach `key_id` and base64 Ed25519 `signature` to a release manifest."""
    seed = (
        private_seed_raw
        if isinstance(private_seed_raw, bytes)
        else decode_binary_token(private_seed_raw, 32)
    )
    out = dict(manifest)
    out["key_id"] = key_id
    payload = canonical_manifest_payload(out)
    sig = ed25519_sign(seed, payload)
    out["signature"] = base64.b64encode(sig).decode("ascii")
    return out


def verify_release_manifest(
    manifest: dict[str, Any],
    trusted_public_keys: dict[str, str],
) -> tuple[bool, str]:
    """Verify structure, version strings, and Ed25519 signature of `latest.json`."""
    if not isinstance(manifest, dict):
        return False, "El manifiesto de actualización no es un objeto JSON válido."
    if not trusted_public_keys:
        return False, "No hay claves públicas Ed25519 configuradas en este cliente."

    key_id = str(manifest.get("key_id") or "").strip()
    sig_raw = str(manifest.get("signature") or "").strip()
    if not key_id or not sig_raw:
        return False, "El manifiesto no incluye firma criptográfica (`key_id` / `signature`)."
    if key_id not in trusted_public_keys:
        return False, f"Clave de firma desconocida o revocada: `{key_id}`."

    try:
        pub = decode_binary_token(trusted_public_keys[key_id], 32)
        sig = decode_binary_token(sig_raw, 64)
    except ValueError as exc:
        return False, f"Formato de clave o firma inválido: {exc}"

    payload = canonical_manifest_payload(manifest)
    if not ed25519_verify(pub, payload, sig):
        return False, "La firma criptográfica Ed25519 del manifiesto es inválida."

    for req_ver in ("version", "min_supported_version"):
        val = str(manifest.get(req_ver) or "").strip()
        if not val:
            return False, f"Falta el campo obligatorio `{req_ver}` en el manifiesto."
        try:
            parse_semver_key(val)
        except ValueError as exc:
            return False, str(exc)

    platforms = manifest.get("platforms")
    if not isinstance(platforms, dict) or not platforms:
        return False, "El manifiesto no declara artefactos en `platforms`."

    return True, "ok"


def _validate_feed_url(url: str, *, allow_insecure_local: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return
    if allow_insecure_local:
        if scheme == "file":
            return
        if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
            return
    raise ValueError(f"URL de actualización no permitida (se exige HTTPS): {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block `https://` -> `http://` or `file://` redirect downgrades during manifest/package downloads."""

    def __init__(self, *, allow_insecure_local: bool = False) -> None:
        super().__init__()
        self._allow_insecure_local = allow_insecure_local

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        _validate_feed_url(newurl, allow_insecure_local=self._allow_insecure_local)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_feed_url(req: urllib.request.Request, *, timeout: float, allow_insecure_local: bool):
    if req.full_url.lower().startswith("file:"):
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allow_insecure_local=allow_insecure_local)
    )
    return opener.open(req, timeout=timeout)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _copy_bounded(src: Any, dst: Any, remaining: int) -> int:
    copied = 0
    while True:
        chunk = src.read(65536)
        if not chunk:
            break
        copied += len(chunk)
        if copied > remaining:
            raise ValueError("El paquete extraído excede el tamaño máximo permitido (protección ZipBomb).")
        dst.write(chunk)
    return copied


def _safe_extract_archive(
    archive_path: Path, dest_dir: Path, *, max_extracted_bytes: int = MAX_EXTRACTED_BYTES
) -> None:
    """Extract `.zip` or `.tar.gz` safely while blocking path traversal and decompression bombs."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    lower = archive_path.name.lower()
    remaining = max_extracted_bytes

    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                target = (dest_resolved / info.filename).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"Entrada insegura en archivo ZIP: {info.filename}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if info.file_size > remaining:
                    raise ValueError("El paquete ZIP excede el tamaño máximo permitido.")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as dst:
                    remaining -= _copy_bounded(src, dst, remaining)
                unix_mode = (info.external_attr >> 16) & 0o777
                if unix_mode and os.name != "nt":
                    target.chmod(unix_mode)
    elif lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tf:
            total_decl = 0
            for member in tf.getmembers():
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise ValueError(f"Tipo de archivo especial no permitido en TAR: {member.name}")
                total_decl += max(0, member.size)
                if total_decl > max_extracted_bytes:
                    raise ValueError("El paquete TAR excede el tamaño máximo permitido.")
                target = (dest_resolved / member.name).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"Entrada insegura en archivo TAR: {member.name}")
                if member.issym() or member.islnk():
                    link_base = target.parent if member.issym() else dest_resolved
                    link_target = (link_base / member.linkname).resolve()
                    if not link_target.is_relative_to(dest_resolved):
                        raise ValueError(f"Symlink fuera del directorio destino: {member.name}")
            try:
                tf.extractall(dest_resolved, filter="data")
            except TypeError:
                tf.extractall(dest_resolved)
    else:
        raise ValueError(f"Formato de paquete no soportado: {archive_path.name}")

    # Flatten single top-level wrapper folder if archive packed `hawkeye-<ver>/*`
    entries = [p for p in dest_resolved.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        # Flatten only when inner folder itself holds the core executable rather than being `frontend/`
        has_core = any(
            (inner / cand).exists()
            for cand in ("HawkeyeCore.exe", "hawkeye-core", "desktop", "backend")
        )
        if has_core:
            tmp_flat = dest_resolved.parent / f"{dest_resolved.name}-flat"
            if tmp_flat.exists():
                shutil.rmtree(tmp_flat)
            shutil.move(str(inner), str(tmp_flat))
            shutil.rmtree(dest_resolved)
            shutil.move(str(tmp_flat), str(dest_resolved))


class UpdateManager:
    """Blocking pre-launch update engine with Ed25519 verification and atomic `versions/<ver>` swap."""

    def __init__(
        self,
        *,
        install_root: Path,
        bundled_version: str,
        bundled_min_version: str,
        manifest_url: str,
        trusted_public_keys: dict[str, str],
        platform_key: str | None = None,
        seed_dir: Path | None = None,
        manifest_timeout: float = 5.0,
        download_timeout: float = 120.0,
        allow_insecure_local: bool | None = None,
    ) -> None:
        self.install_root = install_root.resolve()
        self.versions_dir = self.install_root / "versions"
        self.staging_dir = self.install_root / "staging"
        self.current_state_path = self.install_root / "current.json"
        self.policy_cache_path = self.install_root / "policy_cache.json"
        self.bundled_version = bundled_version.lstrip("v")
        self.bundled_min_version = bundled_min_version.lstrip("v")
        self.manifest_url = manifest_url.strip()
        self.trusted_public_keys = dict(trusted_public_keys)
        self.platform_key = platform_key or current_platform_key()
        self.seed_dir = seed_dir
        self.manifest_timeout = manifest_timeout
        self.download_timeout = download_timeout
        self.allow_insecure_local = (
            os.environ.get("HAWKEYE_ALLOW_LOCAL_UPDATE_FEED") == "1"
            if allow_insecure_local is None
            else allow_insecure_local
        )

    def ensure_seeded(self) -> None:
        """Populate `<install_root>/versions/<bundled_version>` from read-only system seed on first run."""
        self.versions_dir.mkdir(parents=True, exist_ok=True)
        if self.seed_dir and self.seed_dir.is_dir():
            target = self.versions_dir / self.bundled_version
            if not target.exists():
                shutil.copytree(self.seed_dir, target, symlinks=True)
            if not self.current_state_path.is_file():
                _atomic_write_json(
                    self.current_state_path,
                    {
                        "version": self.bundled_version,
                        "previous_version": None,
                        "updated_at": time.time(),
                    },
                )

    def read_current_state(self) -> dict[str, Any]:
        if self.current_state_path.is_file():
            try:
                data = json.loads(self.current_state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("version"):
                    ver = str(data["version"]).lstrip("v")
                    # If versions/<ver> exists (or no versions dir is used in dev mode), trust it
                    if (self.versions_dir / ver).is_dir() or not any(self.versions_dir.glob("*")):
                        return data
            except Exception:
                pass
        return {"version": self.bundled_version, "previous_version": None}

    def active_version(self) -> str:
        return str(self.read_current_state().get("version") or self.bundled_version).lstrip("v")

    def effective_min_supported_version(self) -> str:
        best = self.bundled_min_version
        if self.policy_cache_path.is_file():
            try:
                cached = json.loads(self.policy_cache_path.read_text(encoding="utf-8"))
                cand = str(cached.get("min_supported_version") or "").strip().lstrip("v")
                if cand and compare_versions(cand, best) > 0:
                    best = cand
            except Exception:
                pass
        return best

    def latest_seen_version(self) -> str | None:
        if self.policy_cache_path.is_file():
            try:
                cached = json.loads(self.policy_cache_path.read_text(encoding="utf-8"))
                cand = str(cached.get("latest_seen_version") or "").strip().lstrip("v")
                if cand:
                    parse_semver_key(cand)
                    return cand
            except Exception:
                pass
        return None

    def _save_verified_policy(self, min_ver: str, remote_ver: str) -> None:
        current_min = self.effective_min_supported_version()
        new_min = min_ver.lstrip("v")
        best_min = new_min if compare_versions(new_min, current_min) >= 0 else current_min
        prev_seen = self.latest_seen_version()
        clean_remote = remote_ver.lstrip("v")
        best_seen = (
            clean_remote
            if (not prev_seen or compare_versions(clean_remote, prev_seen) >= 0)
            else prev_seen
        )
        _atomic_write_json(
            self.policy_cache_path,
            {
                "min_supported_version": best_min,
                "latest_seen_version": best_seen,
                "checked_at": time.time(),
            },
        )

    def resolve_core_executable(self, version: str | None = None) -> Path | None:
        """Locate the core desktop binary inside `versions/<version>/`."""
        ver = (version or self.active_version()).lstrip("v")
        vdir = self.versions_dir / ver
        if not vdir.is_dir():
            return None
        names = (
            ("HawkeyeCore.exe", "HawkeyeCore/HawkeyeCore.exe")
            if os.name == "nt"
            else ("hawkeye-core", "HawkeyeCore/hawkeye-core")
        )
        for rel in names:
            cand = vdir / rel
            if cand.is_file():
                if os.name != "nt":
                    mode = cand.stat().st_mode
                    if not (mode & stat.S_IXUSR):
                        cand.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                return cand
        return None

    def rollback_to_previous(self) -> str | None:
        """Roll back `current.json` to `previous_version` if healthy and still supported."""
        state = self.read_current_state()
        prev = str(state.get("previous_version") or "").strip().lstrip("v")
        if not prev:
            return None
        if compare_versions(prev, self.effective_min_supported_version()) < 0:
            return None
        if not (self.versions_dir / prev).is_dir():
            return None
        _atomic_write_json(
            self.current_state_path,
            {
                "version": prev,
                "previous_version": None,
                "rolled_back_from": state.get("version"),
                "updated_at": time.time(),
            },
        )
        return prev

    def _prune_old_versions(self, keep: set[str]) -> None:
        if not self.versions_dir.is_dir():
            return
        for entry in self.versions_dir.iterdir():
            if entry.is_dir() and entry.name not in keep:
                shutil.rmtree(entry, ignore_errors=True)

    def _emit(
        self,
        cb: ProgressCallback | None,
        phase: UpdatePhase,
        message: str,
        percent: float | None = None,
        downloaded: int = 0,
        total: int = 0,
    ) -> None:
        if cb is not None:
            cb(
                UpdateProgress(
                    phase=phase,
                    message=message,
                    percent=percent,
                    downloaded_bytes=downloaded,
                    total_bytes=total,
                )
            )

    def _fetch_manifest(self) -> dict[str, Any]:
        _validate_feed_url(self.manifest_url, allow_insecure_local=self.allow_insecure_local)
        sep = "&" if "?" in self.manifest_url else "?"
        bust_url = (
            self.manifest_url
            if self.manifest_url.startswith("file:")
            else f"{self.manifest_url}{sep}_t={int(time.time())}"
        )
        req = urllib.request.Request(
            bust_url,
            headers={
                "Accept": "application/json",
                "Cache-Control": "no-cache",
                "User-Agent": f"HawkeyeUpdater/{self.active_version()} ({self.platform_key})",
            },
        )
        with _open_feed_url(
            req,
            timeout=self.manifest_timeout,
            allow_insecure_local=self.allow_insecure_local,
        ) as resp:
            raw = resp.read(2 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Respuesta JSON inválida desde el canal de actualizaciones.")
        return data

    def _download_and_install(
        self,
        *,
        target_version: str,
        asset_info: dict[str, Any],
        cb: ProgressCallback | None,
    ) -> None:
        url = str(asset_info.get("url") or "").strip()
        expected_sha = str(asset_info.get("sha256") or "").strip().lower()
        expected_size = int(asset_info.get("size") or 0)

        if not url or len(expected_sha) != 64:
            raise ValueError("Metadatos de descarga incompletos (`url` / `sha256`) en el manifiesto.")
        _validate_feed_url(url, allow_insecure_local=self.allow_insecure_local)

        parsed_path = urllib.parse.urlparse(url).path.lower()
        if parsed_path.endswith(".zip"):
            ext = ".zip"
        elif parsed_path.endswith(".tar.gz"):
            ext = ".tar.gz"
        elif parsed_path.endswith(".tgz"):
            ext = ".tgz"
        else:
            ext = ".zip" if self.platform_key.startswith("windows") else ".tar.gz"

        self.staging_dir.mkdir(parents=True, exist_ok=True)
        part_file = self.staging_dir / f"hawkeye-{target_version}{ext}.part"
        archive_file = self.staging_dir / f"hawkeye-{target_version}{ext}"
        extract_dir = self.staging_dir / f"extract-{target_version}"

        for p in (part_file, archive_file):
            if p.exists():
                p.unlink()
        if extract_dir.exists():
            shutil.rmtree(extract_dir)

        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"HawkeyeUpdater/{self.active_version()} ({self.platform_key})"},
        )
        hasher = hashlib.sha256()
        downloaded = 0

        if expected_size > MAX_ARCHIVE_DOWNLOAD_BYTES:
            raise ValueError("El tamaño declarado del paquete excede el máximo permitido.")

        try:
            with _open_feed_url(
                req,
                timeout=self.download_timeout,
                allow_insecure_local=self.allow_insecure_local,
            ) as resp:
                header_len = int(resp.headers.get("Content-Length") or 0)
                total = expected_size or header_len
                if total > MAX_ARCHIVE_DOWNLOAD_BYTES:
                    raise ValueError("El tamaño del paquete excede el máximo permitido.")
                self._emit(
                    cb,
                    "downloading",
                    f"Descargando Hawkeye v{target_version}…",
                    percent=0.0 if total else None,
                    downloaded=0,
                    total=total,
                )
                with part_file.open("wb") as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if downloaded > MAX_ARCHIVE_DOWNLOAD_BYTES:
                            raise ValueError("Descarga abortada: excede el tamaño máximo permitido.")
                        out.write(chunk)
                        hasher.update(chunk)
                        pct = min(99.0, (downloaded * 100.0) / total) if total > 0 else None
                        mb_done = downloaded / (1024 * 1024)
                        if total > 0:
                            mb_tot = total / (1024 * 1024)
                            msg = f"Descargando Hawkeye v{target_version} ({mb_done:.1f} / {mb_tot:.1f} MB)…"
                        else:
                            msg = f"Descargando Hawkeye v{target_version} ({mb_done:.1f} MB)…"
                        self._emit(cb, "downloading", msg, percent=pct, downloaded=downloaded, total=total)

            self._emit(
                cb,
                "verifying",
                f"Verificando integridad SHA-256 de v{target_version}…",
                percent=99.0,
                downloaded=downloaded,
                total=expected_size or downloaded,
            )
            if expected_size > 0 and downloaded != expected_size:
                raise ValueError(
                    f"Tamaño descargado ({downloaded} B) no coincide con el firmado ({expected_size} B)."
                )
            actual_sha = hasher.hexdigest().lower()
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise ValueError(
                    "El checksum SHA-256 del paquete descargado no coincide con el manifiesto firmado."
                )

            os.replace(part_file, archive_file)
            self._emit(
                cb,
                "installing",
                f"Instalando Hawkeye v{target_version}…",
                percent=99.5,
                downloaded=downloaded,
                total=downloaded,
            )
            _safe_extract_archive(archive_file, extract_dir)

            self.versions_dir.mkdir(parents=True, exist_ok=True)
            final_dir = self.versions_dir / target_version
            backup_dir = self.staging_dir / f"old-{target_version}"
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            if final_dir.exists():
                os.replace(final_dir, backup_dir)
            try:
                os.replace(extract_dir, final_dir)
            except Exception:
                if backup_dir.exists() and not final_dir.exists():
                    os.replace(backup_dir, final_dir)
                raise
            finally:
                if backup_dir.exists():
                    shutil.rmtree(backup_dir, ignore_errors=True)
        finally:
            for p in (part_file, archive_file):
                if p.exists():
                    p.unlink(missing_ok=True)
            if extract_dir.exists():
                shutil.rmtree(extract_dir, ignore_errors=True)

    def run_prelaunch_check(self, progress_cb: ProgressCallback | None = None) -> UpdateOutcome:
        """Execute mandatory pre-launch check:

        - Online + update available -> block launch until downloaded, verified, and swapped atomically.
        - Online + tampered/broken update -> block launch (never run outdated or unverified code).
        - Offline -> allow launch ONLY if `installed_version >= effective_min_supported_version()`.
        """
        self.ensure_seeded()
        installed = self.active_version()

        if not self.manifest_url:
            min_ver = self.effective_min_supported_version()
            if compare_versions(installed, min_ver) < 0:
                reason = (
                    f"La versión instalada (v{installed}) es menor a la mínima soportada (v{min_ver})."
                )
                self._emit(progress_cb, "blocked", reason)
                return UpdateOutcome(
                    action="blocked",
                    can_launch=False,
                    version=installed,
                    min_supported_version=min_ver,
                    reason=reason,
                )
            self._emit(progress_cb, "ready", f"Iniciando Hawkeye v{installed}…", percent=100.0)
            return UpdateOutcome(
                action="unconfigured",
                can_launch=True,
                version=installed,
                min_supported_version=min_ver,
            )

        self._emit(progress_cb, "checking", "Verificando actualizaciones oficiales de Hawkeye…")

        try:
            manifest = self._fetch_manifest()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # Offline / unreachable release server -> apply offline governance policy
            # Note: HTTP 4xx/5xx from server (`HTTPError` is a subclass of `URLError`) is also handled here:
            min_ver = self.effective_min_supported_version()
            if compare_versions(installed, min_ver) < 0:
                reason = (
                    f"Esta versión de Hawkeye (v{installed}) ya no está soportada (mínima requerida: v{min_ver}). "
                    "Conectate a internet para actualizar antes de abrir la aplicación."
                )
                self._emit(progress_cb, "blocked", reason)
                return UpdateOutcome(
                    action="blocked",
                    can_launch=False,
                    version=installed,
                    min_supported_version=min_ver,
                    reason=reason,
                )
            msg = f"Sin conexión al canal de releases ({exc}). Abriendo Hawkeye v{installed} en modo local…"
            self._emit(progress_cb, "offline", msg, percent=100.0)
            return UpdateOutcome(
                action="offline_allowed",
                can_launch=True,
                version=installed,
                min_supported_version=min_ver,
                reason=msg,
            )
        except Exception as exc:
            reason = f"Respuesta inválida del servidor de actualizaciones: {exc}"
            self._emit(progress_cb, "blocked", reason)
            return UpdateOutcome(
                action="blocked",
                can_launch=False,
                version=installed,
                min_supported_version=self.effective_min_supported_version(),
                reason=reason,
            )

        ok, verify_msg = verify_release_manifest(manifest, self.trusted_public_keys)
        if not ok:
            self._emit(progress_cb, "blocked", verify_msg)
            return UpdateOutcome(
                action="blocked",
                can_launch=False,
                version=installed,
                min_supported_version=self.effective_min_supported_version(),
                reason=verify_msg,
            )

        remote_ver = str(manifest["version"]).strip().lstrip("v")
        remote_min = str(manifest["min_supported_version"]).strip().lstrip("v")
        notes = str(manifest.get("notes") or "").strip()

        # Anti-replay / anti-downgrade guard: reject manifests older than highest previously verified version
        seen_ver = self.latest_seen_version()
        if seen_ver and compare_versions(remote_ver, seen_ver) < 0:
            reason = (
                f"Manifiesto desactualizado o intento de replay detectado "
                f"(recibido v{remote_ver}, último verificado v{seen_ver})."
            )
            self._emit(progress_cb, "blocked", reason)
            return UpdateOutcome(
                action="blocked",
                can_launch=False,
                version=installed,
                min_supported_version=self.effective_min_supported_version(),
                reason=reason,
            )

        self._save_verified_policy(remote_min, remote_ver)
        eff_min = self.effective_min_supported_version()

        if compare_versions(remote_ver, installed) <= 0:
            if compare_versions(installed, eff_min) < 0:
                reason = (
                    f"La versión instalada (v{installed}) es inferior a la mínima requerida (v{eff_min})."
                )
                self._emit(progress_cb, "blocked", reason)
                return UpdateOutcome(
                    action="blocked",
                    can_launch=False,
                    version=installed,
                    min_supported_version=eff_min,
                    reason=reason,
                )
            self._emit(progress_cb, "ready", f"Hawkeye v{installed} está al día.", percent=100.0)
            return UpdateOutcome(
                action="up_to_date",
                can_launch=True,
                version=installed,
                min_supported_version=eff_min,
                notes=notes,
            )

        platforms = manifest.get("platforms") or {}
        asset = platforms.get(self.platform_key)
        if not isinstance(asset, dict):
            reason = (
                f"Hay una actualización obligatoria (v{remote_ver}), pero no existe paquete para `{self.platform_key}`."
            )
            self._emit(progress_cb, "blocked", reason)
            return UpdateOutcome(
                action="blocked",
                can_launch=False,
                version=installed,
                min_supported_version=eff_min,
                reason=reason,
            )

        try:
            self._download_and_install(
                target_version=remote_ver,
                asset_info=asset,
                cb=progress_cb,
            )
        except Exception as exc:
            reason = f"No se pudo completar la actualización obligatoria a v{remote_ver}: {exc}"
            self._emit(progress_cb, "blocked", reason)
            return UpdateOutcome(
                action="blocked",
                can_launch=False,
                version=installed,
                min_supported_version=eff_min,
                reason=reason,
            )

        prev_to_keep = installed if installed != remote_ver else None
        _atomic_write_json(
            self.current_state_path,
            {
                "version": remote_ver,
                "previous_version": prev_to_keep,
                "updated_at": time.time(),
            },
        )
        keep_set = {remote_ver}
        if prev_to_keep:
            keep_set.add(prev_to_keep)
        self._prune_old_versions(keep_set)

        self._emit(
            progress_cb,
            "ready",
            f"Hawkeye actualizado a v{remote_ver}. Iniciando…",
            percent=100.0,
        )
        return UpdateOutcome(
            action="updated",
            can_launch=True,
            version=remote_ver,
            previous_version=prev_to_keep,
            min_supported_version=eff_min,
            notes=notes,
        )
