from __future__ import annotations

import gzip
import io
import os
import re
import sqlite3
import struct
import tarfile
import tempfile
from compression import zstd
from datetime import UTC, datetime
from typing import Any

import httpx
from pydantic import BaseModel, Field

from backend.cache import HawkeyeCache
from backend.models import VulnerabilityRef
from backend.scanners.docker import oci_v2_negotiate_auth, validate_registry_host
from backend.scanners.vulns import _osv_vuln_to_ref, _query_osv_batch

# Content-addressed OCI layer package list never changes for a given digest -> cache 30 days
OCI_PKGS_CACHE_TTL = 86400 * 30
# Vulnerability report for a digest refreshes every 6h so new CVEs surface promptly
OCI_REPORT_CACHE_TTL = 21600
MAX_LAYER_BYTES = 260 * 1024 * 1024  # 260 MB safety cap per individual compressed layer
MAX_DECOMPRESSED_LAYER_BYTES = 512 * 1024 * 1024  # 512 MB cap against gzip/zstd decompression bombs
_SAFE_OCI_PATH_SEG_RE = re.compile(r"^[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*$")
_SAFE_OCI_TAG_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$")

MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

TARGET_EXACT_PATHS = {
    "etc/os-release",
    "usr/lib/os-release",
    "lib/apk/db/installed",
    "var/lib/dpkg/status",
    "var/lib/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
}

TARGET_DIR_PREFIXES = ("var/lib/dpkg/status.d/",)

DEBIAN_CODENAME_NUM = {
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
}


class OciOsPackage(BaseModel):
    name: str
    version: str


class OciOsScanReport(BaseModel):
    image: str
    tag: str
    registry: str
    digest: str | None = None
    architecture: str = "linux/amd64"
    os_pretty: str | None = None
    os_ecosystem: str | None = None
    layers_total: int = 0
    layers_scanned: int = 0
    packages_count: int = 0
    packages: list[OciOsPackage] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityRef] = Field(default_factory=list)
    cached: bool = False
    scanned_at: str
    note: str | None = None


# ---------------------------------------------------------------------------
# Pure-Python OS Metadata & Package DB Parsers (Zero External Binaries)
# ---------------------------------------------------------------------------


def parse_os_release(text: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        info[k.strip().lower()] = v.strip().strip('"').strip("'")
    return info


def os_release_to_osv_ecosystem(info: dict[str, str]) -> str | None:
    distro = (info.get("id") or "").lower()
    ver = (info.get("version_id") or "").strip()
    codename = (info.get("version_codename") or "").lower()

    if distro == "alpine":
        m = re.match(r"^(\d+\.\d+)", ver)
        return f"Alpine:v{m.group(1)}" if m else "Alpine"

    if distro == "debian":
        if ver and ver.split(".")[0].isdigit():
            return f"Debian:{ver.split('.')[0]}"
        if codename in DEBIAN_CODENAME_NUM:
            return f"Debian:{DEBIAN_CODENAME_NUM[codename]}"
        return "Debian"

    if distro == "ubuntu":
        return f"Ubuntu:{ver}" if ver else "Ubuntu"

    if distro == "almalinux":
        major = ver.split(".")[0] if ver else ""
        return f"AlmaLinux:{major}" if major else "AlmaLinux"

    if distro == "rocky":
        major = ver.split(".")[0] if ver else ""
        return f"Rocky Linux:{major}" if major else "Rocky Linux"

    if distro in ("rhel", "redhat", "centos", "ol", "amzn"):
        return "Red Hat"

    return None


def parse_apk_installed(text: str) -> list[tuple[str, str]]:
    """Parse Alpine /lib/apk/db/installed -> list of unique (origin_or_pkg, version)."""
    pkgs: dict[tuple[str, str], None] = {}
    cur_pkg: str | None = None
    cur_origin: str | None = None
    cur_ver: str | None = None

    def _flush() -> None:
        nonlocal cur_pkg, cur_origin, cur_ver
        if cur_ver and (cur_origin or cur_pkg):
            pkgs[(cur_origin or cur_pkg or "", cur_ver)] = None
        cur_pkg = None
        cur_origin = None
        cur_ver = None

    for line in text.splitlines():
        if not line.strip():
            _flush()
            continue
        if line.startswith("P:"):
            cur_pkg = line[2:].strip()
        elif line.startswith("V:"):
            cur_ver = line[2:].strip()
        elif line.startswith("o:"):
            cur_origin = line[2:].strip()
    _flush()
    return sorted(pkgs.keys())


def parse_dpkg_status(text: str) -> list[tuple[str, str]]:
    """Parse Debian/Ubuntu/Distroless /var/lib/dpkg/status -> unique (source_pkg, version)."""
    pkgs: dict[tuple[str, str], None] = {}
    cur: dict[str, str] = {}

    def _flush() -> None:
        nonlocal cur
        status = cur.get("status", "")
        # Distroless status.d fragments may omit Status; if present it must contain 'installed'
        is_installed = ("installed" in status.split()) if status else True
        if is_installed and cur.get("version") and (cur.get("source") or cur.get("package")):
            src_raw = cur.get("source") or cur.get("package") or ""
            # Handle "openssl (3.0.11-1~deb12u2)" -> source name + optional source version
            m_src = re.match(r"^([^\s(]+)(?:\s*\(([^)]+)\))?", src_raw.strip())
            if m_src:
                name = m_src.group(1)
                ver = m_src.group(2) or cur["version"]
                pkgs[(name, ver)] = None
        cur = {}

    for line in text.splitlines():
        if not line.strip():
            _flush()
            continue
        if line[0] in (" ", "\t"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if kl in ("package", "source", "version", "status"):
                cur[kl] = v.strip()
    _flush()
    return sorted(pkgs.keys())


def _parse_rpm_header_blob(blob: bytes) -> tuple[str, str] | None:
    """Pure-Python parser for an RPM header blob stored in rpmdb.sqlite Packages table."""
    if len(blob) < 8:
        return None
    # Some RPM blobs start with the 8-byte RPM header magic \x8e\xad\xe8\x01\x00\x00\x00\x00
    offset_base = 0
    if blob[:4] == b"\x8e\xad\xe8\x01":
        offset_base = 8
        if len(blob) < 16:
            return None

    nindex, hsize = struct.unpack_from(">II", blob, offset_base)
    idx_start = offset_base + 8
    store_start = idx_start + nindex * 16
    if store_start + hsize > len(blob) or nindex > 10000:
        return None

    name: str | None = None
    version: str | None = None
    release: str | None = None
    epoch: int | None = None

    for i in range(nindex):
        tag, dtype, val_off, _count = struct.unpack_from(">IIII", blob, idx_start + i * 16)
        pos = store_start + val_off
        if tag in (1000, 1001, 1002) and dtype in (6, 8, 9):
            end = blob.find(b"\x00", pos)
            if end == -1:
                continue
            sval = blob[pos:end].decode("utf-8", errors="ignore")
            if tag == 1000:
                name = sval
            elif tag == 1001:
                version = sval
            elif tag == 1002:
                release = sval
        elif tag == 1003 and dtype == 4 and pos + 4 <= len(blob):
            epoch = struct.unpack_from(">I", blob, pos)[0]

    if not (name and version):
        return None
    full_ver = f"{version}-{release}" if release else version
    if epoch:
        full_ver = f"{epoch}:{full_ver}"
    return name, full_ver


def parse_rpmdb_sqlite(db_bytes: bytes) -> list[tuple[str, str]]:
    """Extract installed RPM packages from rpmdb.sqlite using Python stdlib sqlite3."""
    pkgs: dict[tuple[str, str], None] = {}
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tf:
            tf.write(db_bytes)
            tmp_name = tf.name
        conn = sqlite3.connect(f"file:{tmp_name}?mode=ro", uri=True)
        try:
            for (blob,) in conn.execute("SELECT blob FROM Packages"):
                if isinstance(blob, (bytes, bytearray)):
                    parsed = _parse_rpm_header_blob(bytes(blob))
                    if parsed:
                        pkgs[parsed] = None
        finally:
            conn.close()
    except Exception:
        pass
    finally:
        if tmp_name and os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return sorted(pkgs.keys())


# ---------------------------------------------------------------------------
# OCI Layer Tar Extraction with Whiteout Support
# ---------------------------------------------------------------------------


def _is_target_path(norm: str) -> bool:
    if norm in TARGET_EXACT_PATHS:
        return True
    return any(norm.startswith(pref) for pref in TARGET_DIR_PREFIXES)


class _BoundedDecompressedReader(io.RawIOBase):
    """Stream wrapper enforcing a hard upper limit on decompressed bytes (stops Gzip/Zstd bombs)."""

    def __init__(self, inner: Any, max_bytes: int = MAX_DECOMPRESSED_LAYER_BYTES) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self._total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        mv = memoryview(b)
        chunk = self._inner.read(len(mv))
        if not chunk:
            return 0
        self._total += len(chunk)
        if self._total > self._max_bytes:
            raise ValueError(
                f"Capa OCI excede el límite seguro descomprimido ({self._max_bytes} bytes)."
            )
        mv[: len(chunk)] = chunk
        return len(chunk)

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            super().close()


def _open_layer_stream(raw: bytes) -> io.BufferedReader | io.BytesIO:
    # Gzip magic: 1f 8b
    if raw[:2] == b"\x1f\x8b":
        gz = gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb")
        return io.BufferedReader(_BoundedDecompressedReader(gz))
    # Zstandard magic: 28 b5 2f fd
    if raw[:4] == b"\x28\xb5\x2f\xfd":
        zs = zstd.ZstdFile(io.BytesIO(raw), "rb")
        return io.BufferedReader(_BoundedDecompressedReader(zs))
    if len(raw) > MAX_DECOMPRESSED_LAYER_BYTES:
        raise ValueError("Capa OCI excede el límite seguro descomprimido.")
    return io.BytesIO(raw)


def extract_os_files_from_layer_tar(raw_layer: bytes, fs_state: dict[str, bytes]) -> None:
    """Apply a single OCI layer (gzip/zstd/plain tar) to fs_state, handling OCI whiteouts."""
    with _open_layer_stream(raw_layer) as tar_stream, tarfile.open(fileobj=tar_stream, mode="r|") as tf:
        for member in tf:
            norm = member.name.lstrip("./").lstrip("/")
            if not norm:
                continue

            parts = norm.rsplit("/", 1)
            parent = parts[0] if len(parts) == 2 else ""
            base = parts[-1]

            # Handle opaque directory whiteout: .wh..wh..opq
            if base == ".wh..wh..opq":
                prefix = f"{parent}/" if parent else ""
                for existing in list(fs_state.keys()):
                    if existing.startswith(prefix):
                        del fs_state[existing]
                continue

            # Handle single file whiteout: .wh.<name>
            if base.startswith(".wh."):
                victim_name = base[4:]
                victim = f"{parent}/{victim_name}" if parent else victim_name
                fs_state.pop(victim, None)
                victim_prefix = f"{victim}/"
                for existing in list(fs_state.keys()):
                    if existing.startswith(victim_prefix):
                        del fs_state[existing]
                continue

            if not member.isfile() or not _is_target_path(norm):
                continue

            # Guard against abnormally large metadata files (> 40 MB)
            if member.size > 40 * 1024 * 1024:
                continue
            extracted = tf.extractfile(member)
            if extracted is not None:
                fs_state[norm] = extracted.read()


# ---------------------------------------------------------------------------
# OCI Registry Client (Docker Hub, Quay.io, GHCR, GCR)
# ---------------------------------------------------------------------------


def pick_amd64_manifest_digest(index: dict[str, Any]) -> str | None:
    manifests = index.get("manifests") or []
    for m in manifests:
        plat = m.get("platform") or {}
        if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
            return m.get("digest")
    for m in manifests:
        plat = m.get("platform") or {}
        if plat.get("os") == "linux":
            return m.get("digest")
    if manifests:
        return manifests[0].get("digest")
    return None


def _validate_oci_path_seg(val: str, field_name: str) -> str:
    cleaned = val.strip().strip("/")
    if not cleaned or ".." in cleaned.split("/") or not _SAFE_OCI_PATH_SEG_RE.fullmatch(cleaned):
        raise ValueError(f"Parámetro OCI `{field_name}` inválido: {val!r}")
    return cleaned


def _registry_base_and_repo(registry: str, namespace: str, repository: str) -> tuple[str, str]:
    reg = validate_registry_host(registry)
    safe_repo = _validate_oci_path_seg(repository, "repository")
    safe_ns = _validate_oci_path_seg(namespace, "namespace") if namespace.strip() else ""
    if reg in ("docker.io", "registry-1.docker.io", ""):
        base = "https://registry-1.docker.io"
        repo_path = f"{safe_ns or 'library'}/{safe_repo}"
    elif reg == "quay.io":
        base = "https://quay.io"
        repo_path = f"{safe_ns}/{safe_repo}" if safe_ns else safe_repo
    elif reg == "ghcr.io":
        base = "https://ghcr.io"
        repo_path = f"{safe_ns}/{safe_repo}" if safe_ns else safe_repo
    elif reg == "gcr.io":
        base = "https://gcr.io"
        repo_path = f"{safe_ns}/{safe_repo}" if safe_ns else safe_repo
    else:
        base = f"https://{reg}"
        repo_path = f"{safe_ns}/{safe_repo}" if safe_ns else safe_repo
    return base, repo_path


async def _fetch_registry_token(
    client: httpx.AsyncClient, registry: str, repo_path: str
) -> dict[str, str]:
    reg = registry.lower()
    token_url: str | None = None
    params: dict[str, str] = {}
    if reg in ("docker.io", "registry-1.docker.io", ""):
        token_url = "https://auth.docker.io/token"
        params = {"service": "registry.docker.io", "scope": f"repository:{repo_path}:pull"}
    elif reg == "ghcr.io":
        token_url = "https://ghcr.io/token"
        params = {"service": "ghcr.io", "scope": f"repository:{repo_path}:pull"}
    elif reg == "gcr.io":
        token_url = "https://gcr.io/v2/token"
        params = {"service": "gcr.io", "scope": f"repository:{repo_path}:pull"}
    elif reg == "quay.io":
        token_url = "https://quay.io/v2/auth"
        params = {"service": "quay.io", "scope": f"repository:{repo_path}:pull"}

    if token_url:
        try:
            resp = await client.get(token_url, params=params, timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                tok = data.get("token") or data.get("access_token")
                if tok:
                    return {"Authorization": f"Bearer {tok}"}
        except Exception:
            pass
        return {}

    # Generic OCI Distribution v2 challenge probe (mcr.microsoft.com, registry.k8s.io,
    # registry.gitlab.com, public.ecr.aws, *.pkg.dev, lscr.io, private registries)
    try:
        probe = await client.get(f"https://{registry}/v2/{repo_path}/tags/list?n=1", timeout=10.0)
        if probe.status_code == 401:
            www_auth = probe.headers.get("www-authenticate") or ""
            return await oci_v2_negotiate_auth(client, www_auth, registry)
    except Exception:
        pass
    return {}


async def _resolve_manifest(
    client: httpx.AsyncClient, base: str, repo_path: str, tag: str, auth_headers: dict[str, str]
) -> tuple[str, list[dict[str, Any]]]:
    headers = {**auth_headers, "Accept": MANIFEST_ACCEPT}
    resp = await client.get(f"{base}/v2/{repo_path}/manifests/{tag}", headers=headers, timeout=15.0)
    if resp.status_code != 200:
        raise RuntimeError(f"Registry devolvió HTTP {resp.status_code} al pedir manifest de {repo_path}:{tag}.")

    data = resp.json()
    digest = resp.headers.get("docker-content-digest") or f"tag:{repo_path}:{tag}"

    # Multi-arch image index -> resolve linux/amd64 concrete manifest
    if isinstance(data.get("manifests"), list) and not data.get("layers"):
        amd_digest = pick_amd64_manifest_digest(data)
        if not amd_digest:
            raise RuntimeError("El índice OCI multi-arquitectura no contiene manifiestos válidos.")
        resp2 = await client.get(
            f"{base}/v2/{repo_path}/manifests/{amd_digest}", headers=headers, timeout=15.0
        )
        if resp2.status_code != 200:
            raise RuntimeError(f"Error HTTP {resp2.status_code} leyendo manifest {amd_digest}.")
        data = resp2.json()
        digest = resp2.headers.get("docker-content-digest") or amd_digest

    layers = data.get("layers") or []
    return digest, layers


async def scan_oci_image_os_layers(
    *,
    image: str,
    tag: str,
    registry: str,
    namespace: str,
    repository: str,
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    force_refresh: bool = False,
) -> OciOsScanReport:
    """Pure-Python OCI OS layer scanner (replaces Trivy OS scanning without external binaries)."""
    now_iso = datetime.now(UTC).isoformat()
    clean_tag = tag.strip()
    if not _SAFE_OCI_TAG_RE.fullmatch(clean_tag):
        raise ValueError(f"Tag OCI inválido: {tag!r}")
    base, repo_path = _registry_base_and_repo(registry, namespace, repository)
    auth_headers = await _fetch_registry_token(client, registry, repo_path)
    digest, layers = await _resolve_manifest(client, base, repo_path, clean_tag, auth_headers)

    report_cache_key = f"oci:osreport:v1:{digest}"
    if not force_refresh:
        cached_rep = cache.get_kv(report_cache_key)
        if cached_rep is not None:
            rep = OciOsScanReport(**cached_rep)
            rep.cached = True
            return rep

    # Check immutable package-list cache by OCI digest before downloading blobs
    pkgs_cache_key = f"oci:ospkgs:v1:{digest}"
    cached_pkgs = cache.get_kv(pkgs_cache_key)

    os_pretty: str | None = None
    os_ecosystem: str | None = None
    extracted_pkgs: list[tuple[str, str]] = []
    layers_scanned = 0
    skipped_large = 0

    if cached_pkgs is not None:
        os_pretty = cached_pkgs.get("os_pretty")
        os_ecosystem = cached_pkgs.get("os_ecosystem")
        extracted_pkgs = [(p[0], p[1]) for p in (cached_pkgs.get("packages") or [])]
        layers_scanned = int(cached_pkgs.get("layers_scanned") or len(layers))
    else:
        fs_state: dict[str, bytes] = {}
        for layer in layers:
            ldigest = layer.get("digest")
            lsize = int(layer.get("size") or 0)
            if not ldigest:
                continue
            if lsize > MAX_LAYER_BYTES:
                skipped_large += 1
                continue
            try:
                blob_resp = await client.get(
                    f"{base}/v2/{repo_path}/blobs/{ldigest}",
                    headers=auth_headers,
                    timeout=90.0,
                )
                if blob_resp.status_code != 200:
                    continue
                extract_os_files_from_layer_tar(blob_resp.content, fs_state)
                layers_scanned += 1
            except Exception:
                continue

        os_rel_bytes = fs_state.get("etc/os-release") or fs_state.get("usr/lib/os-release")
        if os_rel_bytes:
            info = parse_os_release(os_rel_bytes.decode("utf-8", errors="ignore"))
            os_pretty = info.get("pretty_name") or info.get("name") or info.get("id")
            os_ecosystem = os_release_to_osv_ecosystem(info)

        pkg_set: dict[tuple[str, str], None] = {}
        if "lib/apk/db/installed" in fs_state:
            for item in parse_apk_installed(fs_state["lib/apk/db/installed"].decode("utf-8", errors="ignore")):
                pkg_set[item] = None
        if "var/lib/dpkg/status" in fs_state:
            for item in parse_dpkg_status(fs_state["var/lib/dpkg/status"].decode("utf-8", errors="ignore")):
                pkg_set[item] = None
        for fpath, fbytes in fs_state.items():
            if fpath.startswith("var/lib/dpkg/status.d/"):
                for item in parse_dpkg_status(fbytes.decode("utf-8", errors="ignore")):
                    pkg_set[item] = None
        rpm_bytes = fs_state.get("var/lib/rpm/rpmdb.sqlite") or fs_state.get(
            "usr/lib/sysimage/rpm/rpmdb.sqlite"
        )
        if rpm_bytes:
            for item in parse_rpmdb_sqlite(rpm_bytes):
                pkg_set[item] = None

        extracted_pkgs = sorted(pkg_set.keys())
        cache.set_kv(
            pkgs_cache_key,
            {
                "os_pretty": os_pretty,
                "os_ecosystem": os_ecosystem,
                "packages": [[n, v] for n, v in extracted_pkgs],
                "layers_scanned": layers_scanned,
            },
            OCI_PKGS_CACHE_TTL,
        )

    vulns: list[VulnerabilityRef] = []
    note: str | None = None
    if skipped_large > 0:
        note = f"Se omitieron {skipped_large} capas >260 MB; las capas base del SO fueron inspeccionadas."

    if os_ecosystem and extracted_pkgs:
        osv_queries = [(os_ecosystem, name, ver) for name, ver in extracted_pkgs]
        osv_map = await _query_osv_batch(client, cache, osv_queries)
        seen_pairs: set[tuple[str, str]] = set()
        for name, ver in extracted_pkgs:
            for raw_v in osv_map.get((os_ecosystem, name, ver), []):
                ref = _osv_vuln_to_ref(
                    raw_v,
                    f"{name}@{ver} ({os_ecosystem})",
                    "docker",
                    None,
                    is_transitive=True,
                    manifest_file=f"{image}:{tag}",
                    ecosystem=os_ecosystem,
                    pkg_name=name,
                )
                pair = (ref.id, ref.affected_component)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    vulns.append(ref)

        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        vulns.sort(key=lambda v: (sev_rank.get(v.severity, 4), -(v.cvss_score or 0.0), v.id))
    elif not extracted_pkgs:
        note = "No se encontró base de paquetes OS estándar (apk/dpkg/rpmdb) — imagen scratch o estática."

    report = OciOsScanReport(
        image=image,
        tag=tag,
        registry=registry,
        digest=digest,
        os_pretty=os_pretty,
        os_ecosystem=os_ecosystem,
        layers_total=len(layers),
        layers_scanned=layers_scanned,
        packages_count=len(extracted_pkgs),
        packages=[OciOsPackage(name=n, version=v) for n, v in extracted_pkgs[:250]],
        vulnerabilities=vulns,
        cached=False,
        scanned_at=now_iso,
        note=note,
    )
    cache.set_kv(report_cache_key, report.model_dump(), OCI_REPORT_CACHE_TTL)
    return report
