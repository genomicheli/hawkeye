from __future__ import annotations

import gzip
import io
import sqlite3
import struct
import tarfile
from pathlib import Path

from backend.scanners.oci_os import (
    extract_os_files_from_layer_tar,
    os_release_to_osv_ecosystem,
    parse_apk_installed,
    parse_dpkg_status,
    parse_os_release,
    parse_rpmdb_sqlite,
    pick_amd64_manifest_digest,
)


def _make_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for name, content in files.items():
                ti = tarfile.TarInfo(name=name)
                ti.size = len(content)
                tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def _make_synthetic_rpmdb_sqlite(tmp_path: Path, name: str, version: str, release: str) -> bytes:
    """Build a minimal valid RPM header binary blob inside rpmdb.sqlite (Packages table)."""
    # Build 3 RPM header index entries: NAME(1000), VERSION(1001), RELEASE(1002)
    # RPM_STRING_TYPE = 6
    s_name = name.encode() + b"\x00"
    s_ver = version.encode() + b"\x00"
    s_rel = release.encode() + b"\x00"
    store = s_name + s_ver + s_rel

    entries = [
        (1000, 6, 0, 1),
        (1001, 6, len(s_name), 1),
        (1002, 6, len(s_name) + len(s_ver), 1),
    ]
    # Header intro (without magic, as stored inside rpmdb.sqlite Packages.blob):
    # nindex (uint32 BE), hsize (uint32 BE)
    blob = struct.pack(">II", len(entries), len(store))
    for tag, dtype, offset, count in entries:
        blob += struct.pack(">IIII", tag, dtype, offset, count)
    blob += store

    db_file = tmp_path / "rpmdb.sqlite"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
    conn.execute("INSERT INTO Packages (hnum, blob) VALUES (1, ?)", (blob,))
    conn.commit()
    conn.close()
    return db_file.read_bytes()


def test_parse_os_release_and_osv_ecosystem_mapping():
    alpine = parse_os_release('ID=alpine\nVERSION_ID=3.21.3\nPRETTY_NAME="Alpine Linux v3.21"\n')
    assert alpine["id"] == "alpine"
    assert os_release_to_osv_ecosystem(alpine) == "Alpine:v3.21"

    debian = parse_os_release(
        'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
    )
    assert os_release_to_osv_ecosystem(debian) == "Debian:12"

    trixie = parse_os_release(
        'ID=debian\nVERSION_CODENAME=trixie\nPRETTY_NAME="Debian GNU/Linux trixie/sid"\n'
    )
    assert os_release_to_osv_ecosystem(trixie) == "Debian:13"

    ubuntu = parse_os_release('ID=ubuntu\nVERSION_ID="24.04"\n')
    assert os_release_to_osv_ecosystem(ubuntu) == "Ubuntu:24.04"


def test_parse_apk_installed_uses_origin_source_package_and_deduplicates():
    raw = (
        "P:libssl3\n"
        "V:3.3.2-r4\n"
        "o:openssl\n"
        "\n"
        "P:libcrypto3\n"
        "V:3.3.2-r4\n"
        "o:openssl\n"
        "\n"
        "P:busybox\n"
        "V:1.37.0-r8\n"
        "o:busybox\n"
    )
    pkgs = parse_apk_installed(raw)
    assert ("openssl", "3.3.2-r4") in pkgs
    assert ("busybox", "1.37.0-r8") in pkgs
    # Both libssl3 and libcrypto3 share origin openssl@3.3.2-r4 -> deduplicated to 1 entry
    assert len(pkgs) == 2


def test_parse_dpkg_status_extracts_source_package_and_skips_deinstalled():
    raw = (
        "Package: libssl3\n"
        "Status: install ok installed\n"
        "Source: openssl (3.0.11-1~deb12u2)\n"
        "Version: 3.0.11-1~deb12u2\n"
        "\n"
        "Package: zlib1g\n"
        "Status: install ok installed\n"
        "Source: zlib\n"
        "Version: 1:1.2.13.dfsg-1\n"
        "\n"
        "Package: removed-pkg\n"
        "Status: deinstall ok config-files\n"
        "Version: 1.0-1\n"
    )
    pkgs = parse_dpkg_status(raw)
    assert ("openssl", "3.0.11-1~deb12u2") in pkgs
    assert ("zlib", "1:1.2.13.dfsg-1") in pkgs
    assert all(name != "removed-pkg" for name, _ in pkgs)


def test_parse_rpmdb_sqlite_extracts_packages_in_pure_python(tmp_path: Path):
    blob = _make_synthetic_rpmdb_sqlite(tmp_path, "openssl-libs", "3.0.8", "1.amzn2023.0.13")
    pkgs = parse_rpmdb_sqlite(blob)
    assert ("openssl-libs", "3.0.8-1.amzn2023.0.13") in pkgs


def test_layer_extraction_respects_oci_whiteouts():
    layer0 = _make_tar_gz(
        {
            "etc/os-release": b'ID=debian\nVERSION_ID="12"\n',
            "var/lib/dpkg/status.d/pkg-a": b"Package: pkg-a\nStatus: install ok installed\nVersion: 1.0\n",
            "var/lib/dpkg/status.d/pkg-b": b"Package: pkg-b\nStatus: install ok installed\nVersion: 2.0\n",
        }
    )
    # Layer 1 removes pkg-a via OCI whiteout .wh.pkg-a and updates pkg-b
    layer1 = _make_tar_gz(
        {
            "var/lib/dpkg/status.d/.wh.pkg-a": b"",
            "var/lib/dpkg/status.d/pkg-b": b"Package: pkg-b\nStatus: install ok installed\nVersion: 2.1\n",
        }
    )
    fs: dict[str, bytes] = {}
    extract_os_files_from_layer_tar(layer0, fs)
    extract_os_files_from_layer_tar(layer1, fs)

    assert "var/lib/dpkg/status.d/pkg-a" not in fs
    assert b"Version: 2.1" in fs["var/lib/dpkg/status.d/pkg-b"]
    assert b"ID=debian" in fs["etc/os-release"]


def test_pick_amd64_manifest_digest_from_multiarch_index():
    index = {
        "manifests": [
            {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
        ]
    }
    assert pick_amd64_manifest_digest(index) == "sha256:amd"
