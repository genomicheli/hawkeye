from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import threading
import zipfile
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from backend.ed25519_verify import (
    _L,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
)
from backend.platform_utils import (
    WIN_CREATE_NEW_PROCESS_GROUP,
    WIN_CREATE_NO_WINDOW,
    current_platform_key,
    default_worktree_base,
    docker_user_flag,
    resolve_bash_executable,
    resolve_data_dir,
    resolve_install_root,
    shell_execution_env,
    subprocess_session_kwargs,
    terminate_process_tree,
    venv_bin_dir,
    venv_is_healthy,
    venv_pip_path,
    venv_python_path,
)
from backend.updater import (
    UpdateManager,
    UpdateProgress,
    compare_versions,
    sign_release_manifest,
    verify_release_manifest,
)
from scripts import release_tool


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@pytest.fixture
def local_feed_server(tmp_path: Path):
    feed_dir = tmp_path / "feed"
    feed_dir.mkdir(parents=True, exist_ok=True)
    handler = partial(_QuietHandler, directory=str(feed_dir))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield feed_dir, f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3.0)


def _make_windows_zip(dest: Path, version: str) -> tuple[str, int]:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("HawkeyeCore.exe", f"MZ-FAKE-HAWKEYE-{version}".encode())
        zf.writestr("version.txt", version)
    raw = buf.getvalue()
    dest.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest(), len(raw)


def _make_linux_targz(dest: Path, version: str) -> tuple[str, int]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        payload = f"#!/bin/sh\necho Hawkeye {version}\n".encode()
        info = tarfile.TarInfo(name="hawkeye-core")
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    raw = buf.getvalue()
    dest.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest(), len(raw)


# ---------------------------------------------------------------------------
# 1. RFC 8032 §7.1 Official Ed25519 Test Vectors & Malleability Protection
# ---------------------------------------------------------------------------


def test_ed25519_matches_rfc8032_test_vectors():
    vectors = [
        # RFC 8032 §7.1 TEST 1 (empty message)
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        # RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        # RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for seed_hex, pub_hex, msg_hex, sig_hex in vectors:
        seed = bytes.fromhex(seed_hex)
        expected_pub = bytes.fromhex(pub_hex)
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)

        assert ed25519_public_key_from_seed(seed) == expected_pub
        assert ed25519_sign(seed, msg) == expected_sig
        assert ed25519_verify(expected_pub, msg, expected_sig) is True
        assert ed25519_verify(expected_pub, msg + b"!", expected_sig) is False

        # Malleability check: S + L (>= L) must be rejected per RFC 8032 §5.1.7
        r_part = expected_sig[:32]
        s_val = int.from_bytes(expected_sig[32:], "little") + _L
        if s_val < (1 << 256):
            non_canonical_sig = r_part + s_val.to_bytes(32, "little")
            assert ed25519_verify(expected_pub, msg, non_canonical_sig) is False


def test_semver_comparison_handles_prereleases_and_prefixes():
    assert compare_versions("2.1.0", "2.0.9") == 1
    assert compare_versions("v2.1.0", "2.1.0") == 0
    assert compare_versions("2.1.0", "2.1.0-rc.1") == 1
    assert compare_versions("2.1.0-rc.2", "2.1.0-rc.1") == 1


# ---------------------------------------------------------------------------
# 2. Blocking Pre-Launch Auto-Updater, Signature & Checksum Enforcement
# ---------------------------------------------------------------------------


def test_blocking_prelaunch_update_downloads_verifies_and_swaps_atomically(
    tmp_path: Path, local_feed_server: tuple[Path, str]
):
    feed_dir, base_url = local_feed_server
    seed, pub = generate_ed25519_keypair()
    key_id = "hawkeye-test-key-1"

    win_zip = feed_dir / "hawkeye-windows-x86_64.zip"
    lin_tar = feed_dir / "hawkeye-linux-x86_64.tar.gz"
    win_sha, win_size = _make_windows_zip(win_zip, "2.1.0")
    lin_sha, lin_size = _make_linux_targz(lin_tar, "2.1.0")

    manifest = sign_release_manifest(
        {
            "channel": "stable",
            "version": "2.1.0",
            "min_supported_version": "2.0.0",
            "published_at": "2026-12-23T12:00:00Z",
            "notes": "Soporte nativo Windows + Linux",
            "platforms": {
                "windows-x86_64": {
                    "url": f"{base_url}/hawkeye-windows-x86_64.zip",
                    "sha256": win_sha,
                    "size": win_size,
                },
                "linux-x86_64": {
                    "url": f"{base_url}/hawkeye-linux-x86_64.tar.gz",
                    "sha256": lin_sha,
                    "size": lin_size,
                },
            },
        },
        seed,
        key_id=key_id,
    )
    (feed_dir / "latest.json").write_text(json.dumps(manifest), encoding="utf-8")

    install_root = tmp_path / "install"
    # Pre-populate v1.9.0 (old) and v2.0.0 (current) plus user SQLite data outside versions/
    (install_root / "versions" / "1.9.0").mkdir(parents=True)
    (install_root / "versions" / "2.0.0").mkdir(parents=True)
    (install_root / "current.json").write_text(
        json.dumps({"version": "2.0.0", "previous_version": "1.9.0"}), encoding="utf-8"
    )
    user_db = install_root / "data" / "hawkeye.db"
    user_db.parent.mkdir(parents=True)
    user_db.write_text("SQLITE-USER-HISTORY-INTACT", encoding="utf-8")

    seen_phases: list[str] = []

    def _on_prog(p: UpdateProgress) -> None:
        seen_phases.append(p.phase)

    mgr = UpdateManager(
        install_root=install_root,
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url=f"{base_url}/latest.json",
        trusted_public_keys={key_id: pub.hex()},
        platform_key="linux-x86_64",
        allow_insecure_local=True,
    )

    outcome = mgr.run_prelaunch_check(progress_cb=_on_prog)
    assert outcome.can_launch is True
    assert outcome.action == "updated"
    assert outcome.version == "2.1.0"
    assert outcome.previous_version == "2.0.0"
    assert "checking" in seen_phases
    assert "downloading" in seen_phases
    assert "verifying" in seen_phases
    assert "installing" in seen_phases
    assert "ready" in seen_phases

    # Active version is now 2.1.0, 2.0.0 is retained for rollback, 1.9.0 was pruned, and user DB is untouched
    assert mgr.active_version() == "2.1.0"
    assert (install_root / "versions" / "2.1.0" / "hawkeye-core").is_file()
    assert (install_root / "versions" / "2.0.0").is_dir()
    assert not (install_root / "versions" / "1.9.0").exists()
    assert user_db.read_text(encoding="utf-8") == "SQLITE-USER-HISTORY-INTACT"

    # Second launch finds client already up-to-date
    second = mgr.run_prelaunch_check()
    assert second.can_launch is True
    assert second.action == "up_to_date"
    assert second.version == "2.1.0"


def test_tampered_manifest_or_checksum_blocks_launch_while_online(
    tmp_path: Path, local_feed_server: tuple[Path, str]
):
    feed_dir, base_url = local_feed_server
    seed, pub = generate_ed25519_keypair()
    key_id = "hawkeye-test-key-1"

    win_zip = feed_dir / "hawkeye-windows-x86_64.zip"
    win_sha, win_size = _make_windows_zip(win_zip, "2.1.0")

    manifest = sign_release_manifest(
        {
            "version": "2.1.0",
            "min_supported_version": "2.0.0",
            "platforms": {
                "windows-x86_64": {
                    "url": f"{base_url}/hawkeye-windows-x86_64.zip",
                    "sha256": win_sha,
                    "size": win_size,
                }
            },
        },
        seed,
        key_id=key_id,
    )

    # Case A: Attacker tampers manifest version/URL after signing
    tampered = dict(manifest)
    tampered["min_supported_version"] = "1.0.0"
    (feed_dir / "latest.json").write_text(json.dumps(tampered), encoding="utf-8")

    mgr = UpdateManager(
        install_root=tmp_path / "inst-a",
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url=f"{base_url}/latest.json",
        trusted_public_keys={key_id: pub.hex()},
        platform_key="windows-x86_64",
        allow_insecure_local=True,
    )
    out_a = mgr.run_prelaunch_check()
    assert out_a.can_launch is False
    assert out_a.action == "blocked"
    assert "Ed25519" in out_a.reason

    # Case B: Valid Ed25519 manifest signature, but binary payload on server was corrupted/replaced
    (feed_dir / "latest.json").write_text(json.dumps(manifest), encoding="utf-8")
    raw_bytes = bytearray(win_zip.read_bytes())
    raw_bytes[-1] ^= 0xFF  # flip 1 byte keeping identical file size
    win_zip.write_bytes(bytes(raw_bytes))

    mgr_b = UpdateManager(
        install_root=tmp_path / "inst-b",
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url=f"{base_url}/latest.json",
        trusted_public_keys={key_id: pub.hex()},
        platform_key="windows-x86_64",
        allow_insecure_local=True,
    )
    out_b = mgr_b.run_prelaunch_check()
    assert out_b.can_launch is False
    assert out_b.action == "blocked"
    assert "SHA-256" in out_b.reason
    assert not (tmp_path / "inst-b" / "versions" / "2.1.0").exists()


def test_zipslip_path_traversal_archive_is_blocked(
    tmp_path: Path, local_feed_server: tuple[Path, str]
):
    feed_dir, base_url = local_feed_server
    seed, pub = generate_ed25519_keypair()
    key_id = "hawkeye-test-key-1"

    evil_zip = feed_dir / "hawkeye-windows-x86_64.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")
    raw = buf.getvalue()
    evil_zip.write_bytes(raw)

    manifest = sign_release_manifest(
        {
            "version": "2.1.0",
            "min_supported_version": "2.0.0",
            "platforms": {
                "windows-x86_64": {
                    "url": f"{base_url}/hawkeye-windows-x86_64.zip",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw),
                }
            },
        },
        seed,
        key_id=key_id,
    )
    (feed_dir / "latest.json").write_text(json.dumps(manifest), encoding="utf-8")

    mgr = UpdateManager(
        install_root=tmp_path / "inst-zip",
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url=f"{base_url}/latest.json",
        trusted_public_keys={key_id: pub.hex()},
        platform_key="windows-x86_64",
        allow_insecure_local=True,
    )
    out = mgr.run_prelaunch_check()
    assert out.can_launch is False
    assert out.action == "blocked"
    assert not (tmp_path / "escaped.txt").exists()


def test_offline_policy_allows_supported_version_but_blocks_below_min_supported(tmp_path: Path):
    _, pub = generate_ed25519_keypair()
    # Closed port on loopback -> guaranteed immediate connection refused (offline simulation)
    unreachable_url = "http://127.0.0.1:9/latest.json"

    install_root = tmp_path / "offline-inst"
    mgr = UpdateManager(
        install_root=install_root,
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url=unreachable_url,
        trusted_public_keys={"k1": pub.hex()},
        manifest_timeout=0.5,
        allow_insecure_local=True,
    )
    ok_offline = mgr.run_prelaunch_check()
    assert ok_offline.can_launch is True
    assert ok_offline.action == "offline_allowed"

    # Now simulate that a previous signed online check cached `min_supported_version = 2.1.0`
    (install_root / "policy_cache.json").write_text(
        json.dumps({"min_supported_version": "2.1.0"}), encoding="utf-8"
    )
    blocked_offline = mgr.run_prelaunch_check()
    assert blocked_offline.can_launch is False
    assert blocked_offline.action == "blocked"
    assert "2.1.0" in blocked_offline.reason


def test_post_update_rollback_and_release_tool_cli(tmp_path: Path):
    # 1. Rollback honors min_supported_version
    inst = tmp_path / "rb-inst"
    (inst / "versions" / "2.0.0").mkdir(parents=True)
    (inst / "versions" / "2.1.0").mkdir(parents=True)
    (inst / "current.json").write_text(
        json.dumps({"version": "2.1.0", "previous_version": "2.0.0"}), encoding="utf-8"
    )
    mgr = UpdateManager(
        install_root=inst,
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url="",
        trusted_public_keys={},
    )
    assert mgr.rollback_to_previous() == "2.0.0"
    assert mgr.active_version() == "2.0.0"

    # 2. scripts/release_tool.py end-to-end keygen + sign-manifest + verify-manifest
    cfg_path = tmp_path / "update_config.json"
    seed, pub = generate_ed25519_keypair()
    cfg_path.write_text(
        json.dumps(
            {
                "channel": "stable",
                "github_repo": "example-org/hawkeye",
                "manifest_url": "https://github.com/example-org/hawkeye/releases/latest/download/latest.json",
                "min_supported_version": "2.0.0",
                "trusted_public_keys": {"hawkeye-release-ed25519-1": pub.hex()},
            }
        ),
        encoding="utf-8",
    )
    win_asset = tmp_path / "hawkeye-windows-x86_64.zip"
    lin_asset = tmp_path / "hawkeye-linux-x86_64.tar.gz"
    _make_windows_zip(win_asset, "2.2.0")
    _make_linux_targz(lin_asset, "2.2.0")
    out_manifest = tmp_path / "latest.json"

    rc_sign = release_tool.main(
        [
            "sign-manifest",
            "--version",
            "v2.2.0",
            "--min-supported-version",
            "2.0.0",
            "--base-download-url",
            "https://github.com/example-org/hawkeye/releases/download/v2.2.0",
            "--windows-asset",
            str(win_asset),
            "--linux-asset",
            str(lin_asset),
            "--private-key",
            seed.hex(),
            "--config",
            str(cfg_path),
            "--output",
            str(out_manifest),
        ]
    )
    assert rc_sign == 0
    assert release_tool.main(["verify-manifest", "--manifest", str(out_manifest), "--config", str(cfg_path)]) == 0
    signed_data = json.loads(out_manifest.read_text(encoding="utf-8"))
    ok, _ = verify_release_manifest(signed_data, {"hawkeye-release-ed25519-1": pub.hex()})
    assert ok is True


# ---------------------------------------------------------------------------
# 3. Windows & Linux Platform Helpers + API Endpoints
# ---------------------------------------------------------------------------


def test_cross_platform_helpers_windows_and_linux(tmp_path: Path):
    assert current_platform_key("Windows", "AMD64") == "windows-x86_64"
    assert current_platform_key("Linux", "x86_64") == "linux-x86_64"
    assert current_platform_key("Linux", "aarch64") == "linux-aarch64"

    # Install & data directories keep SQLite outside versions/ when packaged
    win_env = {"LOCALAPPDATA": str(tmp_path / "LocalAppData"), "HAWKEYE_PACKAGED": "1"}
    win_install = resolve_install_root(os_name="nt", env=win_env)
    win_data = resolve_data_dir(os_name="nt", env=win_env)
    assert win_install == (tmp_path / "LocalAppData" / "Hawkeye").resolve()
    assert win_data == (win_install / "data").resolve()

    lin_env = {"XDG_DATA_HOME": str(tmp_path / "xdg"), "HAWKEYE_PACKAGED": "1"}
    lin_install = resolve_install_root(os_name="posix", env=lin_env)
    lin_data = resolve_data_dir(os_name="posix", env=lin_env)
    assert lin_install == (tmp_path / "xdg" / "hawkeye").resolve()
    assert lin_data == (lin_install / "data").resolve()

    # Dev checkout keeps <app_root>/data
    dev_data = resolve_data_dir(os_name="posix", env={}, app_root=tmp_path / "repo", packaged=False)
    assert dev_data == (tmp_path / "repo" / "data").resolve()

    # Docker flags & MSYS2 path protection
    assert docker_user_flag("posix") == '-u "$(id -u):$(id -g)" '
    assert docker_user_flag("nt") == ""
    win_shell_env = shell_execution_env(base_env={"PATH": "C:\\Git\\bin"}, os_name="nt")
    assert win_shell_env["MSYS_NO_PATHCONV"] == "1"
    assert win_shell_env["MSYS2_ARG_CONV_EXCL"] == "*"

    # Worktree base & subprocess group management
    assert default_worktree_base("posix") == Path("/tmp/hawkeye-worktrees")
    assert default_worktree_base("nt").name == "hawkeye-worktrees"
    assert subprocess_session_kwargs("posix") == {"start_new_session": True}
    assert subprocess_session_kwargs("nt") == {
        "creationflags": WIN_CREATE_NEW_PROCESS_GROUP | WIN_CREATE_NO_WINDOW
    }

    fake_proc = MagicMock(pid=4242, returncode=None)
    with patch("backend.platform_utils.subprocess.run") as run_mock:
        terminate_process_tree(fake_proc, force=True, os_name="nt")
        run_mock.assert_called_once()
        assert run_mock.call_args.args[0] == ["taskkill", "/T", "/F", "/PID", "4242"]

    # Windows Git Bash resolution prefers Git\bin\bash.exe over System32 WSL stub
    fake_pf = tmp_path / "ProgramFiles"
    git_bash = fake_pf / "Git" / "bin" / "bash.exe"
    git_bash.parent.mkdir(parents=True)
    git_bash.write_text("MZ", encoding="utf-8")
    with patch("backend.platform_utils.shutil.which", return_value=r"C:\Windows\System32\bash.exe"):
        chosen = resolve_bash_executable(os_name="nt", env={"ProgramFiles": str(fake_pf)})
        assert chosen == str(git_bash)

    # Cross-platform .venv layout
    win_venv = tmp_path / "win-venv"
    (win_venv / "Scripts").mkdir(parents=True)
    (win_venv / "Scripts" / "python.exe").write_text("MZ", encoding="utf-8")
    (win_venv / "pyvenv.cfg").write_text(f"home = {win_venv / 'Scripts'}\n", encoding="utf-8")
    assert venv_bin_dir(win_venv, "nt") == win_venv / "Scripts"
    assert venv_python_path(win_venv, "nt") == win_venv / "Scripts" / "python.exe"
    assert venv_pip_path(win_venv, "nt") == win_venv / "Scripts" / "pip.exe"
    assert venv_is_healthy(win_venv, "nt") is True


def test_health_and_version_endpoints_and_launcher_command(tmp_path: Path):
    from backend.main import app
    from desktop.launcher import build_core_launch_command

    client = TestClient(app)
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_ver = client.get("/api/version")
    assert r_ver.status_code == 200
    vdata = r_ver.json()
    assert "version" in vdata
    assert "min_supported_version" in vdata
    assert "platform" in vdata

    inst = tmp_path / "launcher-inst"
    vdir = inst / "versions" / "2.0.0"
    vdir.mkdir(parents=True)
    core_file = vdir / ("HawkeyeCore.exe" if os.name == "nt" else "hawkeye-core")
    core_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    mgr = UpdateManager(
        install_root=inst,
        bundled_version="2.0.0",
        bundled_min_version="2.0.0",
        manifest_url="",
        trusted_public_keys={},
    )
    cmd, env = build_core_launch_command(mgr)
    assert cmd == [str(core_file)]
    assert env["HAWKEYE_PACKAGED"] == "1"
    assert Path(env["HAWKEYE_DATA_DIR"]) == (inst / "data").resolve()
