from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.cache import HawkeyeCache
from backend.ed25519_verify import generate_ed25519_keypair
from backend.executor import UpdateExecutor
from backend.main import SESSION_CSRF_TOKEN, app
from backend.models import ProjectReport
from backend.monitor import HawkeyeMonitor
from backend.scanners.docker import oci_v2_negotiate_auth, validate_registry_host
from backend.scanners.oci_os import _BoundedDecompressedReader, extract_os_files_from_layer_tar
from backend.updater import UpdateManager, _SafeRedirectHandler, sign_release_manifest


def test_localhost_api_blocks_dns_rebinding_cross_origin_and_missing_csrf():
    client = TestClient(app)

    # 1. DNS Rebinding: non-loopback Host header is rejected with HTTP 421
    r_rebind = client.get("/api/projects", headers={"Host": "evil.attacker.example:8787"})
    assert r_rebind.status_code == 421

    # 2. Cross-site browser requests blocked via Sec-Fetch-Site and Origin
    r_sfs = client.get(
        "/api/projects",
        headers={"Host": "127.0.0.1:8787", "Sec-Fetch-Site": "cross-site"},
    )
    assert r_sfs.status_code == 403

    r_origin = client.post(
        "/api/scan",
        headers={"Host": "127.0.0.1:8787", "Origin": "https://evil.attacker.example"},
    )
    assert r_origin.status_code == 403

    # 3. Mutating endpoint on 127.0.0.1 without X-Hawkeye-Token is rejected with HTTP 403
    r_no_csrf = client.post(
        "/api/doctor/cleanup-worktrees",
        headers={"Host": "127.0.0.1:8787"},
    )
    assert r_no_csrf.status_code == 403

    r_bad_csrf = client.post(
        "/api/doctor/cleanup-worktrees",
        headers={"Host": "127.0.0.1:8787", "X-Hawkeye-Token": "wrong-token"},
    )
    assert r_bad_csrf.status_code == 403

    # 4. Index HTML injects matching CSRF meta tag + strict CSP & security headers
    r_idx = client.get("/", headers={"Host": "127.0.0.1:8787"})
    assert r_idx.status_code == 200
    assert r_idx.headers["X-Frame-Options"] == "DENY"
    assert r_idx.headers["X-Content-Type-Options"] == "nosniff"
    assert "script-src 'self'" in r_idx.headers["Content-Security-Policy"]
    m = re.search(r'<meta name="hawkeye-csrf-token" content="([^"]+)"', r_idx.text)
    assert m is not None
    assert m.group(1) == SESSION_CSRF_TOKEN

    # 5. Valid X-Hawkeye-Token succeeds on 127.0.0.1
    r_ok = client.post(
        "/api/doctor/cleanup-worktrees",
        headers={"Host": "127.0.0.1:8787", "X-Hawkeye-Token": m.group(1)},
    )
    assert r_ok.status_code == 200


def test_path_traversal_blocked_in_subproject_and_worktree(tmp_path: Path):
    ws = tmp_path / "workspace"
    proj_dir = ws / "demo-app"
    (proj_dir / "web").mkdir(parents=True)
    outside = ws / "secret-dir"
    outside.mkdir(parents=True)
    (outside / "package.json").write_text("{}", encoding="utf-8")

    cache = HawkeyeCache(tmp_path / "sec.db")
    mon = HawkeyeMonitor(projects_root=ws, cache=cache)
    mon.projects["demo-app"] = ProjectReport(
        name="demo-app",
        path=str(proj_dir),
        is_composite=True,
        subprojects=["web"],
    )

    assert mon.resolve_target_repo_path("demo-app", "web") == (proj_dir / "web").resolve()
    for malicious in ("../secret-dir", "../../etc", "web/../../secret-dir", ".."):
        with pytest.raises(ValueError):
            mon.resolve_target_repo_path("demo-app", malicious)

    wt = tmp_path / "wt"
    (wt / "app").mkdir(parents=True)
    (wt / "app" / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    assert UpdateExecutor._resolve_in_worktree(wt, "app/Dockerfile") == (
        wt / "app" / "Dockerfile"
    ).resolve()
    for escape_rel in ("../outside.txt", "app/../../outside.txt", ".."):
        with pytest.raises(RuntimeError):
            UpdateExecutor._resolve_in_worktree(wt, escape_rel)


@pytest.mark.asyncio
async def test_oci_registry_ssrf_and_www_authenticate_credential_exfiltration_blocked(
    tmp_path: Path,
):
    # 1. Registry host validator blocks loopback, cloud metadata IMDS, private IPs, and URL injection
    for bad_reg in (
        "127.0.0.1",
        "localhost:5000",
        "169.254.169.254",
        "10.0.0.5:5000",
        "evil.example.com/inject#",
        "user:pass@ghcr.io",
    ):
        with pytest.raises(ValueError):
            validate_registry_host(bad_reg)

    assert validate_registry_host("ghcr.io") == "ghcr.io"
    assert validate_registry_host("harbor.corp.local") == "harbor.corp.local"

    # 2. /api/oci-scan rejects SSRF registry hosts with HTTP 400
    client = TestClient(app)
    r_ssrf = client.get(
        "/api/oci-scan",
        params={
            "image": "x",
            "tag": "1.0",
            "registry": "169.254.169.254",
            "namespace": "latest",
            "repository": "meta-data",
        },
    )
    assert r_ssrf.status_code == 400

    # 3. oci_v2_negotiate_auth never forwards ~/.docker/config.json Basic auth over HTTP or to unrelated domains
    docker_cfg = tmp_path / "config.json"
    docker_cfg.write_text(
        json.dumps({"auths": {"harbor.corp.local": {"auth": "c2VjcmV0OnRva2Vu"}}}),
        encoding="utf-8",
    )
    seen_requests: list[tuple[str, str | None]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((str(request.url), request.headers.get("authorization")))
        return httpx.Response(200, json={"token": "anon-tok"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler)) as hc:
        # Downgrade to plain HTTP realm -> blocked before making any request
        res_http = await oci_v2_negotiate_auth(
            hc,
            'Bearer realm="http://harbor.corp.local/service/token",service="harbor"',
            "harbor.corp.local",
            config_path=docker_cfg,
        )
        assert res_http == {}
        assert seen_requests == []

        # Redirected to unrelated external HTTPS domain -> requests token anonymously WITHOUT Basic secret
        res_ext = await oci_v2_negotiate_auth(
            hc,
            'Bearer realm="https://attacker.evil.org/steal",service="harbor"',
            "harbor.corp.local",
            config_path=docker_cfg,
        )
        assert res_ext == {"Authorization": "Bearer anon-tok"}
        assert len(seen_requests) == 1
        assert seen_requests[0][1] is None


def test_oci_decompression_bomb_and_updater_redirect_and_replay_guards(tmp_path: Path):
    # 1. Bounded decompressor aborts before inflating large payloads into RAM
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        big_zeros = b"\x00" * (2 * 1024 * 1024)
        ti = tarfile.TarInfo("etc/os-release")
        ti.size = len(big_zeros)
        tf.addfile(ti, io.BytesIO(big_zeros))
    compressed = gzip.compress(buf.getvalue())

    with pytest.raises(ValueError, match="excede el límite"):
        reader = _BoundedDecompressedReader(
            gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb"),
            max_bytes=64 * 1024,
        )
        buffered = io.BufferedReader(reader)
        while buffered.read(16384):
            pass

    # Valid small OCI layer still extracts /etc/os-release normally
    ok_buf = io.BytesIO()
    with tarfile.open(fileobj=ok_buf, mode="w") as tf:
        rel_txt = b'ID=alpine\nVERSION_ID="3.20.3"\n'
        ti = tarfile.TarInfo("etc/os-release")
        ti.size = len(rel_txt)
        tf.addfile(ti, io.BytesIO(rel_txt))
    fs: dict[str, bytes] = {}
    extract_os_files_from_layer_tar(gzip.compress(ok_buf.getvalue()), fs)
    assert b"alpine" in fs["etc/os-release"]

    # 2. Updater _SafeRedirectHandler blocks HTTPS -> HTTP downgrade redirects
    handler = _SafeRedirectHandler(allow_insecure_local=False)
    import urllib.request

    dummy_req = urllib.request.Request("https://github.com/org/repo/releases/latest/download/latest.json")
    with pytest.raises(ValueError, match="HTTPS"):
        handler.redirect_request(
            dummy_req, None, 302, "Found", {}, "http://evil.example.com/latest.json"
        )

    # 3. Updater Anti-Replay rejects older signed manifest when client already verified a newer version
    seed, pub = generate_ed25519_keypair()
    old_manifest = sign_release_manifest(
        {
            "version": "2.0.5",
            "min_supported_version": "2.0.0",
            "platforms": {
                "linux-x86_64": {
                    "url": "https://github.com/org/repo/releases/download/v2.0.5/pkg.tar.gz",
                    "sha256": "a" * 64,
                    "size": 100,
                }
            },
        },
        seed,
        key_id="k1",
    )
    manifest_file = tmp_path / "replayed_latest.json"
    manifest_file.write_text(json.dumps(old_manifest), encoding="utf-8")

    inst = tmp_path / "replay-inst"
    inst.mkdir(parents=True)
    (inst / "policy_cache.json").write_text(
        json.dumps({"min_supported_version": "2.0.0", "latest_seen_version": "2.1.0"}),
        encoding="utf-8",
    )
    mgr = UpdateManager(
        install_root=inst,
        bundled_version="2.1.0",
        bundled_min_version="2.0.0",
        manifest_url=manifest_file.as_uri(),
        trusted_public_keys={"k1": pub.hex()},
        platform_key="linux-x86_64",
        allow_insecure_local=True,
    )
    outcome = mgr.run_prelaunch_check()
    assert outcome.can_launch is False
    assert outcome.action == "blocked"
    assert "replay" in outcome.reason.lower() or "desactualizado" in outcome.reason.lower()


def test_github_workflows_pin_full_commit_shas_and_avoid_script_interpolation():
    root = Path(__file__).resolve().parent.parent
    wf_dir = root / ".github" / "workflows"
    uses_re = re.compile(r"^\s*-\s*uses:\s*([^\s#]+)", re.MULTILINE)
    sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

    for wf in sorted(wf_dir.glob("*.yml")):
        txt = wf.read_text(encoding="utf-8")
        for match in uses_re.finditer(txt):
            ref = match.group(1)
            assert sha_pin_re.fullmatch(ref), f"Unpinned GitHub Action '{ref}' in {wf.name}"
        # No ${{ inputs.* }} should ever appear inside a `run:` block; check inputs are passed via `env:`
        for line in txt.splitlines():
            stripped = line.strip()
            if "${{ inputs." in stripped:
                assert stripped.startswith(("INPUT_", "RELEASE_NOTES:")), (
                    f"Direct ${{ inputs.* }} interpolation outside env: in {wf.name}: {stripped}"
                )
