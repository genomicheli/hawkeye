#!/usr/bin/env python3
"""Hawkeye release key management and Ed25519 manifest signing CLI.

Commands:
  python3 scripts/release_tool.py keygen [--key-id hawkeye-release-ed25519-1] [--write-config]
  python3 scripts/release_tool.py sign-manifest \
      --version 2.1.0 \
      --min-supported-version 2.0.0 \
      --base-download-url https://github.com/<org>/<repo>/releases/download/v2.1.0 \
      --windows-asset dist/hawkeye-windows-x86_64.zip \
      --linux-asset dist/hawkeye-linux-x86_64.tar.gz \
      --output dist/latest.json
  python3 scripts/release_tool.py verify-manifest --manifest dist/latest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.ed25519_verify import (  # noqa: E402
    decode_binary_token,
    ed25519_public_key_from_seed,
    generate_ed25519_keypair,
)
from backend.updater import (  # noqa: E402
    parse_semver_key,
    sign_release_manifest,
    verify_release_manifest,
)
from backend.version import DEFAULT_UPDATE_KEY_ID, load_embedded_update_config  # noqa: E402

DEFAULT_CONFIG_PATH = ROOT / "packaging" / "update_config.json"


def _sha256_and_size(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def _cmd_keygen(args: argparse.Namespace) -> int:
    seed, pub = generate_ed25519_keypair()
    seed_hex = seed.hex()
    pub_hex = pub.hex()
    key_id = args.key_id.strip()

    if args.write_config:
        cfg_path = Path(args.config)
        data = {}
        if cfg_path.is_file():
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
        keys = data.get("trusted_public_keys")
        if not isinstance(keys, dict):
            keys = {}
        keys[key_id] = pub_hex
        data["trusted_public_keys"] = keys
        if args.github_repo:
            data["github_repo"] = args.github_repo.strip()
            data["manifest_url"] = (
                f"https://github.com/{args.github_repo.strip()}/releases/latest/download/latest.json"
            )
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[ok] Clave pública registrada en {cfg_path}", file=sys.stderr)

    print("=== Clave generada (Ed25519 / RFC 8032) ===")
    print(f"Key ID:                         {key_id}")
    print(f"Public Key (embebida en app):   {pub_hex}")
    print(f"Private Key (GitHub Secret):    {seed_hex}")
    print("")
    print(
        "Guardá `Private Key` como secret `HAWKEYE_SIGNING_PRIVATE_KEY` en GitHub Actions y NUNCA la commitees."
    )
    return 0


def _cmd_sign_manifest(args: argparse.Namespace) -> int:
    raw_priv = (args.private_key or os.environ.get("HAWKEYE_SIGNING_PRIVATE_KEY") or "").strip()
    if not raw_priv:
        print(
            "Error: falta clave privada Ed25519 (--private-key o env HAWKEYE_SIGNING_PRIVATE_KEY).",
            file=sys.stderr,
        )
        return 2

    seed = decode_binary_token(raw_priv, 32)
    derived_pub_hex = ed25519_public_key_from_seed(seed).hex()

    version = args.version.strip().lstrip("v")
    min_ver = args.min_supported_version.strip().lstrip("v")
    parse_semver_key(version)
    parse_semver_key(min_ver)

    base_url = args.base_download_url.rstrip("/")
    platforms: dict[str, dict[str, object]] = {}

    asset_specs = [
        ("windows-x86_64", args.windows_asset),
        ("linux-x86_64", args.linux_asset),
    ]
    for plat_key, raw_path in asset_specs:
        if not raw_path:
            continue
        p = Path(raw_path)
        if not p.is_file():
            print(f"Error: no existe el artefacto para {plat_key}: {p}", file=sys.stderr)
            return 2
        sha, size = _sha256_and_size(p)
        platforms[plat_key] = {
            "url": f"{base_url}/{p.name}",
            "sha256": sha,
            "size": size,
        }

    if not platforms:
        print("Error: debés indicar al menos un artefacto (--windows-asset y/o --linux-asset).", file=sys.stderr)
        return 2

    unsigned_manifest = {
        "channel": args.channel,
        "version": version,
        "min_supported_version": min_ver,
        "published_at": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "notes": (args.notes or "").strip(),
        "platforms": platforms,
    }
    signed = sign_release_manifest(unsigned_manifest, seed, key_id=args.key_id)

    # Self-verify against embedded packaging/update_config.json (or derived public key if bootstrapping)
    cfg = load_embedded_update_config(Path(args.config))
    trusted = dict(cfg.get("trusted_public_keys") or {})
    if args.key_id in trusted and trusted[args.key_id].lower() != derived_pub_hex.lower():
        print(
            f"Error: la clave privada provista NO corresponde a la clave pública `{args.key_id}` en {args.config}.",
            file=sys.stderr,
        )
        return 2
    trusted.setdefault(args.key_id, derived_pub_hex)
    ok, msg = verify_release_manifest(signed, trusted)
    if not ok:
        print(f"Error de auto-verificación: {msg}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(signed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[ok] Manifiesto firmado y verificado en {out_path} ({len(platforms)} plataformas, key_id={args.key_id})")
    return 0


def _cmd_verify_manifest(args: argparse.Namespace) -> int:
    cfg = load_embedded_update_config(Path(args.config))
    trusted = dict(cfg.get("trusted_public_keys") or {})
    if args.public_key:
        trusted[args.key_id] = args.public_key.strip()
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    ok, msg = verify_release_manifest(manifest, trusted)
    if not ok:
        print(f"[FAIL] {msg}", file=sys.stderr)
        return 1
    print(
        f"[OK] Firma Ed25519 válida · version={manifest['version']} · "
        f"min_supported={manifest['min_supported_version']} · plataformas={list(manifest['platforms'])}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Herramienta de firma y gobierno de releases de Hawkeye.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generar par de claves Ed25519 para firmar releases.")
    p_kg.add_argument("--key-id", default=DEFAULT_UPDATE_KEY_ID)
    p_kg.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_kg.add_argument("--github-repo", default="", help="Ej: mi-org/hawkeye")
    p_kg.add_argument("--write-config", action="store_true", help="Guardar clave pública en update_config.json")
    p_kg.set_defaults(func=_cmd_keygen)

    p_sign = sub.add_parser("sign-manifest", help="Generar y firmar latest.json con SHA-256 + Ed25519.")
    p_sign.add_argument("--version", required=True)
    p_sign.add_argument("--min-supported-version", required=True)
    p_sign.add_argument("--base-download-url", required=True)
    p_sign.add_argument("--windows-asset", default="")
    p_sign.add_argument("--linux-asset", default="")
    p_sign.add_argument("--notes", default="")
    p_sign.add_argument("--channel", default="stable")
    p_sign.add_argument("--key-id", default=DEFAULT_UPDATE_KEY_ID)
    p_sign.add_argument("--private-key", default="", help="Hex/Base64 de 32 bytes (o env HAWKEYE_SIGNING_PRIVATE_KEY)")
    p_sign.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_sign.add_argument("--output", required=True)
    p_sign.set_defaults(func=_cmd_sign_manifest)

    p_ver = sub.add_parser("verify-manifest", help="Verificar firma Ed25519 de un latest.json.")
    p_ver.add_argument("--manifest", required=True)
    p_ver.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_ver.add_argument("--key-id", default=DEFAULT_UPDATE_KEY_ID)
    p_ver.add_argument("--public-key", default="")
    p_ver.set_defaults(func=_cmd_verify_manifest)

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
