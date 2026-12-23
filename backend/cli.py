from __future__ import annotations

import argparse
import sys
from pathlib import Path

from backend.cache import DB_PATH, HawkeyeCache
from backend.contract import export_json_schema, resolve_repo_contract
from backend.scaffolder import scaffold_hawkeye_yaml
from backend.scanners.discovery import PROJECTS_ROOT, discover_projects


def _collect_all_repo_paths(root: Path) -> list[Path]:
    paths: list[Path] = []
    # Include hawkeye itself if present
    hawkeye_dir = root / "hawkeye"
    if (hawkeye_dir / ".hawkeye.yml").exists():
        paths.append(hawkeye_dir)
    for proj in discover_projects(root):
        if proj.is_composite and proj.subprojects:
            for sp in proj.subprojects:
                paths.append(proj.path / sp)
        else:
            paths.append(proj.path)
    return paths


def cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.path).expanduser().resolve()
    if not target.is_dir():
        print(f"ERROR: directorio no encontrado: {target}", file=sys.stderr)
        return 2

    cfg_path = target / ".hawkeye.yml"
    if cfg_path.exists() and not args.force and not args.stdout:
        print(
            f"ERROR: {cfg_path} ya existe. Usá --stdout para previsualizar o --force para sobreescribir.",
            file=sys.stderr,
        )
        return 1

    hist_jobs = None
    extra_pins = None
    if DB_PATH.is_file():
        try:
            cache = HawkeyeCache(DB_PATH)
            target_str = str(target)
            hist_jobs = [j for j in cache.load_all_jobs() if j.get("repo_path") == target_str]
            proj_name = args.name or target.name
            sql_pins = cache.list_pins(project=proj_name)
            if sql_pins:
                extra_pins = [
                    {"kind": p["kind"], "component": p["component"], "reason": p["reason"]}
                    for p in sql_pins
                ]
        except Exception:
            pass

    yaml_text = scaffold_hawkeye_yaml(
        target,
        display_name=args.name,
        extra_pins=extra_pins,
        historical_jobs=hist_jobs,
    )
    if args.stdout:
        print(yaml_text, end="")
        return 0

    cfg_path.write_text(yaml_text, encoding="utf-8")
    print(f"OK: generado {cfg_path} (validado contra esquema Hawkeye v2).")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    if args.all:
        targets = _collect_all_repo_paths(Path(args.root).expanduser().resolve())
    elif args.paths:
        targets = [Path(p).expanduser().resolve() for p in args.paths]
    else:
        targets = [Path.cwd().resolve()]

    failed = 0
    for rpath in targets:
        cfg = rpath / ".hawkeye.yml"
        if not cfg.exists():
            print(f"WARN  {rpath.name:26s} | sin .hawkeye.yml (usa auto-detección)")
            if args.strict:
                failed += 1
            continue
        c = resolve_repo_contract(rpath)
        if c.source != ".hawkeye.yml" or c.validation_errors:
            failed += 1
            print(f"FAIL  {rpath.name:26s} | errores:")
            for err in c.validation_errors:
                print(f"      - {err}")
        else:
            tgt = c.deploy.target or "-"
            print(
                f"OK    {c.repo_name:26s} | v{c.schema_version} | target={tgt:14s} | "
                f"groups={len(c.groups)} migs={len(c.migrations)} comps={len(c.components)}"
            )

    if failed:
        print(f"\nValidación fallida: {failed} repositorio(s) con errores.", file=sys.stderr)
        return 1
    print(f"\nValidación exitosa: {len(targets)} repositorio(s) verificados.")
    return 0


def cmd_schema(args: argparse.Namespace) -> int:
    out = Path(args.out).expanduser().resolve()
    export_json_schema(out)
    print(f"OK: JSON Schema exportado en {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hawkeye-cli",
        description="CLI de Hawkeye para generar y validar contratos .hawkeye.yml (v2).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Genera un .hawkeye.yml v2 base inspeccionando el repo.")
    p_init.add_argument("path", nargs="?", default=".", help="Ruta del repositorio (default: .)")
    p_init.add_argument("--name", default=None, help="Nombre explícito del proyecto")
    p_init.add_argument("--force", action="store_true", help="Sobreescribir si ya existe .hawkeye.yml")
    p_init.add_argument("--stdout", action="store_true", help="Imprimir YAML por stdout sin escribir archivo")
    p_init.set_defaults(func=cmd_init)

    p_val = sub.add_parser("validate", help="Valida uno o varios contratos .hawkeye.yml.")
    p_val.add_argument("paths", nargs="*", help="Rutas de repos a validar")
    p_val.add_argument("--all", action="store_true", help="Validar todos los repos bajo ~/Projects")
    p_val.add_argument("--root", default=str(PROJECTS_ROOT), help="Carpeta raíz para --all")
    p_val.add_argument("--strict", action="store_true", help="Fallar si algún repo no tiene .hawkeye.yml")
    p_val.set_defaults(func=cmd_validate)

    p_sch = sub.add_parser("schema", help="Exporta docs/hawkeye.schema.json desde los modelos Pydantic.")
    p_sch.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent.parent / "docs" / "hawkeye.schema.json"),
        help="Ruta de salida del JSON Schema",
    )
    p_sch.set_defaults(func=cmd_schema)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
