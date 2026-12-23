from __future__ import annotations

import json
import re
import shutil
from datetime import date
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.platform_utils import docker_user_flag
from backend.settings import default_schema_ref

# ---------------------------------------------------------------------------
# .hawkeye.yml v2 Structured Schema Models
# ---------------------------------------------------------------------------


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_major: bool | list[str] = True
    lts_only: list[str] = Field(default_factory=list)
    cooldown_days: int = Field(default=0, ge=0)
    batch: Literal["safe_only", "patch_only", "by_ecosystem", "disabled"] = "safe_only"
    ignore_paths: list[str] = Field(default_factory=list)


class SeedFileRule(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    from_path: str = Field(alias="from")
    to_path: str = Field(alias="to")


class VerifyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seed_files: list[SeedFileRule] = Field(default_factory=list)
    fast: str | None = None
    unit: str | None = None
    docker_update: str | None = None
    build_dockerfiles: Literal["auto", "always", "never"] = "auto"
    relock_command: str | None = None
    python_dir: str | None = None
    node_dirs: list[str] = Field(default_factory=list)
    idle_timeout: int = Field(default=600, ge=30)
    heavy: bool = False
    skip: bool = False


class ComponentGroup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    components: list[str] = Field(min_length=2)
    atomic: bool = True
    notes: str = ""


class ConfigOverrideRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local: str
    upstream: str


class ComponentPin(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str | None = None
    reason: str = "Fijado en .hawkeye.yml"
    expires: str | None = None  # YYYY-MM-DD


class ComponentRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    extra_test: str | None = None
    ports_required: list[int] = Field(default_factory=list)
    config_overrides: list[ConfigOverrideRef] = Field(default_factory=list)
    digest: Literal["auto", "preserve", "off"] = "auto"
    upstream_github: str | None = None
    eol_product: str | None = None
    pin: ComponentPin | None = None
    notes: str = ""


class MigrationRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component: str
    trigger: Literal["major", "minor", "any"] = "major"
    strategy: Literal["pg_dumpall_restore", "volume_upgrade_smoke"] | None = None
    extensions: list[str] = Field(default_factory=list)
    test: str | None = None  # supports {from}, {to}, {image}, {service}
    rollback_test: str | None = None
    runbook: str | None = None
    requires_downtime: bool = True
    notes: str = ""


class IgnoredCveRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    component: str | None = None
    reason: str
    expires: str | None = None  # YYYY-MM-DD


class SecurityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    oci_scan: bool = False
    block_on: Literal["none", "critical", "high"] = "none"
    ignore_cves: list[IgnoredCveRule] = Field(default_factory=list)


class DownstreamRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo: str
    file: str
    var: str | None = None


class ReleaseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tag_prefix: str = "v"
    workflow: str = "release.yml"
    bump_files: list[str] = Field(default_factory=list)
    downstream: list[DownstreamRef] = Field(default_factory=list)
    notes: str = ""


class PostDeployCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    expect_status: int = 200
    description: str = ""


class DeployConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str | None = None
    method: Literal["ssh_compose", "ssh_docker_load", "github_release", "manual", "none"] = "manual"
    remote_dir: str | None = None
    sync: Literal["git_pull", "rsync", "none"] = "git_pull"
    sync_paths: list[str] = Field(default_factory=list)
    compose_files: list[str] = Field(default_factory=list)
    build: Literal["auto", "always", "never"] = "auto"
    env_file: str | None = None
    env_files: list[str] = Field(default_factory=list)
    compose_profiles: list[str] = Field(default_factory=list)
    image: str | None = None
    strip_tag_prefix: bool = False
    env_image_var: str | None = None
    platform: str = "linux/amd64"
    pre_backup: str | None = None
    pre_command: str | None = None
    post_command: str | None = None
    command: str | None = None
    wait_workflow: str | None = None
    block_on_migration: bool = True
    min_free_gb: int = Field(default=2, ge=0)
    post_checks: list[PostDeployCheck] = Field(default_factory=list)
    notes: str = ""


class HawkeyeYamlV2(BaseModel):
    """Strict schema for .hawkeye.yml version 2 (single source of truth per repository)."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[2] = 2
    name: str | None = None
    role: str = ""
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    verify: VerifyConfig = Field(default_factory=VerifyConfig)
    groups: list[ComponentGroup] = Field(default_factory=list)
    components: dict[str, ComponentRule] = Field(default_factory=dict)
    migrations: list[MigrationRule] = Field(default_factory=list)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    release: ReleaseConfig = Field(default_factory=ReleaseConfig)
    deploy: DeployConfig = Field(default_factory=DeployConfig)
    pinned: list[dict[str, str]] = Field(default_factory=list)
    notes: str = ""


class RepoContract(BaseModel):
    repo_name: str
    repo_path: str
    source: str  # ".hawkeye.yml" | "auto"
    schema_version: int = 1
    validation_errors: list[str] = Field(default_factory=list)
    has_git: bool = False
    skip_tests: bool = False
    heavy: bool = False
    test_command: str | None = None
    docker_update_test_command: str | None = None  # supports {service} and {tag}
    python_test_dir: str | None = None
    node_test_dirs: list[str] = Field(default_factory=list)
    pinned: list[dict[str, str]] = Field(default_factory=list)
    migrations: list[MigrationRule] = Field(default_factory=list)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    verify: VerifyConfig = Field(default_factory=VerifyConfig)
    groups: list[ComponentGroup] = Field(default_factory=list)
    components: dict[str, ComponentRule] = Field(default_factory=dict)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    release: ReleaseConfig = Field(default_factory=ReleaseConfig)
    deploy: DeployConfig = Field(default_factory=DeployConfig)
    role: str = ""
    notes: str = ""


def is_iso_date_expired(expires: str | None, today: date | None = None) -> bool:
    if not expires:
        return False
    try:
        exp = date.fromisoformat(str(expires).strip()[:10])
    except ValueError:
        return False
    return exp < (today or date.today())


def iso_date_days_left(expires: str | None, today: date | None = None) -> int | None:
    if not expires:
        return None
    try:
        exp = date.fromisoformat(str(expires).strip()[:10])
    except ValueError:
        return None
    return (exp - (today or date.today())).days


def _extract_leading_yaml_comments(text: str) -> str:
    header_lines: list[str] = []
    for ln in text.splitlines():
        if ln.startswith("#") or not ln.strip():
            header_lines.append(ln)
        else:
            break
    return ("\n".join(header_lines).rstrip() + "\n") if header_lines else ""


def upsert_vex_rule_in_yaml(
    repo_path: Path,
    rule: IgnoredCveRule,
    *,
    scaffold_yaml: str | None = None,
) -> Path:
    """Safely add or update a VEX security.ignore_cves rule in `.hawkeye.yml` preserving all other sections."""
    cfg_file = repo_path / ".hawkeye.yml"
    if cfg_file.exists():
        raw_text = cfg_file.read_text(encoding="utf-8", errors="ignore")
    elif scaffold_yaml:
        raw_text = scaffold_yaml
    else:
        raw_text = render_hawkeye_yaml(resolve_repo_contract(repo_path, repo_path.name))

    header = _extract_leading_yaml_comments(raw_text)
    data = yaml.safe_load(raw_text) or {}
    if not isinstance(data, dict):
        raise ValueError("El archivo .hawkeye.yml existente no es un documento YAML válido.")
    if data.get("version") != 2:
        data["version"] = 2

    sec = data.get("security")
    if not isinstance(sec, dict):
        sec = {}
    existing = sec.get("ignore_cves")
    rules_list: list[dict[str, Any]] = [
        dict(r) for r in existing if isinstance(r, dict)
    ] if isinstance(existing, list) else []

    norm_id = rule.id.strip().upper()
    norm_comp = canonical_component_name(rule.component) if rule.component else None
    new_entry = rule.model_dump(exclude_none=True)
    new_entry["id"] = norm_id

    replaced = False
    for idx, r in enumerate(rules_list):
        r_id = str(r.get("id") or "").strip().upper()
        r_comp = canonical_component_name(str(r.get("component"))) if r.get("component") else None
        if r_id == norm_id and r_comp == norm_comp:
            rules_list[idx] = new_entry
            replaced = True
            break
    if not replaced:
        rules_list.append(new_entry)

    sec["ignore_cves"] = rules_list
    data["security"] = sec

    # Validate full contract against v2 schema before writing to disk
    HawkeyeYamlV2.model_validate(data)
    dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    cfg_file.write_text(f"{header}{dumped}", encoding="utf-8")
    return cfg_file


def remove_vex_rule_from_yaml(
    repo_path: Path,
    cve_id: str,
    component: str | None = None,
) -> bool:
    """Remove a matching VEX rule from `.hawkeye.yml` preserving all other sections."""
    cfg_file = repo_path / ".hawkeye.yml"
    if not cfg_file.exists():
        return False
    raw_text = cfg_file.read_text(encoding="utf-8", errors="ignore")
    header = _extract_leading_yaml_comments(raw_text)
    data = yaml.safe_load(raw_text) or {}
    if not isinstance(data, dict):
        return False
    sec = data.get("security")
    if not isinstance(sec, dict) or not isinstance(sec.get("ignore_cves"), list):
        return False

    norm_id = cve_id.strip().upper()
    norm_comp = canonical_component_name(component) if component else None
    before = list(sec["ignore_cves"])
    kept: list[Any] = []
    for r in before:
        if not isinstance(r, dict):
            kept.append(r)
            continue
        r_id = str(r.get("id") or "").strip().upper()
        r_comp = canonical_component_name(str(r.get("component"))) if r.get("component") else None
        if r_id == norm_id and (norm_comp is None or r_comp == norm_comp):
            continue
        kept.append(r)

    if len(kept) == len(before):
        return False

    if kept:
        sec["ignore_cves"] = kept
    else:
        sec.pop("ignore_cves", None)
    if sec:
        data["security"] = sec
    else:
        data.pop("security", None)

    HawkeyeYamlV2.model_validate(data)
    dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    cfg_file.write_text(f"{header}{dumped}", encoding="utf-8")
    return True


def canonical_component_name(name: str) -> str:
    return name.strip().lower().removeprefix("docker.io/").removeprefix("library/")


def export_json_schema(output_path: Path | None = None) -> dict[str, Any]:
    """Generate JSON Schema for .hawkeye.yml v2 directly from Pydantic models."""
    schema = HawkeyeYamlV2.model_json_schema(by_alias=True)
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "Hawkeye Repository Contract (.hawkeye.yml v2)"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return schema


def _makefile_targets(makefile: Path) -> set[str]:
    if not makefile.exists():
        return set()
    targets: set[str] = set()
    try:
        for line in makefile.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"^([a-zA-Z0-9_.-]+):", line)
            if m and not m.group(1).startswith("."):
                targets.add(m.group(1))
    except Exception:
        pass
    return targets


def _detect_node_dirs(repo_path: Path) -> list[str]:
    found: list[str] = []
    candidates = [repo_path, repo_path / "api", repo_path / "web", repo_path / "portal"]
    for d in candidates:
        pj = d / "package.json"
        if pj.exists():
            try:
                text = pj.read_text(encoding="utf-8", errors="ignore")
                if '"test"' in text:
                    rel = "." if d == repo_path else str(d.relative_to(repo_path))
                    found.append(rel)
            except Exception:
                pass
    return found


def _combined_verify_cmd(v: VerifyConfig) -> str | None:
    parts = [p.strip() for p in (v.fast, v.unit) if p and p.strip()]
    if not parts:
        return None
    return " && ".join(parts)


def _contract_from_v2(
    raw: dict[str, Any], repo_path: Path, name: str, has_git: bool
) -> RepoContract:
    spec = HawkeyeYamlV2.model_validate(raw)

    # Merge explicit top-level pinned list + per-component pins (ignoring expired pins? keep with warning note)
    merged_pins: list[dict[str, str]] = [
        {
            "kind": str(p.get("kind", "dep")),
            "component": str(p.get("component", "")),
            "reason": str(p.get("reason", "Fijado en .hawkeye.yml")),
        }
        for p in spec.pinned
        if isinstance(p, dict) and p.get("component")
    ]
    validation_warnings: list[str] = []
    for comp_name, rule in spec.components.items():
        if rule.pin is None:
            continue
        if is_iso_date_expired(rule.pin.expires):
            validation_warnings.append(
                f"Pin vencido para '{comp_name}' (expiró {rule.pin.expires}): vuelve a evaluarse."
            )
            continue
        kind = "docker" if ("/" in comp_name or comp_name in {"nginx", "node", "python", "postgres", "redis", "rabbitmq", "debian", "amazoncorretto", "eclipse-temurin"}) else "dep"
        reason = rule.pin.reason
        if rule.pin.expires:
            reason = f"{reason} (vence {rule.pin.expires})"
        merged_pins.append({"kind": kind, "component": comp_name, "reason": reason})

    for cve_rule in spec.security.ignore_cves:
        if is_iso_date_expired(cve_rule.expires):
            validation_warnings.append(
                f"Supresión CVE vencida para '{cve_rule.id}' (expiró {cve_rule.expires})."
            )

    test_cmd = _combined_verify_cmd(spec.verify)
    return RepoContract(
        repo_name=spec.name or name,
        repo_path=str(repo_path),
        source=".hawkeye.yml",
        schema_version=2,
        validation_errors=validation_warnings,
        has_git=has_git,
        skip_tests=spec.verify.skip,
        heavy=spec.verify.heavy,
        test_command=test_cmd,
        docker_update_test_command=spec.verify.docker_update,
        python_test_dir=spec.verify.python_dir,
        node_test_dirs=list(spec.verify.node_dirs),
        pinned=merged_pins,
        migrations=list(spec.migrations),
        policy=spec.policy,
        verify=spec.verify,
        groups=list(spec.groups),
        components=dict(spec.components),
        security=spec.security,
        release=spec.release,
        deploy=spec.deploy,
        role=spec.role,
        notes=spec.notes or spec.role or "Contrato explícito v2 cargado desde .hawkeye.yml",
    )


def resolve_repo_contract(
    repo_path: Path,
    display_name: str | None = None,
    *,
    ignore_existing_yaml: bool = False,
) -> RepoContract:
    """Resolve standardized test/update contract from .hawkeye.yml (v2 or v1) or convention auto-detection."""
    name = display_name or repo_path.name
    has_git = (repo_path / ".git").exists()
    cfg_path = repo_path / ".hawkeye.yml"

    parse_errors: list[str] = []
    if not ignore_existing_yaml and cfg_path.exists():
        try:
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                parse_errors.append(".hawkeye.yml debe ser un objeto YAML válido en la raíz.")
            else:
                ver = raw.get("version", 1)
                if ver == 2:
                    return _contract_from_v2(raw, repo_path, name, has_git)
                # Backward-compatible v1 contract
                migs = [
                    MigrationRule(
                        component=str(m.get("component", "")).strip(),
                        trigger=m.get("trigger", "major"),
                        strategy=m.get("strategy"),
                        extensions=list(m.get("extensions") or []),
                        test=m.get("test"),
                        rollback_test=m.get("rollback_test"),
                        runbook=m.get("runbook"),
                        requires_downtime=bool(m.get("requires_downtime", True)),
                        notes=str(m.get("notes") or ""),
                    )
                    for m in (raw.get("migrations") or [])
                    if isinstance(m, dict) and m.get("component")
                ]
                return RepoContract(
                    repo_name=name,
                    repo_path=str(repo_path),
                    source=".hawkeye.yml",
                    schema_version=1,
                    has_git=has_git,
                    skip_tests=bool(raw.get("skip_tests", False)),
                    heavy=bool(raw.get("heavy", False)),
                    test_command=raw.get("test"),
                    docker_update_test_command=raw.get("docker_update_test"),
                    python_test_dir=raw.get("python_test_dir"),
                    node_test_dirs=list(raw.get("node_test_dirs") or []),
                    pinned=[
                        {
                            "kind": str(p.get("kind", "dep")),
                            "component": str(p.get("component", "")),
                            "reason": str(p.get("reason", "Fijado en .hawkeye.yml")),
                        }
                        for p in (raw.get("pinned") or [])
                        if isinstance(p, dict) and p.get("component")
                    ],
                    migrations=migs,
                    notes=str(raw.get("notes") or "Contrato explícito v1 cargado desde .hawkeye.yml"),
                )
        except ValidationError as exc:
            for err in exc.errors():
                loc = ".".join(str(x) for x in err.get("loc", ()))
                parse_errors.append(f".hawkeye.yml [{loc}]: {err.get('msg')}")
        except Exception as exc:
            parse_errors.append(f"Error al leer .hawkeye.yml: {exc}")

    targets = _makefile_targets(repo_path / "Makefile")
    node_dirs = _detect_node_dirs(repo_path)

    def _finish_auto(contract: RepoContract) -> RepoContract:
        if parse_errors:
            contract.validation_errors = parse_errors
        return contract

    # 1. Repos with versions.env + scripts/update-test.sh pattern
    if (repo_path / "versions.env").exists() and (repo_path / "scripts" / "update-test.sh").exists():
        if (repo_path / "update-test" / "update-test.env").exists():
            compose_check = (
                "docker compose --env-file update-test/update-test.env "
                "--env-file versions.env -f docker-compose.yml config -q"
            )
        elif (repo_path / "update-test.env").exists():
            compose_check = (
                "docker compose --env-file update-test.env "
                "--env-file versions.env -f docker-compose.yml config -q"
            )
        else:
            compose_check = "docker compose --env-file versions.env config -q"

        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                heavy=True,
                test_command=compose_check,
                docker_update_test_command="bash scripts/update-test.sh {service} {tag}",
                notes="Stack efímero vía scripts/update-test.sh + versions.env (auto-detectado).",
            )
        )

    # 2. Makefile with config-check + Dockerized test pattern
    if "test" in targets and "config-check" in targets:
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command="make config-check && make test",
                docker_update_test_command="make config-check && make test",
                node_test_dirs=node_dirs,
                notes="Makefile estándar con config-check y tests containerizados en Docker.",
            )
        )

    # 3. Subdirectory test script pattern (servidor/scripts/test.sh + servidor/pyproject.toml)
    if (repo_path / "servidor" / "scripts" / "test.sh").exists():
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command="bash servidor/scripts/test.sh",
                docker_update_test_command="docker compose -f despliegue/docker-compose.yml config -q"
                if (repo_path / "despliegue" / "docker-compose.yml").exists()
                else None,
                python_test_dir="servidor",
                notes="Suite pytest contra Postgres 17 efímero (servidor/scripts/test.sh).",
            )
        )

    # 4. kiosk-image pattern (lint fast, test-quick heavy QEMU)
    if "lint" in targets and "test-quick" in targets:
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                heavy=True,
                test_command="make lint",
                notes="Auto-detectado make lint (rápido). make test-quick requiere QEMU y se reserva para ejecución manual.",
            )
        )

    # 5. Python repo with Makefile test target
    if "test" in targets and (repo_path / "pyproject.toml").exists():
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command="make test",
                python_test_dir=".",
                notes="Suite Python vía Makefile (make test).",
            )
        )

    # 6. Node/Vite/Vitest repos (npm, pnpm, or yarn) inside non-root Docker node:22-alpine
    if node_dirs:
        cmds: list[str] = []
        for nd in node_dirs:
            sub = "" if nd == "." else f"/{nd}"
            nd_path = repo_path if nd == "." else (repo_path / nd)
            if (nd_path / "pnpm-lock.yaml").is_file():
                install_and_test = (
                    "corepack enable --install-directory /tmp/bin && PATH=/tmp/bin:$PATH "
                    "pnpm install --frozen-lockfile && pnpm test"
                )
            elif (nd_path / "yarn.lock").is_file():
                install_and_test = (
                    "corepack enable --install-directory /tmp/bin && PATH=/tmp/bin:$PATH "
                    "yarn install --frozen-lockfile && yarn test"
                )
            else:
                install_and_test = "npm ci --no-audit --no-fund && npm test"
            uflag = docker_user_flag()
            cmds.append(
                f'docker run --rm {uflag}-e HOME=/tmp -e npm_config_cache=/tmp/.npm '
                f'-e COREPACK_HOME=/tmp/.corepack -v "$PWD{sub}:/app" -w /app node:22-alpine '
                f'sh -c "{install_and_test}"'
            )
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command=" && ".join(cmds),
                node_test_dirs=node_dirs,
                notes="Tests Node ejecutados dentro de contenedor Docker node:22-alpine (soporta npm, pnpm y yarn).",
            )
        )

    # 6b. Go modules repo (host go or non-root Docker golang:1.24-alpine)
    if (repo_path / "go.mod").is_file():
        uflag = docker_user_flag()
        go_cmd = (
            "go test ./..."
            if shutil.which("go")
            else f'docker run --rm {uflag}-e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOPATH=/tmp/go -v "$PWD:/app" -w /app golang:1.24-alpine go test ./...'
        )
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command=go_cmd,
                notes="Suite Go auto-detectada (go test ./...).",
            )
        )

    # 6c. Rust / Cargo repo (host cargo or non-root Docker rust:1-slim)
    if (repo_path / "Cargo.toml").is_file():
        uflag = docker_user_flag()
        cargo_cmd = (
            "cargo test"
            if shutil.which("cargo")
            else f'docker run --rm {uflag}-e HOME=/tmp -e CARGO_HOME=/tmp/.cargo -v "$PWD:/app" -w /app rust:1-slim cargo test'
        )
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command=cargo_cmd,
                notes="Suite Rust/Cargo auto-detectada (cargo test).",
            )
        )

    # 7. Pure Docker Compose stack
    for cname in ("docker-compose.yml", "compose.yaml", "despliegue/aws/docker-compose.yml"):
        cpath = repo_path / cname
        if cpath.exists():
            env_flag = "--env-file .env.example " if (repo_path / ".env.example").exists() else ""
            cmd = f"docker compose {env_flag}-f {cname} config -q"
            return _finish_auto(
                RepoContract(
                    repo_name=name,
                    repo_path=str(repo_path),
                    source="auto",
                    has_git=has_git,
                    test_command=cmd,
                    docker_update_test_command=cmd,
                    notes=f"Validación de compose ({cname}). Podés sumar un smoke test en .hawkeye.yml.",
                )
            )

    # 8. Simple Python script repo with tests/ directory
    if (repo_path / "tests").exists() and any(repo_path.glob("*.py")):
        return _finish_auto(
            RepoContract(
                repo_name=name,
                repo_path=str(repo_path),
                source="auto",
                has_git=has_git,
                test_command="python3 -m unittest discover -s tests -v",
                notes="Tests Python descubiertos en tests/.",
            )
        )

    # 9. Documentation or no automated tests
    return _finish_auto(
        RepoContract(
            repo_name=name,
            repo_path=str(repo_path),
            source="auto",
            has_git=has_git,
            skip_tests=True,
            notes="Sin suite automatizada detectada (p. ej. repositorio de documentación).",
        )
    )


def render_hawkeye_yaml(contract: RepoContract) -> str:
    """Serialize a clean, commented .hawkeye.yml v2 template for a repository."""
    verify_block: dict[str, Any] = {
        "skip": contract.skip_tests,
        "heavy": contract.heavy,
    }
    if contract.test_command:
        verify_block["unit"] = contract.test_command
    if contract.docker_update_test_command:
        verify_block["docker_update"] = contract.docker_update_test_command
    if contract.python_test_dir:
        verify_block["python_dir"] = contract.python_test_dir
    if contract.node_test_dirs:
        verify_block["node_dirs"] = contract.node_test_dirs

    data: dict[str, Any] = {
        "version": 2,
        "name": contract.repo_name,
        "role": contract.role or contract.notes,
        "policy": {
            "allow_major": contract.policy.allow_major,
            "batch": contract.policy.batch,
        },
        "verify": verify_block,
    }
    if contract.pinned:
        data["pinned"] = contract.pinned
    if contract.migrations:
        data["migrations"] = [m.model_dump(exclude_none=True) for m in contract.migrations]
    if contract.notes:
        data["notes"] = contract.notes

    schema_ref = default_schema_ref()
    header = (
        f"# yaml-language-server: $schema={schema_ref}\n"
        "# Contrato declarativo Hawkeye v2 — fuente de verdad para escaneo, verificación y migraciones.\n"
        "# Documentación: docs/CONTRATO.md\n"
    )
    return header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
