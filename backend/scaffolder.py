"""Intelligent `.hawkeye.yml` v2 contract generator mining repo manifests, git history,
CI workflows, README/docs, Docker Compose topologies, deploy scripts, and Hawkeye SQLite history."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from backend.contract import (
    HawkeyeYamlV2,
    canonical_component_name,
    resolve_repo_contract,
)
from backend.scanners.deps import parse_project_dependencies
from backend.scanners.discovery import DiscoveredProject
from backend.scanners.docker import parse_project_docker_images
from backend.settings import default_schema_ref

CONFIG_EXTS = {".xml", ".conf", ".yml", ".yaml", ".properties", ".ini", ".cfg", ".toml"}
COMPOSE_NAME_RE = re.compile(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", re.IGNORECASE)
LTS_CANDIDATES = {"node", "eclipse-temurin", "amazoncorretto"}
SAFE_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,62}$")
SEMVER_TAG_RE = re.compile(r"^([vV]?)(\d+\.\d+\.\d+)(?:[-+].*)?$")
SKIP_WALK_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "backups",
    "dist",
    "build",
    "target",
}

# Scoped npm ecosystems whose sibling packages share coordinated releases / peerDependencies
COUPLED_NPM_SCOPES = {
    "@tanstack": "tanstack",
    "@opentelemetry": "opentelemetry",
    "@radix-ui": "radix-ui",
    "@nestjs": "nestjs",
    "@angular": "angular",
    "@mui": "mui",
    "@babel": "babel",
    "@sveltejs": "sveltejs",
}


def _git_capture_sync(repo_path: Path, args: list[str], timeout: float = 3.0) -> str:
    if not (repo_path / ".git").exists():
        return ""
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def _load_local_ssh_host_aliases() -> set[str]:
    """Read Host aliases from ~/.ssh/config in-memory ONLY to validate whether a token found
    inside a repo's own deploy script is a known SSH host alias (never leaked independently)."""
    cfg = Path.home() / ".ssh" / "config"
    if not cfg.is_file():
        return set()
    aliases: set[str] = set()
    try:
        for raw in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split()
            if len(parts) >= 2 and parts[0].lower() == "host":
                for tok in parts[1:]:
                    if "*" not in tok and "?" not in tok and not tok.startswith("!"):
                        aliases.add(tok)
    except OSError:
        pass
    return aliases


def _clean_markdown_prose(line: str) -> str:
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", line)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = re.sub(r"[`*_~]+", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _infer_repo_role(
    repo_path: Path,
    name: str,
    ecosystems: list[str],
    evidence: list[str],
) -> str:
    """Extract human-readable repository purpose from pyproject.toml, package.json, Cargo.toml, or README."""
    # 1. pyproject.toml description
    for py_rel in ("pyproject.toml", "servidor/pyproject.toml", "backend/pyproject.toml"):
        py_p = repo_path / py_rel
        if py_p.is_file():
            try:
                doc = tomllib.loads(py_p.read_text(encoding="utf-8"))
                desc = (
                    (doc.get("project") or {}).get("description")
                    or ((doc.get("tool") or {}).get("poetry") or {}).get("description")
                )
                if isinstance(desc, str) and len(desc.strip()) >= 10:
                    evidence.append(f"rol extraído de {py_rel}")
                    return desc.strip()[:180]
            except Exception:
                pass

    # 2. package.json description
    for pkg_rel in ("package.json", "portal/package.json", "frontend/package.json", "web/package.json"):
        pkg_p = repo_path / pkg_rel
        if pkg_p.is_file():
            try:
                doc = json.loads(pkg_p.read_text(encoding="utf-8"))
                desc = doc.get("description")
                if isinstance(desc, str) and len(desc.strip()) >= 10:
                    evidence.append(f"rol extraído de {pkg_rel}")
                    return desc.strip()[:180]
            except Exception:
                pass

    # 3. Cargo.toml description
    cargo_p = repo_path / "Cargo.toml"
    if cargo_p.is_file():
        try:
            doc = tomllib.loads(cargo_p.read_text(encoding="utf-8"))
            desc = (doc.get("package") or {}).get("description")
            if isinstance(desc, str) and len(desc.strip()) >= 10:
                evidence.append("rol extraído de Cargo.toml")
                return desc.strip()[:180]
        except Exception:
            pass

    # 4. README.md first prose paragraph
    for rm_name in ("README.md", "readme.md", "README.rst"):
        rm_p = repo_path / rm_name
        if not rm_p.is_file():
            continue
        try:
            lines = rm_p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        in_code = False
        paragraph: list[str] = []
        for raw in lines[:60]:
            s = raw.strip()
            if s.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            if not s:
                if paragraph:
                    break
                continue
            if s.startswith(("#", "[![", "![", "|", "---", "===", "> [!", "<!--")):
                if paragraph:
                    break
                continue
            cleaned = _clean_markdown_prose(s)
            if len(cleaned) >= 12:
                paragraph.append(cleaned)
                if sum(len(x) for x in paragraph) >= 140:
                    break
        if paragraph:
            joined = " ".join(paragraph)[:180].rstrip()
            evidence.append(f"rol extraído de {rm_name}")
            return joined

    stack_txt = " + ".join(ecosystems) if ecosystems else "estándar"
    return f"Repositorio {name} ({stack_txt})."


def _mine_git_history(repo_path: Path, evidence: list[str]) -> dict[str, Any]:
    """Mine git tags, release commits, and dependency update history from local `.git`."""
    info: dict[str, Any] = {
        "tag_prefix": None,
        "tag_count": 0,
        "latest_tag": None,
        "historical_bump_files": [],
        "conservative_majors": False,
        "co_changed_manifests": [],
    }
    if not (repo_path / ".git").exists():
        return info

    # 1. Historical SemVer tags -> tag_prefix & bump_files
    tags_out = _git_capture_sync(repo_path, ["tag", "--sort=-creatordate"])
    semver_tags: list[tuple[str, str]] = []
    for ln in tags_out.splitlines():
        t = ln.strip()
        m = SEMVER_TAG_RE.match(t)
        if m:
            semver_tags.append((t, m.group(1)))

    if semver_tags:
        info["tag_count"] = len(semver_tags)
        info["latest_tag"] = semver_tags[0][0]
        prefix_counts = Counter(p.lower() for _, p in semver_tags[:20])
        best_prefix, _ = prefix_counts.most_common(1)[0]
        info["tag_prefix"] = best_prefix  # "v" or ""
        evidence.append(
            f"historial git: {len(semver_tags)} tags SemVer (último: {info['latest_tag']}, prefijo '{best_prefix}')"
        )

        # Inspect files touched in the 3 most recent tagged release commits
        version_candidates = {
            "package.json",
            "package-lock.json",
            "pyproject.toml",
            "cargo.toml",
            "version",
            "version.txt",
            "versions.env",
        }
        bumped: list[str] = []
        for tag_name, _ in semver_tags[:3]:
            changed = _git_capture_sync(
                repo_path, ["diff-tree", "--no-commit-id", "--name-only", "-r", f"{tag_name}^{{commit}}"]
            )
            for rel in changed.splitlines():
                rel_s = rel.strip()
                if rel_s and Path(rel_s).name.lower() in version_candidates and (repo_path / rel_s).is_file():
                    if rel_s not in bumped:
                        bumped.append(rel_s)
        info["historical_bump_files"] = bumped[:6]

    # 2. Recent commit history -> dependency update conventions
    log_out = _git_capture_sync(repo_path, ["log", "-n", "100", "--pretty=format:%s"])
    if log_out:
        dep_commits = [
            ln
            for ln in log_out.splitlines()
            if re.search(r"\b(deps|bump|chore\(deps\)|upgrade|actualizar)\b", ln, re.IGNORECASE)
        ]
        # Detect explicit pins/reverts in commit messages ("pin ", "fijar ", "revert")
        pin_mentions = sum(
            1 for ln in log_out.splitlines() if re.search(r"\b(pin|fijar|hold|downgrade)\b", ln, re.IGNORECASE)
        )
        if len(dep_commits) >= 4:
            evidence.append(f"historial git: {len(dep_commits)} commits previos de actualización de dependencias")
        if pin_mentions >= 3:
            info["conservative_majors"] = True

    return info


def _detect_runbook_path(repo_path: Path) -> str | None:
    """Find an existing runbook / operations / backup Markdown guide in the repository."""
    candidates = [
        "docs/runbook.md",
        "docs/RUNBOOK.md",
        "RUNBOOK.md",
        "docs/operaciones.md",
        "docs/operations.md",
        "docs/deploy.md",
        "docs/despliegue.md",
    ]
    for rel in candidates:
        p = repo_path / rel
        if p.is_file():
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
                for line in txt.splitlines():
                    if line.startswith("#") and re.search(r"backup|respaldo|restaur|migraci", line, re.IGNORECASE):
                        slug = re.sub(r"[^a-z0-9áéíóúñü -]+", "", line.lstrip("#").strip().lower())
                        slug = re.sub(r"\s+", "-", slug).strip("-")
                        if slug:
                            return f"{rel}#{slug}"
            except OSError:
                pass
            return rel
    return None


def _detect_relock_script(repo_path: Path) -> str | None:
    for rel in (
        "scripts/relock.sh",
        "servidor/scripts/relock.sh",
        "backend/scripts/relock.sh",
    ):
        if (repo_path / rel).is_file():
            return f"bash {rel}"
    return None


def _mine_ci_workflows(
    repo_path: Path, git_owners: list[str], repo_name: str, evidence: list[str]
) -> dict[str, Any]:
    """Inspect `.github/workflows/*.yml` for release workflows, main image build workflows, and local verify steps."""
    res: dict[str, Any] = {
        "release_workflow": None,
        "release_tag_prefix": None,
        "wait_workflow": None,
        "ci_fast_cmd": None,
        "ci_unit_cmd": None,
        "published_ghcr_image": None,
    }
    wf_dir = repo_path / ".github" / "workflows"
    if not wf_dir.is_dir():
        return res

    local_safe_cmd_re = re.compile(
        r"^(?:ruff check[^\n;&|]*|pytest[^\n;&|]*|mypy[^\n;&|]*|go test[^\n;&|]*|cargo test[^\n;&|]*|"
        r"make (?:lint|check|config-check|test|unit)[^\n;&|]*|npm (?:test|run lint|run test|run check)[^\n;&|]*)$"
    )

    for wf_file in sorted(wf_dir.glob("*.y*ml")):
        if wf_file.suffix.lower() not in (".yml", ".yaml"):
            continue
        try:
            raw_txt = wf_file.read_text(encoding="utf-8", errors="ignore")
            doc = yaml.safe_load(raw_txt)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        # PyYAML parses bare `on:` as boolean True key in YAML 1.1
        on_block = doc.get("on") if "on" in doc else doc.get(True)
        push_cfg = on_block.get("push") if isinstance(on_block, dict) else None

        # Check tag-triggered release workflow
        if isinstance(push_cfg, dict) and push_cfg.get("tags"):
            tags_val = push_cfg["tags"]
            tag_patterns = tags_val if isinstance(tags_val, list) else [str(tags_val)]
            if res["release_workflow"] is None or wf_file.name == "release.yml":
                res["release_workflow"] = wf_file.name
                if any(str(pat).startswith("v") for pat in tag_patterns):
                    res["release_tag_prefix"] = "v"
                elif any(str(pat)[:1].isdigit() or str(pat).startswith("[0-9]") for pat in tag_patterns):
                    res["release_tag_prefix"] = ""
                evidence.append(f"workflow de release detectado: .github/workflows/{wf_file.name}")

        # Check post-merge image publish workflow on main/master
        pushes_image = any(
            marker in raw_txt
            for marker in ("docker/build-push-action", "docker push", "buildx build --push")
        )
        if pushes_image:
            # Resolve GitHub Actions repo placeholders if git remote owner is known
            expanded_txt = raw_txt
            if git_owners:
                owner0 = git_owners[0]
                expanded_txt = re.sub(
                    r"\$\{\{\s*github\.repository\s*\}\}",
                    f"{owner0}/{repo_name}",
                    expanded_txt,
                    flags=re.IGNORECASE,
                )
                expanded_txt = re.sub(
                    r"\$\{\{\s*github\.repository_owner\s*\}\}",
                    owner0,
                    expanded_txt,
                    flags=re.IGNORECASE,
                )
            for m_ghcr in re.finditer(
                r"(ghcr\.io/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)", expanded_txt
            ):
                cand_img = m_ghcr.group(1).rstrip(":")
                img_owner = cand_img.split("/")[1].lower()
                # Ignore third-party CI utility containers (e.g. gitleaks, trivy, astral-sh)
                if img_owner in {"gitleaks", "aquasecurity", "astral-sh", "hadolint"}:
                    continue
                if not git_owners or img_owner in git_owners or repo_name.lower() in cand_img.lower():
                    res["published_ghcr_image"] = cand_img
                    break
            if isinstance(push_cfg, dict):
                branches = push_cfg.get("branches") or []
                if isinstance(branches, list) and any(b in ("main", "master") for b in branches):
                    res["wait_workflow"] = wf_file.name
                    evidence.append(
                        f"build de imagen post-merge en main detectado: .github/workflows/{wf_file.name}"
                    )

        # Mine local-safe lint / unit commands as fallback when repo has no Makefile
        jobs_block = doc.get("jobs")
        if isinstance(jobs_block, dict):
            for job_cfg in jobs_block.values():
                if not isinstance(job_cfg, dict):
                    continue
                job_wdir = (
                    ((job_cfg.get("defaults") or {}).get("run") or {}).get("working-directory")
                    if isinstance(job_cfg.get("defaults"), dict)
                    else None
                )
                for step in job_cfg.get("steps") or []:
                    if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                        continue
                    wdir_raw = step.get("working-directory") or job_wdir
                    wdir = (
                        str(wdir_raw).strip().strip("/")
                        if isinstance(wdir_raw, str) and "${{" not in wdir_raw and ".." not in wdir_raw
                        else ""
                    )
                    for raw_ln in step["run"].splitlines():
                        ln = raw_ln.strip()
                        if not ln or "${{" in ln or "$" in ln:
                            continue
                        if not local_safe_cmd_re.match(ln):
                            continue
                        full_cmd = (
                            f"cd {wdir} && {ln}"
                            if (wdir and re.fullmatch(r"[A-Za-z0-9._/-]+", wdir) and (repo_path / wdir).is_dir())
                            else ln
                        )
                        is_lint = any(
                            k in ln for k in ("ruff", "mypy", "lint", "config-check", "check")
                        )
                        if is_lint and not res["ci_fast_cmd"]:
                            res["ci_fast_cmd"] = full_cmd
                        elif not is_lint and not res["ci_unit_cmd"]:
                            res["ci_unit_cmd"] = full_cmd

    return res


def _detect_seed_files(repo_path: Path) -> list[dict[str, str]]:
    """Find gitignored *.example config files (excluding root .env.example) to hydrate into worktrees."""
    seeds: list[dict[str, str]] = []
    gitignore = repo_path / ".gitignore"
    gi_text = gitignore.read_text(encoding="utf-8", errors="ignore") if gitignore.exists() else ""
    for ex in sorted(repo_path.rglob("*.example")):
        if any(p in SKIP_WALK_DIRS for p in ex.parts):
            continue
        rel = ex.relative_to(repo_path).as_posix()
        target = rel[: -len(".example")]
        if target in {".env", "update-test.env", "update-test/update-test.env"}:
            continue
        if Path(target).name in gi_text or target in gi_text:
            seeds.append({"from": rel, "to": target})
    return seeds


def _detect_compose_config_overrides(repo_path: Path) -> dict[str, list[dict[str, str]]]:
    """Parse docker-compose*.yml bind mounts of config files to auto-populate components.<img>.config_overrides."""
    overrides: dict[str, list[dict[str, str]]] = {}
    seen: dict[str, set[tuple[str, str]]] = {}

    for p in sorted(repo_path.rglob("*")):
        if not p.is_file() or not COMPOSE_NAME_RE.match(p.name):
            continue
        if any(part in SKIP_WALK_DIRS for part in p.parts):
            continue
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
            continue
        base_dir = p.parent
        for svc_cfg in doc["services"].values():
            if not isinstance(svc_cfg, dict):
                continue
            raw_img = svc_cfg.get("image")
            vols = svc_cfg.get("volumes")
            if not isinstance(raw_img, str) or not isinstance(vols, list):
                continue
            img_name = raw_img.strip().split("@", 1)[0].split(":", 1)[0]
            if "${" in img_name or not img_name:
                continue
            canon = canonical_component_name(img_name)
            for v in vols:
                if not isinstance(v, str) or ":" not in v:
                    continue
                parts = v.split(":")
                host_raw, container_raw = parts[0].strip(), parts[1].strip()
                if not host_raw.startswith("./") and not host_raw.startswith("../"):
                    continue
                host_path = (base_dir / host_raw).resolve()
                if ".env" in host_path.name.lower() or host_path.with_name(host_path.name + ".example").exists():
                    continue
                try:
                    rel_local = host_path.relative_to(repo_path.resolve()).as_posix()
                except ValueError:
                    continue
                if not host_path.is_file():
                    continue
                if Path(container_raw).suffix.lower() not in CONFIG_EXTS:
                    continue
                pair = (rel_local, container_raw)
                bucket = seen.setdefault(canon, set())
                if pair not in bucket:
                    bucket.add(pair)
                    overrides.setdefault(canon, []).append(
                        {"local": rel_local, "upstream": container_raw}
                    )
    return overrides


def _detect_coupled_groups(
    canon_docker: dict[str, Any],
    deps: list[Any],
) -> list[dict[str, Any]]:
    """Infer atomic dependency & Docker image groups across coupled package families."""
    groups: list[dict[str, Any]] = []
    seen_group_names: set[str] = set()
    dep_by_lower: dict[str, str] = {}
    for d in deps:
        dep_by_lower.setdefault(d.name.lower(), d.name)
    dep_names = set(dep_by_lower.keys())

    def _add_group(gname: str, members_lower: list[str], notes: str) -> None:
        uniq = []
        for m in members_lower:
            orig = dep_by_lower.get(m, m)
            if orig not in uniq:
                uniq.append(orig)
        if len(uniq) >= 2 and gname not in seen_group_names:
            seen_group_names.add(gname)
            groups.append({"name": gname, "components": uniq, "atomic": True, "notes": notes})

    # 1. Multi-container suites
    if {"dcm4che/dcm4chee-arc-psql", "dcm4che/slapd-dcm4chee"}.issubset(canon_docker):
        groups.append(
            {
                "name": "dcm4chee-core",
                "components": ["dcm4che/dcm4chee-arc-psql", "dcm4che/slapd-dcm4chee"],
                "atomic": True,
                "notes": "Arc y LDAP pertenecen a la misma línea de DCM4CHEE; actualizarlos juntos.",
            }
        )
        seen_group_names.add("dcm4chee-core")

    # 2. Well-known JS/TS toolchains
    eslint_set = [
        p
        for p in ("eslint", "@eslint/js", "typescript-eslint", "@typescript-eslint/parser", "@typescript-eslint/eslint-plugin", "globals")
        if p in dep_names
    ]
    _add_group("eslint-toolchain", eslint_set, "Mantener alineados eslint, sus reglas recomendadas y globals.")

    react_set = [p for p in ("react", "react-dom") if p in dep_names]
    _add_group("react-core", react_set, "react y react-dom deben compartir exactamente la misma versión.")

    vitest_set = [p for p in dep_names if p == "vitest" or p.startswith("@vitest/")]
    _add_group("vitest-suite", sorted(vitest_set), "Mantener vitest y sus plugins @vitest/* en la misma versión.")

    pw_set = [p for p in ("@playwright/test", "playwright", "playwright-core") if p in dep_names]
    _add_group("playwright-suite", pw_set, "Mantener los paquetes de Playwright sincronizados en la misma versión.")

    vue_set = [p for p in ("vue", "@vue/compiler-sfc", "vue-router") if p in dep_names and p != "vue-router"]
    _add_group("vue-core", vue_set, "Mantener vue y @vue/compiler-sfc en la misma versión.")

    # 3. Generic scoped monorepo families (@tanstack/*, @opentelemetry/*, @nestjs/*, etc.)
    for scope_prefix, label in sorted(COUPLED_NPM_SCOPES.items()):
        scoped = sorted(p for p in dep_names if p.startswith(f"{scope_prefix}/"))
        if len(scoped) >= 2:
            _add_group(
                f"{label}-family",
                scoped,
                f"Familia {scope_prefix}/* con releases y peerDependencies acoplados.",
            )

    return groups


def _discover_prod_compose_files(repo_path: Path) -> list[str]:
    """Identify production compose file(s) in standard repo layouts."""
    layouts = [
        ["deploy/compose.yaml", "deploy/compose.prod.yaml"],
        ["deploy/compose.yml", "deploy/compose.prod.yml"],
        ["docker-compose.yml", "docker-compose.prod.yml"],
        ["compose.yaml", "compose.prod.yaml"],
        ["despliegue/docker-compose.yml"],
        ["deploy/docker-compose.yml"],
        ["deploy/compose.yaml"],
        ["docker-compose.yml"],
        ["compose.yaml"],
    ]
    for candidate in layouts:
        if all((repo_path / rel).is_file() for rel in candidate):
            return candidate
    return []


def _infer_deploy_config(
    repo_path: Path,
    *,
    skip_tests: bool,
    git_owners: list[str],
    repo_name: str,
    ci_info: dict[str, Any],
    git_info: dict[str, Any],
    historical_jobs: list[dict[str, Any]],
    evidence: list[str],
) -> dict[str, Any]:
    """Infer the most complete, schema-valid `deploy:` section from repo scripts, compose files,
    CI workflows, and past Hawkeye deploy jobs without inventing unverified server targets."""
    if skip_tests:
        return {
            "method": "none",
            "notes": "Repositorio sin suite/runtime desplegable detectado.",
        }

    ssh_aliases = _load_local_ssh_host_aliases()
    compose_files = _discover_prod_compose_files(repo_path)

    # 1. Inspect past successful Hawkeye deploys for THIS exact repo
    hist_target: str | None = None
    for j in historical_jobs:
        if j.get("status") == "deployed" and j.get("deploy_target"):
            cand = str(j["deploy_target"]).strip()
            if SAFE_HOST_TOKEN_RE.fullmatch(cand) and cand not in ("ssh_compose", "ssh_docker_load", "github_release", "manual"):
                hist_target = cand
                evidence.append(f"target de deploy recuperado del historial de Hawkeye: {cand}")
                break

    # 2. Scan repo deploy scripts & Makefile for explicit SSH targets, remote dirs, custom wrapper scripts & health URLs
    script_candidates: list[Path] = []
    for pat in (
        "deploy.sh",
        "desplegar.sh",
        "scripts/*deploy*.sh",
        "scripts/*desplegar*.sh",
        "deploy/*.sh",
        "despliegue/*.sh",
    ):
        script_candidates.extend(sorted(repo_path.glob(pat)))

    detected_script_cmd: str | None = None
    detected_target: str | None = hist_target
    detected_remote_dir: str | None = None
    detected_urls: list[str] = []

    sources_to_scan: list[tuple[str, str]] = []
    if (repo_path / "Makefile").is_file():
        sources_to_scan.append(("Makefile", (repo_path / "Makefile").read_text(encoding="utf-8", errors="ignore")))
    for sp in script_candidates[:6]:
        rel_sp = sp.relative_to(repo_path).as_posix()
        txt_sp = sp.read_text(encoding="utf-8", errors="ignore")
        sources_to_scan.append((rel_sp, txt_sp))
        if detected_script_cmd is None and ("TAG=" in txt_sp or "--tag" in txt_sp or "$1" in txt_sp):
            if "TAG=" in txt_sp:
                detected_script_cmd = f"TAG={{tag}} ./{rel_sp}"

    for src_label, txt in sources_to_scan:
        # Look for rsync <local> <host>:/opt/<dir>
        for m_rs in re.finditer(r"\brsync\b[^\n]*?\s([A-Za-z0-9._@-]+):(/[A-Za-z0-9._/-]+)", txt):
            host_tok, rdir_tok = m_rs.group(1), m_rs.group(2).rstrip("/")
            if "$" not in host_tok and SAFE_HOST_TOKEN_RE.fullmatch(host_tok):
                if not detected_target and (host_tok in ssh_aliases or "@" in host_tok or "." in host_tok):
                    detected_target = host_tok
                    evidence.append(f"target SSH '{host_tok}' detectado en {src_label}")
            if "$" not in rdir_tok and rdir_tok.startswith(("/opt/", "/srv/", "/var/www/", "/home/")):
                if not detected_remote_dir:
                    detected_remote_dir = rdir_tok
                    evidence.append(f"directorio remoto '{rdir_tok}' detectado en {src_label}")

        # Look for ssh <host> "cd /opt/..." or explicit HOST/DIR variables
        for m_var in re.finditer(
            r'^\s*(?:REMOTE_HOST|DEPLOY_HOST|TARGET_HOST|SERVER|HOST)\s*[:?]?=\s*["\']?([A-Za-z0-9._@-]+)["\']?',
            txt,
            re.MULTILINE,
        ):
            cand_h = m_var.group(1).strip()
            if SAFE_HOST_TOKEN_RE.fullmatch(cand_h) and cand_h not in ("localhost", "127.0.0.1", "0.0.0.0"):
                if not detected_target:
                    detected_target = cand_h
                    evidence.append(f"target SSH '{cand_h}' detectado en {src_label}")

        for m_dir in re.finditer(
            r'^\s*(?:REMOTE_DIR|DEPLOY_DIR|APP_DIR|DEST_DIR)\s*[:?]?=\s*["\']?(/(?:opt|srv|var|home)/[A-Za-z0-9._/-]+)["\']?',
            txt,
            re.MULTILINE,
        ):
            if not detected_remote_dir:
                detected_remote_dir = m_dir.group(1).rstrip("/")
                evidence.append(f"directorio remoto '{detected_remote_dir}' detectado en {src_label}")

        for m_ssh in re.finditer(r"\bssh\s+(?:-[A-Za-z0-9]+\s+)*([A-Za-z0-9._@-]+)", txt):
            cand_h = m_ssh.group(1)
            if not cand_h.startswith("-") and SAFE_HOST_TOKEN_RE.fullmatch(cand_h):
                if not detected_target and (cand_h in ssh_aliases or "@" in cand_h):
                    detected_target = cand_h
                    evidence.append(f"target SSH '{cand_h}' detectado en {src_label}")

        # Healthcheck URLs in deploy/smoke scripts (only public https:// URLs, skipping localhost/registries)
        for m_url in re.finditer(r"curl\b[^\n]*?(https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._/-]*)?)", txt):
            u = m_url.group(1)
            if not any(reg in u for reg in ("github.com", "githubusercontent.com", "npmjs.org", "pypi.org", "docker.io", "ghcr.io")):
                if u not in detected_urls:
                    detected_urls.append(u)

    # 3. Inspect production compose files for GHCR / env-driven image deployment
    detected_image: str | None = ci_info.get("published_ghcr_image")
    detected_env_var: str | None = None
    strip_prefix = False
    for cf_rel in compose_files:
        cf_txt = (repo_path / cf_rel).read_text(encoding="utf-8", errors="ignore")
        # Match patterns like image: ${PORTAL_IMAGE:-ghcr.io/org/app:0.1.0} or image: ghcr.io/org/app:${TAG}
        m_env_img = re.search(
            r"image:\s*\$\{([A-Z0-9_]+)(?::-([^}]+))?\}",
            cf_txt,
        )
        if m_env_img:
            var_name = m_env_img.group(1)
            default_val = (m_env_img.group(2) or "").strip()
            if "IMAGE" in var_name:
                detected_env_var = var_name
                if ":" in default_val:
                    img_part, tag_part = default_val.rsplit(":", 1)
                    if "/" in img_part and not detected_image:
                        detected_image = img_part
                    if tag_part and tag_part[0].isdigit() and (git_info.get("tag_prefix") == "v" or ci_info.get("release_tag_prefix") == "v"):
                        strip_prefix = True
        if not detected_image and git_owners:
            for owner in git_owners:
                m_own = re.search(
                    rf"(ghcr\.io/{re.escape(owner)}/[A-Za-z0-9._/-]+?)(?::|\$|\s|$)",
                    cf_txt,
                    re.IGNORECASE,
                )
                if m_own:
                    detected_image = m_own.group(1)
                    break

    # 4. Assemble schema-valid deploy config
    deploy: dict[str, Any] = {}
    can_auto_ssh = bool(detected_target and (detected_remote_dir or detected_script_cmd))

    if can_auto_ssh and (detected_image or detected_script_cmd):
        deploy["target"] = detected_target
        deploy["method"] = "ssh_docker_load" if detected_image else "ssh_compose"
        if detected_remote_dir:
            deploy["remote_dir"] = detected_remote_dir
        if detected_script_cmd:
            deploy["command"] = detected_script_cmd
    elif can_auto_ssh and compose_files:
        deploy["target"] = detected_target
        deploy["method"] = "ssh_compose"
        deploy["remote_dir"] = detected_remote_dir
    elif not compose_files and (ci_info.get("release_workflow") or git_info.get("tag_count", 0) >= 2):
        # Pure release-based repo (CLI / package / OS image with no compose stack)
        deploy["method"] = "github_release"
        deploy["notes"] = "Despliegue por publicación de release/tag en GitHub Actions (sin stack Compose de servidor)."
        return deploy
    else:
        deploy["method"] = "manual"
        if detected_target:
            deploy["target"] = detected_target
        if detected_remote_dir:
            deploy["remote_dir"] = detected_remote_dir

    if compose_files:
        deploy["compose_files"] = compose_files
        if (repo_path / ".env.example").is_file() or (repo_path / ".env").is_file():
            deploy["env_file"] = ".env"
    if detected_image:
        deploy["image"] = detected_image
    if detected_env_var:
        deploy["env_image_var"] = detected_env_var
    if strip_prefix:
        deploy["strip_tag_prefix"] = True
    if ci_info.get("wait_workflow"):
        deploy["wait_workflow"] = ci_info["wait_workflow"]
    if detected_urls:
        deploy["post_checks"] = [
            {"url": u, "expect_status": 200, "description": "Healthcheck detectado en scripts del repositorio"}
            for u in detected_urls[:3]
        ]

    if deploy["method"] == "manual":
        missing = [k for k in ("target", "remote_dir") if not deploy.get(k)]
        deploy["notes"] = (
            f"Completar {', '.join(missing)} y cambiar method a 'ssh_compose' o 'ssh_docker_load' si despliega por SSH."
            if missing
            else "Revisar parámetros inferidos y activar method ('ssh_compose' o 'ssh_docker_load')."
        )
    return deploy


def _detect_release_config(
    repo_path: Path,
    node_dirs: list[str],
    ci_info: dict[str, Any],
    git_info: dict[str, Any],
) -> dict[str, Any]:
    rel: dict[str, Any] = {}
    wf_name = ci_info.get("release_workflow")
    if not wf_name and (repo_path / ".github" / "workflows" / "release.yml").is_file():
        wf_name = "release.yml"

    tag_prefix = (
        git_info.get("tag_prefix")
        if git_info.get("tag_prefix") is not None
        else ci_info.get("release_tag_prefix")
    )
    if not wf_name and git_info.get("tag_count", 0) == 0:
        return rel

    if tag_prefix is not None:
        rel["tag_prefix"] = tag_prefix
    if wf_name:
        rel["workflow"] = wf_name

    bump_files: list[str] = list(git_info.get("historical_bump_files") or [])
    if not bump_files and wf_name:
        for nd in node_dirs or ["."]:
            sub = repo_path if nd == "." else repo_path / nd
            for fn in ("package.json", "package-lock.json"):
                if (sub / fn).exists():
                    cand = fn if nd == "." else f"{nd}/{fn}"
                    if cand not in bump_files:
                        bump_files.append(cand)
        for root_manifest in ("pyproject.toml", "Cargo.toml", "versions.env"):
            if (repo_path / root_manifest).is_file() and root_manifest not in bump_files:
                bump_files.append(root_manifest)
    if bump_files:
        rel["bump_files"] = bump_files
    return rel


def scaffold_hawkeye_yaml(
    repo_path: Path,
    display_name: str | None = None,
    extra_pins: list[dict[str, str]] | None = None,
    schema_url: str | None = None,
    historical_jobs: list[dict[str, Any]] | None = None,
) -> str:
    """Inspect a repository, its git history, CI workflows, compose topology, deploy scripts,
    and optional Hawkeye SQLite history to generate a reliable, ready-to-use `.hawkeye.yml` v2."""
    repo_path = repo_path.resolve()
    name = display_name or repo_path.name
    evidence: list[str] = []

    # Always inspect raw repository conventions ignoring any stale existing .hawkeye.yml
    base_contract = resolve_repo_contract(repo_path, name, ignore_existing_yaml=True)

    # Extract git remote owners for GHCR / internal image inference
    remote_url = _git_capture_sync(repo_path, ["config", "--get", "remote.origin.url"])
    git_owners: list[str] = []
    m_owner = re.search(r"[:/]([A-Za-z0-9_.-]+)/[A-Za-z0-9_.-]+?(?:\.git)?$", remote_url)
    if m_owner:
        git_owners.append(m_owner.group(1).lower())

    proj = DiscoveredProject(name=name, path=repo_path, git_owners=git_owners)
    docker_imgs = parse_project_docker_images(proj)
    deps = parse_project_dependencies(proj)
    config_overrides = _detect_compose_config_overrides(repo_path)
    seed_files = _detect_seed_files(repo_path)
    git_info = _mine_git_history(repo_path, evidence)
    ci_info = _mine_ci_workflows(repo_path, git_owners, name, evidence)
    runbook_ref = _detect_runbook_path(repo_path)
    relock_cmd = _detect_relock_script(repo_path)

    ecosystems: list[str] = []
    if docker_imgs:
        ecosystems.append("Docker")
    for eco in sorted({d.ecosystem for d in deps}):
        ecosystems.append(eco)

    role = _infer_repo_role(repo_path, name, ecosystems, evidence)

    canon_docker = {
        canonical_component_name(i.image): i
        for i in docker_imgs
        if i.status != "internal"
    }

    # --- policy ---
    lts_only = sorted(c for c in canon_docker if c in LTS_CANDIDATES)
    ignore_paths = [
        f"{d}/**"
        for d in ("backups", "docs", "e2e", "dist", "datos-local", "examples")
        if (repo_path / d).is_dir()
    ]
    policy: dict[str, Any] = {
        "allow_major": not bool(git_info.get("conservative_majors")),
        "batch": "disabled" if base_contract.skip_tests else "safe_only",
    }
    if lts_only:
        policy["lts_only"] = lts_only
    if ignore_paths:
        policy["ignore_paths"] = ignore_paths

    # --- verify ---
    verify: dict[str, Any] = {}
    if seed_files:
        verify["seed_files"] = seed_files

    eff_skip = base_contract.skip_tests and not ci_info.get("ci_unit_cmd") and not ci_info.get("ci_fast_cmd")
    if eff_skip:
        verify["skip"] = True
    else:
        if base_contract.test_command:
            if " && " in base_contract.test_command and "config-check" in base_contract.test_command:
                parts = base_contract.test_command.split(" && ", 1)
                verify["fast"] = parts[0].strip()
                verify["unit"] = parts[1].strip()
            else:
                if ci_info.get("ci_fast_cmd") and ci_info["ci_fast_cmd"] != base_contract.test_command:
                    verify["fast"] = ci_info["ci_fast_cmd"]
                verify["unit"] = base_contract.test_command
        else:
            if ci_info.get("ci_fast_cmd"):
                verify["fast"] = ci_info["ci_fast_cmd"]
            if ci_info.get("ci_unit_cmd"):
                verify["unit"] = ci_info["ci_unit_cmd"]
            if ci_info.get("ci_fast_cmd") or ci_info.get("ci_unit_cmd"):
                evidence.append("comandos verify inferidos desde .github/workflows")

        if base_contract.docker_update_test_command:
            verify["docker_update"] = base_contract.docker_update_test_command
        if docker_imgs:
            verify["build_dockerfiles"] = "auto"
        if relock_cmd:
            verify["relock_command"] = relock_cmd
            evidence.append(f"relock_command detectado: {relock_cmd}")
        if base_contract.python_test_dir:
            verify["python_dir"] = base_contract.python_test_dir
        if base_contract.node_test_dirs:
            verify["node_dirs"] = list(base_contract.node_test_dirs)
        verify["idle_timeout"] = 900 if base_contract.heavy else 600
        verify["heavy"] = base_contract.heavy

    # --- groups ---
    groups = _detect_coupled_groups(canon_docker, deps)

    # --- components ---
    components: dict[str, dict[str, Any]] = {}
    for canon, img in sorted(canon_docker.items()):
        entry: dict[str, Any] = {}
        if img.digest_pinned:
            entry["digest"] = "auto"
        if canon in config_overrides:
            entry["config_overrides"] = config_overrides[canon]
        if entry:
            components[img.image] = entry

    # --- migrations ---
    migrations: list[dict[str, Any]] = []
    for canon, img in sorted(canon_docker.items()):
        if img.is_dev_service:
            continue
        if canon in {"postgres", "pgvector/pgvector", "postgis/postgis", "timescale/timescaledb"}:
            mig: dict[str, Any] = {
                "component": img.image,
                "trigger": "major",
                "strategy": "pg_dumpall_restore",
                "requires_downtime": True,
                "notes": "PGDATA es incompatible entre majors de PostgreSQL; ensayar dump -> restore.",
            }
            if "pgvector" in canon:
                mig["extensions"] = ["vector"]
            if runbook_ref:
                mig["runbook"] = runbook_ref
            migrations.append(mig)
        elif canon in {"dcm4che/dcm4chee-arc-psql", "dcm4che/slapd-dcm4chee"}:
            mig = {
                "component": img.image,
                "trigger": "minor",
                "requires_downtime": True,
                "notes": "Salto menor/mayor de DCM4CHEE requiere migración DDL Postgres y esquema LDAP.",
            }
            if runbook_ref:
                mig["runbook"] = runbook_ref
            migrations.append(mig)
        elif canon == "rabbitmq":
            mig = {
                "component": img.image,
                "trigger": "major",
                "strategy": "volume_upgrade_smoke",
                "requires_downtime": True,
                "notes": "Validar feature flags, arranque sobre volumen existente y quorum queues antes de saltar de major.",
            }
            if runbook_ref:
                mig["runbook"] = runbook_ref
            migrations.append(mig)
        elif canon in {"mysql", "mariadb", "mongo"}:
            mig = {
                "component": img.image,
                "trigger": "major",
                "strategy": "volume_upgrade_smoke",
                "requires_downtime": True,
                "notes": "Validar compatibilidad de volumen y planificar backup antes de saltar de major.",
            }
            if runbook_ref:
                mig["runbook"] = runbook_ref
            migrations.append(mig)

    # --- security ---
    security: dict[str, Any] = {
        "oci_scan": bool(canon_docker),
        "block_on": "none",
    }

    # --- release ---
    release = _detect_release_config(repo_path, base_contract.node_test_dirs, ci_info, git_info)

    # --- deploy ---
    hist_jobs = list(historical_jobs or [])
    deploy = _infer_deploy_config(
        repo_path,
        skip_tests=eff_skip,
        git_owners=git_owners,
        repo_name=name,
        ci_info=ci_info,
        git_info=git_info,
        historical_jobs=hist_jobs,
        evidence=evidence,
    )

    # Mine historical Hawkeye job failures for commentary warnings
    fail_counts: Counter[str] = Counter()
    pass_comps: set[str] = set()
    for j in hist_jobs:
        if j.get("kind") in ("update_batch", "test_only", "deploy", "release"):
            continue
        comp = str(j.get("component") or "").strip()
        if not comp:
            continue
        if j.get("status") in ("passed", "committed", "pr_opened", "merged", "deployed"):
            pass_comps.add(comp)
        elif j.get("status") == "failed":
            fail_counts[comp] += 1
    for flaky_comp, cnt in fail_counts.most_common(3):
        if cnt >= 2 and flaky_comp not in pass_comps:
            evidence.append(
                f"historial Hawkeye: '{flaky_comp}' registró {cnt} fallos previos de verificación (considerar pin o extra_test)"
            )

    # Assemble strict v2 payload and validate before returning!
    payload: dict[str, Any] = {
        "version": 2,
        "name": name,
        "role": role,
        "policy": policy,
        "verify": verify,
    }
    if groups:
        payload["groups"] = groups
    if components:
        payload["components"] = components
    if migrations:
        payload["migrations"] = migrations
    payload["security"] = security
    if release:
        payload["release"] = release
    payload["deploy"] = deploy
    if base_contract.notes:
        payload["notes"] = base_contract.notes
    if extra_pins:
        payload["pinned"] = extra_pins

    # Guarantee 100% strict schema compliance before writing a single byte
    HawkeyeYamlV2.model_validate(payload)

    schema_ref = default_schema_ref(schema_url)
    evidence_header = ""
    if evidence:
        evidence_header = "# Evidencia detectada automáticamente:\n" + "".join(
            f"#   - {item}\n" for item in dict.fromkeys(evidence)
        )
    header = (
        f"# yaml-language-server: $schema={schema_ref}\n"
        "# Contrato declarativo Hawkeye v2 (autogenerado — podés editarlo libremente).\n"
        "# Documentación: docs/CONTRATO.md\n"
        f"{evidence_header}"
    )
    return header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
