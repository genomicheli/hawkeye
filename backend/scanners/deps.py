from __future__ import annotations

import asyncio
import json
import re
import tomllib
from pathlib import Path
from typing import Any

import httpx
import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from backend.cache import HawkeyeCache
from backend.models import DependencyItem, RiskLevel
from backend.scanners.changelog import _get_github_token
from backend.scanners.discovery import DiscoveredProject, subproject_of, walk_project_files
from backend.scanners.npm_compat import satisfies_npm_range

REGISTRY_CACHE_TTL = 1800  # 30 minutes

SEMVER_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?)")


def _clean_version(raw: str) -> str | None:
    if not raw:
        return None
    raw = raw.strip()
    if raw.startswith(("workspace:", "file:", "git+", "http://", "https://", "github:")):
        return None
    if raw in ("*", "latest", "next"):
        return None
    m = SEMVER_EXTRACT_RE.search(raw)
    return m.group(1) if m else None


def _compare_versions(current: str, latest: str) -> tuple[str, RiskLevel]:
    try:
        v_cur = Version(current.lstrip("v"))
        v_lat = Version(latest.lstrip("v"))
    except InvalidVersion:
        if current == latest:
            return "up_to_date", "AL_DIA"
        return "unknown", "DESCONOCIDO"

    if v_lat <= v_cur:
        return "up_to_date", "AL_DIA"

    c_rel = v_cur.release
    l_rel = v_lat.release
    c0 = c_rel[0] if len(c_rel) > 0 else 0
    l0 = l_rel[0] if len(l_rel) > 0 else 0
    c1 = c_rel[1] if len(c_rel) > 1 else 0
    l1 = l_rel[1] if len(l_rel) > 1 else 0

    if l0 > c0:
        return "outdated", "ALTO"
    if l1 > c1:
        return "outdated", "MEDIO"
    return "outdated", "BAJO"


def _load_package_lock_versions(pkg_json: Path) -> dict[str, str]:
    """Load resolved direct versions from package-lock.json, pnpm-lock.yaml, or yarn.lock."""
    lock_path = pkg_json.parent / "package-lock.json"
    if lock_path.exists():
        try:
            data = json.loads(lock_path.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        versions: dict[str, str] = {}
        packages = data.get("packages")
        if isinstance(packages, dict):
            for key, info in packages.items():
                if not key.startswith("node_modules/"):
                    continue
                rel = key[len("node_modules/") :]
                if "node_modules/" in rel:
                    continue
                ver = info.get("version")
                if isinstance(ver, str):
                    versions[rel] = ver
        elif isinstance(data.get("dependencies"), dict):
            for name, info in data["dependencies"].items():
                if isinstance(info, dict) and isinstance(info.get("version"), str):
                    versions[name] = info["version"]
        if versions:
            return versions

    pnpm_lock = pkg_json.parent / "pnpm-lock.yaml"
    if pnpm_lock.exists():
        try:
            doc = yaml.safe_load(pnpm_lock.read_text(encoding="utf-8"))
        except Exception:
            doc = None
        if isinstance(doc, dict):
            versions = {}
            root_imp = (doc.get("importers") or {}).get(".") if isinstance(doc.get("importers"), dict) else doc
            if isinstance(root_imp, dict):
                for sec in ("dependencies", "devDependencies"):
                    sec_map = root_imp.get(sec)
                    if not isinstance(sec_map, dict):
                        continue
                    for name, val in sec_map.items():
                        raw_v = val.get("version") if isinstance(val, dict) else val
                        if isinstance(raw_v, str):
                            clean_v = _clean_version(raw_v.split("(", 1)[0])
                            if clean_v:
                                versions[str(name)] = clean_v
            if versions:
                return versions

    yarn_lock = pkg_json.parent / "yarn.lock"
    if yarn_lock.exists():
        try:
            raw_txt = yarn_lock.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            raw_txt = ""
        versions = {}
        cur_names: list[str] = []
        for line in raw_txt.splitlines():
            if not line or line.startswith("#"):
                continue
            if not line[0].isspace() and line.rstrip().endswith(":"):
                cur_names = []
                header = line.rstrip()[:-1]
                for part in header.split(","):
                    tok = part.strip().strip('"').strip("'")
                    if not tok:
                        continue
                    at_idx = tok.rfind("@")
                    if at_idx > 0:
                        pkg_name = tok[:at_idx].split("@npm:")[0]
                        if pkg_name:
                            cur_names.append(pkg_name)
            elif cur_names:
                m_ver = re.match(r'^\s+version(?::|\s+)\s*"?([^"\s]+)"?', line)
                if m_ver:
                    clean_v = _clean_version(m_ver.group(1))
                    if clean_v:
                        for n in cur_names:
                            versions.setdefault(n, clean_v)
                    cur_names = []
        if versions:
            return versions

    return {}


def _parse_package_json(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []

    lock_versions = _load_package_lock_versions(path)
    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DependencyItem] = []

    for section, is_dev in (("dependencies", False), ("devDependencies", True)):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str):
                continue
            locked = lock_versions.get(name)
            cur = locked or _clean_version(spec)
            if not cur:
                continue
            items.append(
                DependencyItem(
                    name=name,
                    ecosystem="npm",
                    current_version=cur,
                    spec_raw=spec,
                    is_dev=is_dev,
                    manifest_file=rel_manifest,
                    subproject=sub,
                    registry_url=f"https://www.npmjs.com/package/{name}",
                )
            )
    return items


def _parse_pep_requirement(line: str) -> tuple[str, str, str] | None:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http://", "https://")):
        return None
    try:
        req = Requirement(line)
    except Exception:
        return None

    ver: str | None = None
    for spec in req.specifier:
        if spec.operator in ("==", "===", "~=", ">="):
            ver = spec.version.rstrip(".*")
            if spec.operator == "==":
                break
    if not ver:
        ver = _clean_version(str(req.specifier))
    if not ver:
        return None
    return req.name, ver, str(req.specifier) or line


def _load_python_lock_versions(pyproject_path: Path) -> dict[str, str]:
    """Read locked PyPI versions from sibling uv.lock or poetry.lock."""
    for fname in ("uv.lock", "poetry.lock"):
        lp = pyproject_path.parent / fname
        if not lp.is_file():
            continue
        try:
            doc = tomllib.loads(lp.read_text(encoding="utf-8"))
        except Exception:
            continue
        pkgs = doc.get("package")
        if not isinstance(pkgs, list):
            continue
        versions: dict[str, str] = {}
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            name, ver = pkg.get("name"), pkg.get("version")
            if isinstance(name, str) and isinstance(ver, str):
                versions[name.lower().replace("_", "-")] = ver
        if versions:
            return versions
    return {}


def _parse_pyproject_toml(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []

    lock_versions = _load_python_lock_versions(path)
    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DependencyItem] = []

    def _add_pep(raw_req: str, is_dev: bool) -> None:
        parsed = _parse_pep_requirement(raw_req)
        if not parsed:
            # Even if specifier has no pinned number (e.g. `fastapi`), resolve via uv.lock/poetry.lock
            try:
                req = Requirement(raw_req.split("#", 1)[0].strip())
            except Exception:
                return
            locked = lock_versions.get(req.name.lower().replace("_", "-"))
            if not locked:
                return
            name, ver, spec_raw = req.name, locked, str(req.specifier) or req.name
        else:
            name, ver, spec_raw = parsed
            locked = lock_versions.get(name.lower().replace("_", "-"))
            if locked and not spec_raw.startswith("=="):
                ver = locked
        items.append(
            DependencyItem(
                name=name,
                ecosystem="PyPI",
                current_version=ver,
                spec_raw=spec_raw,
                is_dev=is_dev,
                manifest_file=rel_manifest,
                subproject=sub,
                registry_url=f"https://pypi.org/project/{name}/",
            )
        )

    proj = data.get("project", {})
    if isinstance(proj, dict):
        for raw_req in proj.get("dependencies", []) or []:
            if isinstance(raw_req, str):
                _add_pep(raw_req, False)

        opt = proj.get("optional-dependencies", {}) or {}
        if isinstance(opt, dict):
            for group_name, reqs in opt.items():
                is_dev = group_name.lower() in ("dev", "test", "tests", "lint", "docs")
                for raw_req in reqs or []:
                    if isinstance(raw_req, str):
                        _add_pep(raw_req, is_dev)

    # PEP 735 / uv [dependency-groups]
    dep_groups = data.get("dependency-groups", {})
    if isinstance(dep_groups, dict):
        for group_name, reqs in dep_groups.items():
            is_dev = group_name.lower() in ("dev", "test", "tests", "lint", "docs")
            for raw_req in reqs or []:
                if isinstance(raw_req, str):
                    _add_pep(raw_req, is_dev)

    # Poetry [tool.poetry.dependencies] & [tool.poetry.group.*.dependencies]
    poetry = (data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        def _add_poetry_map(dep_map: object, is_dev: bool) -> None:
            if not isinstance(dep_map, dict):
                return
            for pkg_name, raw_spec in dep_map.items():
                if str(pkg_name).lower() == "python":
                    continue
                spec_str = raw_spec if isinstance(raw_spec, str) else (
                    raw_spec.get("version") if isinstance(raw_spec, dict) else None
                )
                if not isinstance(spec_str, str):
                    continue
                locked = lock_versions.get(str(pkg_name).lower().replace("_", "-"))
                ver = locked or _clean_version(spec_str)
                if not ver:
                    continue
                items.append(
                    DependencyItem(
                        name=str(pkg_name),
                        ecosystem="PyPI",
                        current_version=ver,
                        spec_raw=spec_str,
                        is_dev=is_dev,
                        manifest_file=rel_manifest,
                        subproject=sub,
                        registry_url=f"https://pypi.org/project/{pkg_name}/",
                    )
                )

        _add_poetry_map(poetry.get("dependencies"), False)
        _add_poetry_map(poetry.get("dev-dependencies"), True)
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for grp_name, grp_cfg in groups.items():
                if isinstance(grp_cfg, dict):
                    _add_poetry_map(
                        grp_cfg.get("dependencies"),
                        grp_name.lower() in ("dev", "test", "tests", "lint", "docs"),
                    )

    return items


def _parse_requirements_txt(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception:
        return []

    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    is_dev = "dev" in path.name.lower() or "test" in path.name.lower()
    items: list[DependencyItem] = []

    for line in lines:
        parsed = _parse_pep_requirement(line)
        if parsed:
            name, ver, spec_raw = parsed
            items.append(
                DependencyItem(
                    name=name,
                    ecosystem="PyPI",
                    current_version=ver,
                    spec_raw=spec_raw,
                    is_dev=is_dev,
                    manifest_file=rel_manifest,
                    subproject=sub,
                    registry_url=f"https://pypi.org/project/{name}/",
                )
            )
    return items


def _parse_go_mod(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return []
    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DependencyItem] = []
    in_require = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and not line.endswith("("):
            line = line[len("require ") :].strip()
        elif not in_require:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            items.append(
                DependencyItem(
                    name=parts[0],
                    ecosystem="Go",
                    current_version=parts[1].lstrip("v"),
                    spec_raw=parts[1],
                    is_dev=False,
                    manifest_file=rel_manifest,
                    subproject=sub,
                    registry_url=f"https://pkg.go.dev/{parts[0]}",
                )
            )
    return items


def _load_cargo_lock_versions(cargo_toml: Path) -> dict[str, str]:
    lp = cargo_toml.parent / "Cargo.lock"
    if not lp.is_file():
        return {}
    try:
        doc = tomllib.loads(lp.read_text(encoding="utf-8"))
    except Exception:
        return {}
    versions: dict[str, str] = {}
    for pkg in doc.get("package") or []:
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
            versions.setdefault(pkg["name"], pkg["version"])
    return versions


def _parse_cargo_toml(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    lock_versions = _load_cargo_lock_versions(path)
    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DependencyItem] = []

    sections: list[tuple[object, bool]] = [
        (data.get("dependencies"), False),
        (data.get("dev-dependencies"), True),
        (data.get("build-dependencies"), True),
    ]
    ws = data.get("workspace")
    if isinstance(ws, dict):
        sections.append((ws.get("dependencies"), False))

    for sec, is_dev in sections:
        if not isinstance(sec, dict):
            continue
        for crate_name, raw_spec in sec.items():
            if isinstance(raw_spec, str):
                spec_str = raw_spec
            elif isinstance(raw_spec, dict):
                if raw_spec.get("path") or raw_spec.get("git"):
                    continue
                spec_str = raw_spec.get("version")
            else:
                continue
            if not isinstance(spec_str, str):
                continue
            ver = lock_versions.get(str(crate_name)) or _clean_version(spec_str)
            if not ver:
                continue
            items.append(
                DependencyItem(
                    name=str(crate_name),
                    ecosystem="Cargo",
                    current_version=ver,
                    spec_raw=spec_str,
                    is_dev=is_dev,
                    manifest_file=rel_manifest,
                    subproject=sub,
                    registry_url=f"https://crates.io/crates/{crate_name}",
                )
            )
    return items


GH_ACTION_USES_RE = re.compile(
    r"""^\s*-?\s*uses:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^\s@'"]+)?@([^\s#'"]+)["']?(?:\s*#\s*(v?\d+(?:\.\d+)*))?"""
)
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _parse_github_actions(project: DiscoveredProject, path: Path) -> list[DependencyItem]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []
    rel_manifest = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DependencyItem] = []
    seen_in_file: set[tuple[str, str]] = set()
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        m = GH_ACTION_USES_RE.match(line)
        if not m:
            continue
        repo_slug, ref, comment_ver = m.group(1), m.group(2), m.group(3)
        if ref.startswith("$"):
            continue
        if SHA40_RE.fullmatch(ref):
            if not comment_ver:
                continue
            cur = comment_ver
            spec_raw = f"@{ref[:10]} ({comment_ver})"
        elif re.fullmatch(r"v?\d+(?:\.\d+){0,2}", ref):
            cur = ref
            spec_raw = f"@{ref}"
        else:
            continue
        if (repo_slug.lower(), cur) in seen_in_file:
            continue
        seen_in_file.add((repo_slug.lower(), cur))
        items.append(
            DependencyItem(
                name=repo_slug,
                ecosystem="GitHub Actions",
                current_version=cur,
                spec_raw=spec_raw,
                is_dev=True,
                manifest_file=rel_manifest,
                subproject=sub,
                registry_url=f"https://github.com/{repo_slug}/releases",
            )
        )
    return items


def _map_npm_lock_parents(packages: dict[str, Any]) -> dict[str, str]:
    """Map transitive npm package name (lowercased) -> root direct dependency that pulls it in."""
    root = packages.get("")
    if not isinstance(root, dict):
        return {}
    direct_roots: list[str] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        sec = root.get(section)
        if isinstance(sec, dict):
            direct_roots.extend(str(k) for k in sec.keys())
    if not direct_roots:
        return {}

    adj: dict[str, list[str]] = {}
    for pkg_path, info in packages.items():
        if not pkg_path or "node_modules/" not in pkg_path or not isinstance(info, dict):
            continue
        leaf = pkg_path.rsplit("node_modules/", 1)[-1].lower()
        if not leaf:
            continue
        children = adj.setdefault(leaf, [])
        for section in ("dependencies", "optionalDependencies"):
            sec = info.get(section)
            if isinstance(sec, dict):
                for child in sec.keys():
                    cl = str(child).lower()
                    if cl not in children:
                        children.append(cl)

    parent_map: dict[str, str] = {}
    queue: list[tuple[str, str]] = []
    seen_roots = {r.lower() for r in direct_roots}
    for root_name in direct_roots:
        for child in adj.get(root_name.lower(), []):
            if child not in seen_roots and child not in parent_map:
                parent_map[child] = root_name
                queue.append((child, root_name))
    while queue:
        cur, origin = queue.pop(0)
        for nxt in adj.get(cur, []):
            if nxt not in seen_roots and nxt not in parent_map:
                parent_map[nxt] = origin
                queue.append((nxt, origin))
    return parent_map


def _map_toml_lock_parents(
    pkg_list: list[Any], direct_by_norm: dict[str, str]
) -> dict[str, str]:
    """Map transitive uv.lock / poetry.lock / Cargo.lock package (normalized) -> direct parent name."""
    if not direct_by_norm:
        return {}
    adj: dict[str, list[str]] = {}
    for pkg in pkg_list:
        if not isinstance(pkg, dict):
            continue
        raw_name = pkg.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            continue
        src = raw_name.lower().replace("_", "-")
        children = adj.setdefault(src, [])
        raw_deps = pkg.get("dependencies")
        if isinstance(raw_deps, dict):
            for k in raw_deps.keys():
                c = str(k).lower().replace("_", "-")
                if c not in children:
                    children.append(c)
        elif isinstance(raw_deps, list):
            for entry in raw_deps:
                if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                    c = entry["name"].lower().replace("_", "-")
                    if c not in children:
                        children.append(c)
                elif isinstance(entry, str) and entry.strip():
                    c = entry.strip().split()[0].lower().replace("_", "-")
                    if c not in children:
                        children.append(c)

    parent_map: dict[str, str] = {}
    queue: list[tuple[str, str]] = []
    for norm_root, orig_name in direct_by_norm.items():
        for child in adj.get(norm_root, []):
            if child not in direct_by_norm and child not in parent_map:
                parent_map[child] = orig_name
                queue.append((child, orig_name))
    while queue:
        cur, origin = queue.pop(0)
        for nxt in adj.get(cur, []):
            if nxt not in direct_by_norm and nxt not in parent_map:
                parent_map[nxt] = origin
                queue.append((nxt, origin))
    return parent_map


def parse_lockfile_transitive_packages(
    project: DiscoveredProject, direct_deps: list[DependencyItem]
) -> list[dict[str, str | None]]:
    """Extract resolved transitive packages from lockfiles with their root direct parent package."""
    direct_keys: set[tuple[str | None, str, str, str]] = {
        (
            d.subproject,
            d.ecosystem,
            d.name.lower().replace("_", "-"),
            d.current_version,
        )
        for d in direct_deps
    }
    direct_names_by_scope: dict[tuple[str | None, str], dict[str, str]] = {}
    for d in direct_deps:
        direct_names_by_scope.setdefault((d.subproject, d.ecosystem), {})[
            d.name.lower().replace("_", "-")
        ] = d.name

    files = walk_project_files(project.path)
    transitive: list[dict[str, str | None]] = []
    seen: set[tuple[str | None, str, str, str]] = set()

    for f in sorted(files):
        rel = str(f.relative_to(project.path))
        sub = subproject_of(project, f)

        if f.name == "package-lock.json":
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue

            packages = data.get("packages")
            if isinstance(packages, dict):
                npm_parents = _map_npm_lock_parents(packages)
                for pkg_path, info in packages.items():
                    if not pkg_path or "node_modules/" not in pkg_path:
                        continue
                    if not isinstance(info, dict):
                        continue
                    ver = info.get("version")
                    if not isinstance(ver, str) or not ver:
                        continue
                    # Extract leaf package name (handling scoped @org/pkg and nested node_modules)
                    leaf = pkg_path.rsplit("node_modules/", 1)[-1]
                    if not leaf:
                        continue
                    norm_key = (sub, "npm", leaf.lower(), ver)
                    if norm_key in direct_keys or norm_key in seen:
                        continue
                    seen.add(norm_key)
                    transitive.append(
                        {
                            "ecosystem": "npm",
                            "name": leaf,
                            "version": ver,
                            "manifest_file": rel,
                            "subproject": sub,
                            "parent_package": npm_parents.get(leaf.lower()),
                        }
                    )

        elif re.match(r"^requirements.*\.lock$", f.name):
            try:
                lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            for raw in lines:
                parsed = _parse_pep_requirement(raw)
                if not parsed:
                    continue
                name, ver, _ = parsed
                norm_key = (sub, "PyPI", name.lower().replace("_", "-"), ver)
                if norm_key in direct_keys or norm_key in seen:
                    continue
                seen.add(norm_key)
                transitive.append(
                    {
                        "ecosystem": "PyPI",
                        "name": name,
                        "version": ver,
                        "manifest_file": rel,
                        "subproject": sub,
                    }
                )

        elif f.name in ("uv.lock", "poetry.lock"):
            try:
                doc = tomllib.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            pkg_rows = doc.get("package") or []
            py_parents = _map_toml_lock_parents(
                pkg_rows, direct_names_by_scope.get((sub, "PyPI"), {})
            )
            for pkg in pkg_rows:
                if not isinstance(pkg, dict):
                    continue
                name, ver = pkg.get("name"), pkg.get("version")
                if not (isinstance(name, str) and isinstance(ver, str)):
                    continue
                norm_name = name.lower().replace("_", "-")
                norm_key = (sub, "PyPI", norm_name, ver)
                if norm_key in direct_keys or norm_key in seen:
                    continue
                seen.add(norm_key)
                transitive.append(
                    {
                        "ecosystem": "PyPI",
                        "name": name,
                        "version": ver,
                        "manifest_file": rel,
                        "subproject": sub,
                        "parent_package": py_parents.get(norm_name),
                    }
                )

        elif f.name == "Cargo.lock":
            try:
                doc = tomllib.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            pkg_rows = doc.get("package") or []
            cargo_parents = _map_toml_lock_parents(
                pkg_rows, direct_names_by_scope.get((sub, "Cargo"), {})
            )
            for pkg in pkg_rows:
                if not isinstance(pkg, dict):
                    continue
                name, ver = pkg.get("name"), pkg.get("version")
                if not (isinstance(name, str) and isinstance(ver, str)):
                    continue
                norm_name = name.lower().replace("_", "-")
                norm_key = (sub, "Cargo", norm_name, ver)
                if norm_key in direct_keys or norm_key in seen:
                    continue
                seen.add(norm_key)
                transitive.append(
                    {
                        "ecosystem": "Cargo",
                        "name": name,
                        "version": ver,
                        "manifest_file": rel,
                        "subproject": sub,
                        "parent_package": cargo_parents.get(norm_name),
                    }
                )

        elif f.name == "pnpm-lock.yaml":
            try:
                doc = yaml.safe_load(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            pkgs = doc.get("packages") if isinstance(doc, dict) else None
            if isinstance(pkgs, dict):
                for raw_key in pkgs.keys():
                    if not isinstance(raw_key, str):
                        continue
                    k = raw_key.lstrip("/").split("(", 1)[0]
                    at_idx = k.rfind("@")
                    if at_idx <= 0:
                        continue
                    name, ver = k[:at_idx], _clean_version(k[at_idx + 1 :])
                    if not (name and ver):
                        continue
                    norm_key = (sub, "npm", name.lower(), ver)
                    if norm_key in direct_keys or norm_key in seen:
                        continue
                    seen.add(norm_key)
                    transitive.append(
                        {
                            "ecosystem": "npm",
                            "name": name,
                            "version": ver,
                            "manifest_file": rel,
                            "subproject": sub,
                        }
                    )

    return transitive


def parse_project_dependencies(project: DiscoveredProject) -> list[DependencyItem]:
    """Parse all supported dependency manifests in a project."""
    files = walk_project_files(project.path)
    items: list[DependencyItem] = []
    seen_keys: set[tuple[str | None, str, str, str]] = set()

    # Sort so pyproject.toml is parsed before requirements*.txt in the same folder
    def _sort_key(p: Path) -> tuple[int, str]:
        if p.name == "pyproject.toml":
            return (0, str(p))
        if p.name == "package.json":
            return (1, str(p))
        return (2, str(p))

    for f in sorted(files, key=_sort_key):
        parsed: list[DependencyItem] = []
        if f.name == "package.json":
            parsed = _parse_package_json(project, f)
        elif f.name == "pyproject.toml":
            parsed = _parse_pyproject_toml(project, f)
        elif re.match(r"^requirements.*\.txt$", f.name):
            parsed = _parse_requirements_txt(project, f)
        elif f.name == "go.mod":
            parsed = _parse_go_mod(project, f)
        elif f.name == "Cargo.toml":
            parsed = _parse_cargo_toml(project, f)
        elif (
            f.suffix.lower() in (".yml", ".yaml")
            and f.parent.name == "workflows"
            and f.parent.parent.name == ".github"
        ):
            parsed = _parse_github_actions(project, f)

        for dep in parsed:
            dedup_scope = str(f) if dep.ecosystem == "GitHub Actions" else str(f.parent)
            dedup_key = (
                dep.subproject,
                dep.ecosystem,
                dep.name.lower().replace("_", "-"),
                dedup_scope,
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            items.append(dep)

    return items


def pick_candidate_versions(
    current: str,
    stable_versions: list[str],
    published_map: dict[str, str] | None = None,
    limit: int = 8,
) -> tuple[list[str], dict[str, str]]:
    """Select up to `limit` newer stable candidate versions sorted descending,
    always preserving latest overall, highest same-major, highest same-minor,
    and highest of any intermediate majors so users can pick safe upgrade targets."""
    try:
        v_cur = Version(current.lstrip("v"))
    except InvalidVersion:
        return [], {}

    parsed_newer: list[tuple[Version, str]] = []
    seen_ver: set[str] = set()
    for raw in stable_versions:
        if raw in seen_ver:
            continue
        try:
            v = Version(raw.lstrip("v"))
        except InvalidVersion:
            continue
        if v.is_prerelease or v.is_devrelease:
            continue
        if v > v_cur:
            seen_ver.add(raw)
            parsed_newer.append((v, raw))

    if not parsed_newer:
        return [], {}

    parsed_newer.sort(key=lambda pair: pair[0], reverse=True)
    cur_rel = v_cur.release
    cur_maj = cur_rel[0] if len(cur_rel) > 0 else 0
    cur_min = cur_rel[1] if len(cur_rel) > 1 else 0

    chosen: list[tuple[Version, str]] = []
    chosen_raw: set[str] = set()

    def _add(pair: tuple[Version, str]) -> None:
        if pair[1] not in chosen_raw:
            chosen_raw.add(pair[1])
            chosen.append(pair)

    # 1. Absolute latest
    _add(parsed_newer[0])

    # 2. Highest per major (ensures same-major and intermediate majors are always selectable)
    seen_majors: set[int] = {parsed_newer[0][0].release[0] if parsed_newer[0][0].release else 0}
    for pair in parsed_newer:
        maj = pair[0].release[0] if pair[0].release else 0
        if maj not in seen_majors:
            seen_majors.add(maj)
            _add(pair)

    # 3. Highest in same minor (latest patch)
    for pair in parsed_newer:
        rel = pair[0].release
        if len(rel) >= 2 and rel[0] == cur_maj and rel[1] == cur_min:
            _add(pair)
            break

    # 4. Fill remaining slots with most recent newer releases
    for pair in parsed_newer:
        if len(chosen) >= limit:
            break
        _add(pair)

    chosen.sort(key=lambda pair: pair[0], reverse=True)
    ver_list = [raw for _, raw in chosen[:limit]]
    pub_out: dict[str, str] = {}
    if published_map:
        for v in ver_list:
            ts = published_map.get(v)
            if ts:
                pub_out[v] = ts
    return ver_list, pub_out


async def _fetch_pypi_meta(
    client: httpx.AsyncClient, cache: HawkeyeCache, name: str
) -> dict[str, object] | None:
    norm = name.lower().replace("_", "-")
    cache_key = f"pypi:latest:{norm}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and "versions" in cached:
        return cached

    try:
        resp = await client.get(f"https://pypi.org/pypi/{norm}/json", timeout=10.0)
        if resp.status_code != 200:
            return None
        data = resp.json()
        latest = data.get("info", {}).get("version")
        stable_versions: list[str] = []
        times: dict[str, str] = {}
        yanked_versions: dict[str, str] = {}
        for rel_ver, files in (data.get("releases") or {}).items():
            if not files or not isinstance(files, list):
                continue
            dict_files = [f for f in files if isinstance(f, dict)]
            if dict_files and all(bool(f.get("yanked")) for f in dict_files):
                reason = next(
                    (str(f.get("yanked_reason") or "").strip() for f in dict_files if f.get("yanked_reason")),
                    "Versión retirada (yanked) en PyPI",
                )
                yanked_versions[rel_ver] = reason
                continue
            try:
                v = Version(rel_ver)
                if v.is_prerelease or v.is_devrelease:
                    continue
            except InvalidVersion:
                continue
            stable_versions.append(rel_ver)
            # Earliest non-yanked upload timestamp for that release
            upload_ts = sorted(
                str(f.get("upload_time_iso_8601"))
                for f in dict_files
                if f.get("upload_time_iso_8601")
            )
            if upload_ts:
                times[rel_ver] = upload_ts[0]

        if latest:
            try:
                if Version(latest).is_prerelease and stable_versions:
                    latest = max(stable_versions, key=lambda x: Version(x))
            except InvalidVersion:
                pass
        elif stable_versions:
            latest = max(stable_versions, key=lambda x: Version(x))

        reqs = data.get("info", {}).get("requires_dist") or []
        payload: dict[str, object] = {
            "version": latest,
            "requires_dist": reqs,
            "versions": stable_versions,
            "times": times,
            "yanked_versions": yanked_versions,
        }
        cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
        return payload
    except Exception:
        return None


async def _fetch_latest_pypi(
    client: httpx.AsyncClient, cache: HawkeyeCache, name: str
) -> str | None:
    meta = await _fetch_pypi_meta(client, cache, name)
    if not meta:
        return None
    ver = meta.get("version")
    return str(ver) if isinstance(ver, str) else None


async def _fetch_npm_meta(
    client: httpx.AsyncClient, cache: HawkeyeCache, name: str
) -> dict[str, object] | None:
    cache_key = f"npm:latest:{name}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and "versions" in cached:
        return cached

    try:
        encoded = name.replace("/", "%2F")
        resp = await client.get(
            f"https://registry.npmjs.org/{encoded}",
            headers={"Accept": "application/vnd.npm.install-v1+json"},
            timeout=10.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            latest = (data.get("dist-tags") or {}).get("latest")
            versions_obj = data.get("versions") or {}
            stable_versions = [
                str(v)
                for v in versions_obj.keys()
                if isinstance(v, str) and "-" not in v
            ]
            deprecated_versions: dict[str, str] = {}
            for v_key, v_info in versions_obj.items():
                if isinstance(v_key, str) and isinstance(v_info, dict) and v_info.get("deprecated"):
                    deprecated_versions[v_key] = str(v_info["deprecated"]).strip()[:240]
            if not latest and stable_versions:
                latest = stable_versions[-1]
            payload: dict[str, object] = {
                "version": latest,
                "versions": stable_versions,
                "times": {},
                "deprecated_versions": deprecated_versions,
            }
            cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
            return payload

        # Fallback to /latest if install-v1 returned non-200
        resp2 = await client.get(
            f"https://registry.npmjs.org/{encoded}/latest",
            headers={"Accept": "application/json"},
            timeout=10.0,
        )
        if resp2.status_code == 200:
            latest = resp2.json().get("version")
            payload = {
                "version": latest,
                "versions": [latest] if latest else [],
                "times": {},
            }
            cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
            return payload
    except Exception:
        return None
    return None


async def _fetch_npm_times(
    client: httpx.AsyncClient, cache: HawkeyeCache, name: str
) -> dict[str, str]:
    """Fetch per-version publish timestamps from npm registry (cached, called only for outdated pkgs)."""
    cache_key = f"npm:times:{name}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict):
        return {str(k): str(v) for k, v in cached.items()}
    try:
        encoded = name.replace("/", "%2F")
        resp = await client.get(
            f"https://registry.npmjs.org/{encoded}",
            headers={"Accept": "application/json"},
            timeout=12.0,
        )
        if resp.status_code != 200:
            return {}
        raw_time = resp.json().get("time") or {}
        if not isinstance(raw_time, dict):
            return {}
        times = {
            str(k): str(v)
            for k, v in raw_time.items()
            if k not in ("created", "modified") and isinstance(v, str)
        }
        cache.set_kv(cache_key, times, REGISTRY_CACHE_TTL)
        return times
    except Exception:
        return {}


async def _fetch_latest_npm(
    client: httpx.AsyncClient, cache: HawkeyeCache, name: str
) -> str | None:
    meta = await _fetch_npm_meta(client, cache, name)
    if not meta:
        return None
    ver = meta.get("version")
    return str(ver) if isinstance(ver, str) else None


async def _fetch_go_meta(
    client: httpx.AsyncClient, cache: HawkeyeCache, mod_path: str
) -> dict[str, object] | None:
    """Query proxy.golang.org for Go module versions, respecting Go /vN semantic import paths."""
    cache_key = f"go:latest:{mod_path}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and "versions" in cached:
        return cached

    escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), mod_path)
    m_major = re.search(r"/v(\d+)$", mod_path)
    required_major = int(m_major.group(1)) if m_major and int(m_major.group(1)) >= 2 else None

    try:
        versions: list[str] = []
        times: dict[str, str] = {}
        resp_list = await client.get(f"https://proxy.golang.org/{escaped}/@v/list", timeout=10.0)
        if resp_list.status_code == 200:
            for line in resp_list.text.splitlines():
                raw = line.strip().lstrip("v")
                if not raw or "-" in raw:
                    continue
                try:
                    v = Version(raw)
                except InvalidVersion:
                    continue
                if v.is_prerelease or v.is_devrelease:
                    continue
                maj = v.release[0] if v.release else 0
                if required_major is not None and maj != required_major:
                    continue
                if required_major is None and maj >= 2:
                    continue
                versions.append(raw)

        latest: str | None = None
        resp_lat = await client.get(f"https://proxy.golang.org/{escaped}/@latest", timeout=10.0)
        if resp_lat.status_code == 200:
            data = resp_lat.json()
            raw_v = str(data.get("Version") or "").lstrip("v")
            raw_t = data.get("Time")
            if raw_v and "-" not in raw_v:
                try:
                    v = Version(raw_v)
                    maj = v.release[0] if v.release else 0
                    if (required_major is not None and maj == required_major) or (
                        required_major is None and maj < 2
                    ):
                        latest = raw_v
                        if raw_v not in versions:
                            versions.append(raw_v)
                        if isinstance(raw_t, str) and raw_t:
                            times[raw_v] = raw_t
                except InvalidVersion:
                    pass

        if not latest and versions:
            latest = max(versions, key=lambda x: Version(x))
        if not latest:
            return None
        payload: dict[str, object] = {"version": latest, "versions": versions, "times": times}
        cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
        return payload
    except Exception:
        return None


async def _fetch_cargo_meta(
    client: httpx.AsyncClient, cache: HawkeyeCache, crate_name: str
) -> dict[str, object] | None:
    """Query crates.io API for non-yanked stable Rust crate versions and publish dates."""
    cache_key = f"cargo:latest:{crate_name}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and "versions" in cached:
        return cached
    try:
        resp = await client.get(
            f"https://crates.io/api/v1/crates/{crate_name}",
            headers={"User-Agent": "Hawkeye-Dependency-Monitor/2.0 (+local)"},
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        stable: list[str] = []
        times: dict[str, str] = {}
        yanked_versions: dict[str, str] = {}
        for row in data.get("versions") or []:
            if not isinstance(row, dict):
                continue
            num = str(row.get("num") or "")
            if row.get("yanked"):
                if num:
                    yanked_versions[num] = "Versión retirada (yanked) en crates.io"
                continue
            if not num or "-" in num:
                continue
            try:
                v = Version(num)
                if v.is_prerelease or v.is_devrelease:
                    continue
            except InvalidVersion:
                continue
            stable.append(num)
            if isinstance(row.get("created_at"), str):
                times[num] = row["created_at"]
        if not stable:
            return None
        latest = max(stable, key=lambda x: Version(x))
        payload: dict[str, object] = {
            "version": latest,
            "versions": stable,
            "times": times,
            "yanked_versions": yanked_versions,
        }
        cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
        return payload
    except Exception:
        return None


async def _fetch_github_action_meta(
    client: httpx.AsyncClient, cache: HawkeyeCache, repo_slug: str
) -> dict[str, object] | None:
    """Query official GitHub Releases for an Action repo (e.g. actions/checkout)."""
    cache_key = f"gha:latest:{repo_slug.lower()}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and "versions" in cached:
        return cached
    try:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "Hawkeye/2.0"}
        tok = _get_github_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        resp = await client.get(
            f"https://api.github.com/repos/{repo_slug}/releases?per_page=25",
            headers=headers,
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        rows = resp.json()
        if not isinstance(rows, list):
            return None
        stable: list[str] = []
        times: dict[str, str] = {}
        for r in rows:
            if not isinstance(r, dict) or r.get("draft") or r.get("prerelease"):
                continue
            tag = str(r.get("tag_name") or "").strip()
            if not tag or not re.fullmatch(r"v?\d+(?:\.\d+){0,2}", tag):
                continue
            try:
                v = Version(tag.lstrip("v"))
                if v.is_prerelease or v.is_devrelease:
                    continue
            except InvalidVersion:
                continue
            stable.append(tag)
            pub = r.get("published_at")
            if isinstance(pub, str) and pub:
                times[tag] = pub
        if not stable:
            return None
        latest = max(stable, key=lambda x: Version(x.lstrip("v")))
        payload: dict[str, object] = {"version": latest, "versions": stable, "times": times}
        cache.set_kv(cache_key, payload, REGISTRY_CACHE_TTL)
        return payload
    except Exception:
        return None


async def resolve_github_action_commit_sha(
    repo_slug: str, tag: str, client: httpx.AsyncClient | None = None
) -> str | None:
    """Resolve a GitHub Action release/tag (e.g. `v6` or `v6.0.0`) to its underlying 40-char commit SHA.
    Dereferences annotated tags via GitHub Git Data API so SHA-pinned workflows stay immutable."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Hawkeye/2.0"}
    tok = _get_github_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    own_client = client is None
    http = client or httpx.AsyncClient(follow_redirects=True, timeout=12.0)

    async def _peel_tag(tag_name: str) -> str | None:
        resp = await http.get(
            f"https://api.github.com/repos/{repo_slug}/git/ref/tags/{tag_name}",
            headers=headers,
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        obj = (resp.json() or {}).get("object") or {}
        for _ in range(3):
            otype = obj.get("type")
            sha = str(obj.get("sha") or "")
            if otype == "commit" and SHA40_RE.fullmatch(sha):
                return sha.lower()
            if otype == "tag" and obj.get("url"):
                t_resp = await http.get(str(obj["url"]), headers=headers, timeout=10.0)
                if t_resp.status_code != 200:
                    return None
                obj = (t_resp.json() or {}).get("object") or {}
                continue
            break
        return None

    try:
        candidates = [tag]
        if tag.startswith("v"):
            candidates.append(tag[1:])
        else:
            candidates.append(f"v{tag}")
        for cand in candidates:
            sha = await _peel_tag(cand)
            if sha:
                return sha

        # Fallback: if major-only tag (e.g. `v6`) isn't a git ref, resolve the newest official release in that major
        if "." not in tag.lstrip("v") and tag.lstrip("v").isdigit():
            want_maj = int(tag.lstrip("v"))
            r_resp = await http.get(
                f"https://api.github.com/repos/{repo_slug}/releases?per_page=25",
                headers=headers,
                timeout=10.0,
            )
            if r_resp.status_code == 200 and isinstance(r_resp.json(), list):
                matching: list[tuple[Version, str]] = []
                for rel in r_resp.json():
                    if not isinstance(rel, dict) or rel.get("draft") or rel.get("prerelease"):
                        continue
                    tname = str(rel.get("tag_name") or "").strip()
                    try:
                        vv = Version(tname.lstrip("v"))
                    except InvalidVersion:
                        continue
                    if vv.release and vv.release[0] == want_maj:
                        matching.append((vv, tname))
                if matching:
                    matching.sort(key=lambda x: x[0], reverse=True)
                    return await _peel_tag(matching[0][1])
        return None
    except Exception:
        return None
    finally:
        if own_client:
            await http.aclose()


async def enrich_dependencies_latest(
    deps: list[DependencyItem], client: httpx.AsyncClient, cache: HawkeyeCache
) -> None:
    """Resolve latest registry versions, upgrade candidates, and publish timestamps concurrently."""
    if not deps:
        return

    sem = asyncio.Semaphore(12)
    unique_lookups: dict[tuple[str, str], dict[str, object] | None] = {}
    for d in deps:
        if d.ecosystem in ("PyPI", "npm", "Go", "Cargo", "GitHub Actions"):
            unique_lookups[(d.ecosystem, d.name)] = None

    async def _lookup(eco: str, name: str) -> None:
        async with sem:
            if eco == "PyPI":
                meta = await _fetch_pypi_meta(client, cache, name)
            elif eco == "npm":
                meta = await _fetch_npm_meta(client, cache, name)
            elif eco == "Go":
                meta = await _fetch_go_meta(client, cache, name)
            elif eco == "Cargo":
                meta = await _fetch_cargo_meta(client, cache, name)
            elif eco == "GitHub Actions":
                meta = await _fetch_github_action_meta(client, cache, name)
            else:
                meta = None
            unique_lookups[(eco, name)] = meta

    await asyncio.gather(*(_lookup(eco, name) for eco, name in unique_lookups))

    # Lazily fetch npm publish timestamps ONLY for outdated npm packages (keeps scans fast!)
    outdated_npm_names: set[str] = set()
    for d in deps:
        if d.ecosystem != "npm":
            continue
        meta = unique_lookups.get(("npm", d.name))
        latest = str(meta.get("version")) if isinstance(meta, dict) and meta.get("version") else None
        if latest:
            st, _ = _compare_versions(d.current_version, latest)
            if st == "outdated":
                outdated_npm_names.add(d.name)

    npm_times_map: dict[str, dict[str, str]] = {}
    if outdated_npm_names:
        async def _lookup_time(pkg_name: str) -> None:
            async with sem:
                npm_times_map[pkg_name] = await _fetch_npm_times(client, cache, pkg_name)

        await asyncio.gather(*(_lookup_time(n) for n in outdated_npm_names))

    for d in deps:
        meta = unique_lookups.get((d.ecosystem, d.name))
        d.newer_versions = []
        d.version_published_at = {}
        d.deprecated = False
        d.deprecated_reason = None
        d.yanked = False

        if isinstance(meta, dict):
            yanked_map = meta.get("yanked_versions")
            if isinstance(yanked_map, dict) and d.current_version in yanked_map:
                d.yanked = True
                d.deprecated_reason = str(yanked_map[d.current_version])
            dep_map = meta.get("deprecated_versions")
            if isinstance(dep_map, dict):
                cur_dep = dep_map.get(d.current_version)
                lat_ver = str(meta.get("version") or "")
                lat_dep = dep_map.get(lat_ver) if lat_ver else None
                if cur_dep:
                    d.deprecated = True
                    d.deprecated_reason = str(cur_dep)
                elif lat_dep:
                    d.deprecated = True
                    d.deprecated_reason = str(lat_dep)

        if d.ecosystem == "GitHub Actions" and isinstance(meta, dict):
            raw_vers = [str(v) for v in (meta.get("versions") or [])]  # type: ignore[union-attr]
            raw_times = {
                str(k): str(v) for k, v in (meta.get("times") or {}).items()  # type: ignore[union-attr]
            }
            cur_has_v = d.current_version.startswith("v")
            cur_is_major_only = "." not in d.current_version.lstrip("v")
            if cur_is_major_only:
                # Match major-only action refs (e.g. @v4 -> @v5) without nagging for v4.2.1
                by_major: dict[int, tuple[Version, str, str | None]] = {}
                for rv in raw_vers:
                    try:
                        vv = Version(rv.lstrip("v"))
                    except InvalidVersion:
                        continue
                    maj = vv.release[0] if vv.release else 0
                    prev = by_major.get(maj)
                    if prev is None or vv > prev[0]:
                        by_major[maj] = (vv, f"{'v' if cur_has_v else ''}{maj}", raw_times.get(rv))
                cur_maj = Version(d.current_version.lstrip("v")).release[0]
                newer_maj = [
                    (maj, tag, ts)
                    for maj, (_, tag, ts) in sorted(by_major.items(), reverse=True)
                    if maj > cur_maj
                ]
                if newer_maj:
                    d.latest_version = newer_maj[0][1]
                    d.newer_versions = [tag for _, tag, _ in newer_maj[:8]]
                    d.version_published_at = {tag: ts for _, tag, ts in newer_maj[:8] if ts}
                    d.status = "outdated"
                    d.risk = "ALTO"
                else:
                    d.latest_version = d.current_version
                    d.status = "up_to_date"
                    d.risk = "AL_DIA"
                continue
            else:
                norm_vers = [
                    (f"v{rv.lstrip('v')}" if cur_has_v else rv.lstrip("v")) for rv in raw_vers
                ]
                norm_times = {
                    (f"v{k.lstrip('v')}" if cur_has_v else k.lstrip("v")): v
                    for k, v in raw_times.items()
                }
                cands, pub_map = pick_candidate_versions(d.current_version, norm_vers, norm_times)
                if cands:
                    d.latest_version = cands[0]
                    d.newer_versions = cands
                    d.version_published_at = pub_map
                    st, rk = _compare_versions(d.current_version, cands[0])
                    d.status = st  # type: ignore[assignment]
                    d.risk = rk
                else:
                    d.latest_version = d.current_version
                    d.status = "up_to_date"
                    d.risk = "AL_DIA"
                continue

        latest = str(meta.get("version")) if isinstance(meta, dict) and meta.get("version") else None
        d.latest_version = latest
        if latest:
            status, risk = _compare_versions(d.current_version, latest)
            d.status = status  # type: ignore[assignment]
            d.risk = risk
            if status == "outdated" and isinstance(meta, dict):
                raw_vers = meta.get("versions")
                stable_list = [str(v) for v in raw_vers] if isinstance(raw_vers, list) else []
                if latest not in stable_list:
                    stable_list.append(latest)
                times = (
                    npm_times_map.get(d.name, {})
                    if d.ecosystem == "npm"
                    else (meta.get("times") if isinstance(meta.get("times"), dict) else {})
                )
                cands, pub_map = pick_candidate_versions(
                    d.current_version,
                    stable_list,
                    {str(k): str(v) for k, v in times.items()},  # type: ignore[union-attr]
                )
                d.newer_versions = cands or [latest]
                d.version_published_at = pub_map
        else:
            d.status = "unknown"
            d.risk = "DESCONOCIDO"


def _load_npm_peer_constraints(pkg_json: Path) -> dict[str, list[tuple[str, str, str]]]:
    """Read sibling package-lock.json and map peer_dep_name -> [(owner_name, owner_ver, semver_range)]."""
    lock_path = pkg_json.parent / "package-lock.json"
    if not lock_path.is_file():
        return {}
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    pkgs = data.get("packages")
    if not isinstance(pkgs, dict):
        return {}
    root = pkgs.get("")
    if not isinstance(root, dict):
        return {}
    direct = set((root.get("dependencies") or {}).keys()) | set(
        (root.get("devDependencies") or {}).keys()
    )
    constraints: dict[str, list[tuple[str, str, str]]] = {}
    for owner in direct:
        meta = pkgs.get(f"node_modules/{owner}")
        if not isinstance(meta, dict):
            continue
        owner_ver = str(meta.get("version") or "?")
        peers = meta.get("peerDependencies")
        if not isinstance(peers, dict):
            continue
        for peer_name, rng in peers.items():
            if peer_name in direct and isinstance(rng, str) and rng.strip():
                constraints.setdefault(peer_name, []).append((owner, owner_ver, rng.strip()))
    return constraints


def detect_dependency_peer_conflicts(
    project_root: Path,
    deps: list[DependencyItem],
    cache: HawkeyeCache | None = None,
) -> None:
    """Mark outdated npm/PyPI dependencies whose latest version violates an up-to-date/pinned sibling's constraint."""
    for d in deps:
        d.peer_blocked = False
        d.peer_blocker = None

    by_manifest: dict[tuple[str, str], list[DependencyItem]] = {}
    for d in deps:
        if d.ecosystem in ("npm", "PyPI"):
            by_manifest.setdefault((d.ecosystem, d.manifest_file), []).append(d)

    for (eco, rel_manifest), items in by_manifest.items():
        if eco == "npm":
            pkg_json = project_root / rel_manifest
            peer_map = _load_npm_peer_constraints(pkg_json)
            if not peer_map:
                continue
            by_name = {it.name: it for it in items}
            for d in items:
                if d.status != "outdated" or not d.latest_version or d.pinned:
                    continue
                blockers: list[str] = []
                for owner, owner_ver, rng in peer_map.get(d.name, []):
                    owner_dep = by_name.get(owner)
                    # Only treat as hard blocker if the constraining sibling has no newer update of its own
                    if owner_dep is not None and owner_dep.status == "outdated":
                        continue
                    if not satisfies_npm_range(d.latest_version, rng):
                        blockers.append(f'{owner}@{owner_ver} exige "{rng}"')
                if blockers:
                    d.peer_blocked = True
                    d.peer_blocker = "; ".join(blockers[:2])

        elif eco == "PyPI" and cache is not None:
            by_norm = {it.name.lower().replace("_", "-"): it for it in items}
            py_constraints: dict[str, list[tuple[str, str, Requirement]]] = {}
            for owner in items:
                if owner.status == "outdated":
                    continue
                norm_owner = owner.name.lower().replace("_", "-")
                cached = cache.get_kv(f"pypi:latest:{norm_owner}")
                req_list = (cached or {}).get("requires_dist") if isinstance(cached, dict) else None
                if not isinstance(req_list, list):
                    continue
                for raw_req in req_list:
                    if not isinstance(raw_req, str):
                        continue
                    try:
                        req = Requirement(raw_req)
                    except InvalidRequirement:
                        continue
                    if req.marker and "extra" in str(req.marker):
                        continue
                    if not req.specifier:
                        continue
                    target_norm = req.name.lower().replace("_", "-")
                    if target_norm in by_norm:
                        py_constraints.setdefault(target_norm, []).append(
                            (owner.name, owner.current_version, req)
                        )
            for norm_name, d in by_norm.items():
                if d.status != "outdated" or not d.latest_version or d.pinned:
                    continue
                blockers = []
                for owner_name, owner_ver, req in py_constraints.get(norm_name, []):
                    if not req.specifier.contains(d.latest_version, prereleases=False):
                        blockers.append(f'{owner_name}=={owner_ver} exige "{req.specifier}"')
                if blockers:
                    d.peer_blocked = True
                    d.peer_blocker = "; ".join(blockers[:2])
