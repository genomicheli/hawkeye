from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
from datetime import UTC
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from backend.cache import HawkeyeCache
from backend.models import DockerImageItem, RiskLevel
from backend.scanners.changelog import _get_github_token
from backend.scanners.discovery import DiscoveredProject, subproject_of, walk_project_files

DOCKER_TAGS_CACHE_TTL = 1800  # 30 minutes

VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:[-?]|[-?])([^}]*))?\}")
FROM_PATTERN = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
ARG_PATTERN = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", re.IGNORECASE)
NON_RELEASE_TOKENS = (
    "rc",
    "beta",
    "alpha",
    "dev",
    "nightly",
    "snapshot",
    "canary",
    "edge",
    "preview",
    "test",
    "sha",
    "pr-",
    "main",
    "master",
    "latest",
    "unstable",
    "experimental",
)

# Optional extra registry prefixes always treated as internal (configured via settings/env;
# per-repo org prefixes like ghcr.io/<owner>/ are inferred automatically from git remotes)
INTERNAL_PREFIXES: tuple[str, ...] = ()

# Compose profiles that indicate strictly local/dev/test services (never production stateful data)
DEV_COMPOSE_PROFILES = frozenset({"dev", "test", "local", "tools", "debug"})

# Stateful Docker images supported by the built-in ephemeral volume in-place upgrade smoke rehearsal
VOLUME_SMOKE_IMAGES = frozenset({"rabbitmq", "mysql", "mariadb", "mongo"})


def is_dev_only_profiles(raw_profiles: object) -> tuple[list[str], bool]:
    """Parse a Compose `profiles` field and return (profiles, is_dev_only)."""
    profiles: list[str] = []
    if isinstance(raw_profiles, list):
        profiles = [str(p).strip() for p in raw_profiles if str(p).strip()]
    elif isinstance(raw_profiles, str) and raw_profiles.strip():
        profiles = [raw_profiles.strip()]
    is_dev = bool(profiles) and all(p.lower() in DEV_COMPOSE_PROFILES for p in profiles)
    return profiles, is_dev


def is_dev_compose_service(repo_root: Path, source_file: str | None, service: str | None) -> bool:
    """Return True if every named Compose service in source_file belongs solely to dev/test profiles."""
    if not source_file or not service:
        return False
    p = repo_root / source_file
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        return False
    services_map = doc["services"]
    names = [s.strip() for s in service.split(",") if s.strip()]
    if not names:
        return False
    matched_any = False
    for name in names:
        scfg = services_map.get(name)
        if not isinstance(scfg, dict):
            return False
        matched_any = True
        _, is_dev = is_dev_only_profiles(scfg.get("profiles"))
        if not is_dev:
            return False
    return matched_any


def _read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return values
    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if v and v[0] in ('"', "'") and len(v) >= 2 and v[-1] == v[0]:
                v = v[1:-1]
            else:
                # Strip unquoted inline comments (e.g. TAG=1.30-alpine # comment)
                v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
            if k:
                values[k] = v
    except Exception:
        pass
    return values


def _collect_env_vars(project_root: Path, file_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Collect env vars from .env.example, .env, versions.env near file_path up to project_root.
    Returns (values_map, source_file_map).
    """
    values: dict[str, str] = {}
    sources: dict[str, str] = {}

    # Walk from higher dir down to file_path.parent so closer files win,
    # and versions.env takes highest precedence over .env / .env.example.
    dirs_to_check: list[Path] = []
    cur = file_path.parent
    while True:
        dirs_to_check.append(cur)
        if cur == project_root or cur.parent == cur:
            break
        cur = cur.parent
    dirs_to_check.reverse()

    for d in dirs_to_check:
        for fname in (".env.example", ".env", "versions.env"):
            env_path = d / fname
            if env_path.exists():
                rel = str(env_path.relative_to(project_root))
                for k, v in _read_env_file(env_path).items():
                    values[k] = v
                    sources[k] = rel

    return values, sources


def _interpolate(
    raw: str, env_vars: dict[str, str], env_sources: dict[str, str]
) -> tuple[str, list[str]]:
    used_sources: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        op = match.group(2)
        default_val = match.group(3)
        val = env_vars.get(var_name)
        if val is not None and (val != "" or op != ":-"):
            src = env_sources.get(var_name)
            if src:
                used_sources.append(src if "(" in src else f"{src} ({var_name})")
            else:
                used_sources.append(var_name)
            return val
        if op in (":-", "-") and default_val is not None:
            used_sources.append(f"default ({var_name})")
            return default_val
        if op in (":?", "?"):
            used_sources.append(f"env requerida ({var_name})")
            return f"${{{var_name}}}"
        return match.group(0)

    resolved = VAR_PATTERN.sub(_replace, raw)
    return resolved, used_sources


def _split_image_ref(image_ref: str) -> tuple[str, str, str, str, str]:
    """Parse an image reference into (full_repo, registry, namespace, repo, tag)."""
    ref = image_ref.strip()
    # Strip digest if present
    if "@" in ref:
        ref = ref.split("@", 1)[0]

    # Split tag carefully (ignore ':' inside registry port localhost:5000 AND inside ${VAR:?msg})
    last_slash = -1
    last_colon = -1
    depth = 0
    for i, ch in enumerate(ref):
        if ch == "{" and i > 0 and ref[i - 1] == "$":
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
        elif depth == 0:
            if ch == "/":
                last_slash = i
            elif ch == ":":
                last_colon = i
    if last_colon > last_slash:
        repo_part = ref[:last_colon]
        tag = ref[last_colon + 1 :]
    else:
        repo_part = ref
        tag = "latest"

    parts = repo_part.split("/")
    if len(parts) == 1:
        registry = "docker.io"
        namespace = "library"
        repo = parts[0]
    elif "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
        registry = parts[0]
        if len(parts) == 2:
            namespace = ""
            repo = parts[1]
        else:
            namespace = parts[1]
            repo = "/".join(parts[2:])
    else:
        registry = "docker.io"
        namespace = parts[0]
        repo = "/".join(parts[1:])

    return repo_part, registry, namespace, repo, tag


def _is_internal_image(
    image_ref: str, tag: str, extra_prefixes: tuple[str, ...] = ()
) -> bool:
    low = image_ref.lower()
    if "${" in image_ref or "${" in tag:
        return True
    if tag in ("local", "dev", "build"):
        return True
    all_prefixes = (*INTERNAL_PREFIXES, *(p.lower() for p in extra_prefixes if p))
    if any(low.startswith(pref) for pref in all_prefixes):
        return True
    # Local custom built image without slash and non-official name (e.g. mirth-custom, helpdesk-portal)
    repo_part = image_ref.split(":", 1)[0]
    if "/" not in repo_part and ("-" in repo_part or "_" in repo_part):
        known_official = {
            "amazonlinux",
            "buildpack-deps",
            "docker-in-docker",
            "eclipse-temurin",
            "ibm-semeru-runtimes",
            "mongo-express",
            "express-gateway",
            "mediawiki",
            "owncloud",
            "rocket-chat",
        }
        if repo_part not in known_official:
            return True
    return False


def _registry_web_url(registry: str, namespace: str, repo: str) -> str | None:
    full = f"{namespace}/{repo}" if namespace else repo
    reg = registry.lower()
    if reg == "docker.io":
        if namespace == "library":
            return f"https://hub.docker.com/_/{repo}/tags"
        return f"https://hub.docker.com/r/{namespace}/{repo}/tags"
    if reg == "quay.io":
        return f"https://quay.io/repository/{namespace}/{repo}?tab=tags"
    if reg == "ghcr.io":
        return f"https://github.com/{namespace}/pkgs/container/{repo.replace('/', '%2F')}"
    if reg == "mcr.microsoft.com":
        return f"https://mcr.microsoft.com/en-us/artifact/mar/{full}/tags"
    if reg == "registry.gitlab.com":
        return f"https://gitlab.com/{full}/container_registry"
    if reg == "public.ecr.aws":
        return f"https://gallery.ecr.aws/{full}"
    if reg == "lscr.io":
        return f"https://docs.linuxserver.io/images/docker-{repo}/"
    return None


def _parse_compose_file(
    project: DiscoveredProject, path: Path, extra_internal_prefixes: tuple[str, ...] = ()
) -> list[DockerImageItem]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []

    services = doc.get("services")
    if not isinstance(services, dict):
        return []

    env_vars, env_sources = _collect_env_vars(project.path, path)
    rel_file = str(path.relative_to(project.path))
    sub = subproject_of(project, path)
    items: list[DockerImageItem] = []

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        raw_image = svc_cfg.get("image")
        if not isinstance(raw_image, str) or not raw_image.strip():
            continue

        resolved, used_sources = _interpolate(raw_image.strip(), env_vars, env_sources)
        repo_part, registry, namespace, repo, tag = _split_image_ref(resolved)
        is_internal = _is_internal_image(resolved, tag, extra_prefixes=extra_internal_prefixes)
        profiles, is_dev_service = is_dev_only_profiles(svc_cfg.get("profiles"))

        items.append(
            DockerImageItem(
                service=str(svc_name),
                image=repo_part,
                registry="local" if is_internal and registry == "docker.io" else registry,
                namespace=namespace,
                repository=repo,
                current_tag=tag,
                status="internal" if is_internal else "unknown",
                risk="INTERNA" if is_internal else "DESCONOCIDO",
                source_file=rel_file,
                version_source=", ".join(used_sources) if used_sources else rel_file,
                subproject=sub,
                is_base_image=False,
                registry_url=None if is_internal else _registry_web_url(registry, namespace, repo),
                note="Imagen propia / build local" if is_internal else None,
                digest_pinned="@sha256:" in resolved.lower(),
                compose_profiles=profiles,
                is_dev_service=is_dev_service,
            )
        )

    return items


def _parse_dockerfile(
    project: DiscoveredProject, path: Path, extra_internal_prefixes: tuple[str, ...] = ()
) -> list[DockerImageItem]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return []

    env_vars, env_sources = _collect_env_vars(project.path, path)
    rel_file = str(path.relative_to(project.path))
    sub = subproject_of(project, path)

    args: dict[str, str] = dict(env_vars)
    arg_sources: dict[str, str] = dict(env_sources)
    stage_names: set[str] = set()
    items: list[DockerImageItem] = []

    # Also check sibling docker-compose.yml for build.args mapping
    sibling_compose = path.parent / "docker-compose.yml"
    if sibling_compose.exists():
        try:
            comp = yaml.safe_load(sibling_compose.read_text(encoding="utf-8"))
            if isinstance(comp, dict) and isinstance(comp.get("services"), dict):
                for scfg in comp["services"].values():
                    if not isinstance(scfg, dict):
                        continue
                    bcfg = scfg.get("build")
                    if isinstance(bcfg, dict) and isinstance(bcfg.get("args"), dict):
                        for ak, av in bcfg["args"].items():
                            if isinstance(av, str):
                                rval, rsrc = _interpolate(av, env_vars, env_sources)
                                if "${" not in rval:
                                    args[ak] = rval
                                    arg_sources[ak] = rsrc[0] if rsrc else f"{rel_file} (build.args)"
        except Exception:
            pass

    for line in lines:
        m_arg = ARG_PATTERN.match(line)
        if m_arg:
            ak = m_arg.group(1)
            av = (m_arg.group(2) or "").strip().strip('"').strip("'")
            if ak not in args and av:
                args[ak] = av
                arg_sources[ak] = f"{rel_file} (ARG {ak})"
            continue

        m_from = FROM_PATTERN.match(line)
        if m_from:
            raw_img = m_from.group(1).strip()
            stage = m_from.group(2)
            if stage:
                stage_names.add(stage.lower())
            if raw_img.lower() == "scratch" or raw_img.lower() in stage_names:
                continue

            resolved, used_sources = _interpolate(raw_img, args, arg_sources)
            repo_part, registry, namespace, repo, tag = _split_image_ref(resolved)
            is_internal = _is_internal_image(resolved, tag, extra_prefixes=extra_internal_prefixes)
            svc_label = f"{path.parent.name} (base)" if path.parent != project.path else "Dockerfile (base)"

            items.append(
                DockerImageItem(
                    service=svc_label,
                    image=repo_part,
                    registry="local" if is_internal and registry == "docker.io" else registry,
                    namespace=namespace,
                    repository=repo,
                    current_tag=tag,
                    status="internal" if is_internal else "unknown",
                    risk="INTERNA" if is_internal else "DESCONOCIDO",
                    source_file=rel_file,
                    version_source=", ".join(used_sources) if used_sources else rel_file,
                    subproject=sub,
                    is_base_image=True,
                    registry_url=None if is_internal else _registry_web_url(registry, namespace, repo),
                    note="Imagen base (Dockerfile)" if not is_internal else "Imagen propia / sin tag fijo",
                    digest_pinned="@sha256:" in resolved.lower(),
                )
            )

    return items


def parse_project_docker_images(
    project: DiscoveredProject,
    extra_internal_prefixes: tuple[str, ...] = (),
) -> list[DockerImageItem]:
    """Extract all Docker images from compose files and Dockerfiles, deduplicated cleanly."""
    files = walk_project_files(project.path)
    raw_items: list[DockerImageItem] = []

    merged_prefixes = tuple(
        dict.fromkeys(
            p.lower()
            for p in (*project.internal_prefixes, *extra_internal_prefixes)
            if p and p.strip()
        )
    )

    compose_re = re.compile(r"^(?:docker-)?compose(?:\.[^.]+)?\.ya?ml$", re.IGNORECASE)

    # Parse compose files first so compose service names take precedence over Dockerfile base images
    compose_files = [f for f in files if compose_re.match(f.name)]
    dockerfiles = [f for f in files if f.name == "Dockerfile" or f.name.startswith("Dockerfile.")]

    for f in sorted(compose_files):
        raw_items.extend(_parse_compose_file(project, f, extra_internal_prefixes=merged_prefixes))
    for f in sorted(dockerfiles):
        raw_items.extend(_parse_dockerfile(project, f, extra_internal_prefixes=merged_prefixes))

    # Deduplicate by (subproject, image, current_tag), merging service names
    dedup: dict[tuple[str | None, str, str], DockerImageItem] = {}
    for item in raw_items:
        key = (item.subproject, item.image, item.current_tag)
        if key not in dedup:
            dedup[key] = item
        else:
            existing = dedup[key]
            existing_svcs = [s.strip() for s in existing.service.split(",")]
            if item.service not in existing_svcs:
                existing.service = f"{existing.service}, {item.service}"
            existing.digest_pinned = existing.digest_pinned or item.digest_pinned
            for prof in item.compose_profiles:
                if prof not in existing.compose_profiles:
                    existing.compose_profiles.append(prof)
            existing.is_dev_service = existing.is_dev_service and item.is_dev_service

    return list(dedup.values())


# ---------------------------------------------------------------------------
# Docker Tag Normalization & Comparison (semantic tag-shape matching)
# ---------------------------------------------------------------------------

PREFIX_NUM_RE = re.compile(r"^([A-Za-z]+)(\d+(?:\.\d+)*)(?:-(.+))?$")
PURE_NUM_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:-(.+))?$")


def normalize_docker_tag(tag: str) -> tuple[str, tuple[int, ...], str] | None:
    """Normalize a Docker tag into (prefix, numeric_tuple, suffix).
    Returns None for non-versioned / floating / prerelease tags like 'latest', 'stable', 'trixie-slim'.
    """
    t = tag.strip()
    if not t:
        return None
    low = t.lower()

    # Reject obvious non-release tags
    for tok in NON_RELEASE_TOKENS:
        if low == tok or f"-{tok}" in low or f".{tok}" in low or low.startswith(f"{tok}-"):
            return None

    prefix = ""
    core = ""
    suffix = ""

    m_num = PURE_NUM_RE.match(t)
    if m_num:
        core = m_num.group(1)
        suffix = m_num.group(2) or ""
    else:
        m_pref = PREFIX_NUM_RE.match(t)
        if not m_pref:
            return None
        prefix = m_pref.group(1)
        core = m_pref.group(2)
        suffix = m_pref.group(3) or ""

    # Reject suffix containing prerelease tokens
    if suffix:
        suf_low = suffix.lower()
        for tok in NON_RELEASE_TOKENS:
            if suf_low == tok or tok in suf_low.split("-") or suf_low.startswith(tok):
                return None

    try:
        core_nums = tuple(int(x) for x in core.split("."))
    except ValueError:
        return None

    # Special dcm4che vendor-line handling (e.g., 2.6.14-35.2 -> vendor tuple (35, 2) ahead of (2, 6, 14))
    if suffix and re.fullmatch(r"\d+(?:\.\d+)*", suffix):
        try:
            vendor_nums = tuple(int(x) for x in suffix.split("."))
            return (prefix, vendor_nums + core_nums, "__VENDOR_NUM__")
        except ValueError:
            return None

    return (prefix, core_nums, suffix)


def tag_shape(tag: str) -> tuple[str, int, str] | None:
    norm = normalize_docker_tag(tag)
    if norm is None:
        return None
    prefix, nums, suffix = norm
    return (prefix, len(nums), suffix)


def is_newer_tag(candidate: str, current: str) -> bool:
    c_norm = normalize_docker_tag(candidate)
    cur_norm = normalize_docker_tag(current)
    if not c_norm or not cur_norm:
        return False
    return c_norm[1] > cur_norm[1]


def docker_tag_risk(current: str, candidate: str) -> RiskLevel:
    cur_norm = normalize_docker_tag(current)
    cand_norm = normalize_docker_tag(candidate)
    if not cur_norm or not cand_norm:
        return "DESCONOCIDO"
    a, b = cur_norm[1], cand_norm[1]
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            if i == 0:
                return "ALTO"
            if i == 1:
                return "MEDIO"
            return "BAJO"
    return "AL_DIA"


# Known Docker Hub / registry migrations where the legacy repo froze and releases moved elsewhere
RENAMED_DOCKER_REPOS: dict[tuple[str, str, str], tuple[str, str, str]] = {
    ("docker.io", "apache", "activemq-classic"): ("docker.io", "apache", "activemq"),
    ("docker.io", "jboss", "keycloak"): ("quay.io", "keycloak", "keycloak"),
}

# Docker Hub repos that publish rolling master/dev builds under future release tag names
# before an official GitHub Release exists. Cross-check against published GitHub releases.
GITHUB_RELEASE_GATED_DOCKER_IMAGES: dict[tuple[str, str, str], tuple[str, str]] = {
    ("docker.io", "dcm4che", "dcm4chee-arc-psql"): ("dcm4che/dcm4chee-arc-light", "arc"),
    ("docker.io", "dcm4che", "slapd-dcm4chee"): ("dcm4che/dcm4chee-arc-light", "slapd"),
}


async def _fetch_github_release_tags(
    client: httpx.AsyncClient, cache: HawkeyeCache, gh_repo: str
) -> set[str] | None:
    """Fetch official non-prerelease GitHub release tags (never caches transient failures)."""
    cache_key = f"gh:releases:{gh_repo}"
    cached = cache.get_kv(cache_key)
    if cached is not None:
        return set(cached.get("tags", []))

    try:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "Hawkeye/2.0"}
        tok = _get_github_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        resp = await client.get(
            f"https://api.github.com/repos/{gh_repo}/releases?per_page=30",
            headers=headers,
            timeout=10.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, list):
            return None
        tags = sorted(
            {
                str(r.get("tag_name") or "").strip().lstrip("v")
                for r in data
                if isinstance(r, dict)
                and not r.get("draft")
                and not r.get("prerelease")
                and r.get("tag_name")
            }
        )
        if not tags:
            return None
        cache.set_kv(cache_key, {"tags": tags}, 3600)
        return set(tags)
    except Exception:
        return None


def filter_github_released_docker_tags(
    tags: list[str], released_versions: set[str], mode: str
) -> list[str]:
    """Keep only Docker tags corresponding to an official GitHub Release version."""
    released_clean = {v.strip().lstrip("v") for v in released_versions if v}
    if not released_clean:
        return tags
    kept: list[str] = []
    for t in tags:
        if mode == "arc":
            m = re.match(r"^v?(\d+\.\d+\.\d+)(?:-|$)", t)
            if m and m.group(1) in released_clean:
                kept.append(t)
        elif mode == "slapd":
            m = re.search(r"-(\d+\.\d+)$", t)
            if m:
                suffix = f".{m.group(1)}"
                if any(rv.endswith(suffix) for rv in released_clean):
                    kept.append(t)
        else:
            kept.append(t)
    return kept


async def _fetch_docker_hub_tags(
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    namespace: str,
    repo: str,
    name_filter: str | None = None,
) -> tuple[list[str], dict[str, str]]:
    cache_key = (
        f"docker:hub:v2:{namespace}/{repo}:name:{name_filter}"
        if name_filter
        else f"docker:hub:v2:{namespace}/{repo}"
    )
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and isinstance(cached.get("tags"), list):
        return cached["tags"], dict(cached.get("dates") or {})

    tags: list[str] = []
    dates: dict[str, str] = {}
    q = f"&name={name_filter}" if name_filter else ""
    url: str | None = (
        f"https://hub.docker.com/v2/repositories/{namespace}/{repo}/tags"
        f"?page_size=100&ordering=last_updated{q}"
    )
    max_pages = 2 if name_filter else 3
    for _ in range(max_pages):
        if not url:
            break
        try:
            resp = await client.get(url, timeout=12.0)
            if resp.status_code != 200:
                break
            data = resp.json()
            for row in data.get("results", []) or []:
                name = row.get("name")
                if isinstance(name, str):
                    tags.append(name)
                    pushed = row.get("tag_last_pushed") or row.get("last_updated")
                    if isinstance(pushed, str) and pushed:
                        dates[name] = pushed
            url = data.get("next")
        except Exception:
            break

    if tags:
        cache.set_kv(cache_key, {"tags": tags, "dates": dates}, DOCKER_TAGS_CACHE_TTL)
    return tags, dates


async def _fetch_quay_tags(
    client: httpx.AsyncClient, cache: HawkeyeCache, namespace: str, repo: str
) -> tuple[list[str], dict[str, str]]:
    cache_key = f"docker:quay:v2:{namespace}/{repo}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and isinstance(cached.get("tags"), list):
        return cached["tags"], dict(cached.get("dates") or {})

    tags: list[str] = []
    dates: dict[str, str] = {}
    try:
        for page in (1, 2):
            resp = await client.get(
                f"https://quay.io/api/v1/repository/{namespace}/{repo}/tag/",
                params={"limit": 100, "onlyActiveTags": "true", "page": page},
                timeout=12.0,
            )
            if resp.status_code != 200:
                break
            data = resp.json()
            for row in data.get("tags", []) or []:
                name = row.get("name")
                if isinstance(name, str):
                    tags.append(name)
                    lm = row.get("last_modified")
                    if isinstance(lm, str) and lm:
                        try:
                            dates[name] = parsedate_to_datetime(lm).astimezone(UTC).isoformat()
                        except Exception:
                            pass
            if not data.get("has_additional"):
                break
    except Exception:
        pass

    if tags:
        cache.set_kv(cache_key, {"tags": tags, "dates": dates}, DOCKER_TAGS_CACHE_TTL)
    return tags, dates


_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="([^"]*)"')
_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"', re.IGNORECASE)


def load_docker_config_auth(registry: str, config_path: Path | None = None) -> str | None:
    """Read optional base64 Basic auth token for `registry` from ~/.docker/config.json.
    Never logs or caches credentials."""
    if config_path is None:
        cfg_dir = os.environ.get("DOCKER_CONFIG")
        config_path = (Path(cfg_dir) / "config.json") if cfg_dir else (Path.home() / ".docker" / "config.json")
    if not config_path.is_file():
        return None
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    auths = data.get("auths")
    if not isinstance(auths, dict):
        return None

    reg_low = registry.lower()
    candidates = [reg_low, f"https://{reg_low}", f"https://{reg_low}/v1/", f"https://{reg_low}/v2/"]
    if reg_low in ("docker.io", "registry-1.docker.io"):
        candidates.extend(
            [
                "https://index.docker.io/v1/",
                "index.docker.io",
                "registry-1.docker.io",
                "docker.io",
            ]
        )

    norm_map = {str(k).strip().rstrip("/").lower(): v for k, v in auths.items()}
    for cand in candidates:
        entry = norm_map.get(cand.rstrip("/").lower())
        if isinstance(entry, dict):
            tok = entry.get("auth")
            if isinstance(tok, str) and tok.strip():
                return tok.strip()
    return None


_SAFE_REGISTRY_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$")
_KNOWN_REGISTRY_AUTH_REALM_HOSTS: dict[str, set[str]] = {
    "docker.io": {"auth.docker.io"},
    "registry-1.docker.io": {"auth.docker.io"},
    "index.docker.io": {"auth.docker.io"},
    "lscr.io": {"ghcr.io"},
}


def validate_registry_host(registry: str) -> str:
    """Validate OCI registry host string against SSRF (loopback, link-local IMDS, URL injection)."""
    cleaned = (registry or "").strip().lower()
    if not cleaned:
        return "docker.io"
    if not _SAFE_REGISTRY_HOST_RE.fullmatch(cleaned):
        raise ValueError(f"Host de registry OCI inválido: {registry!r}")
    host_only = cleaned.split(":", 1)[0]
    if host_only in ("localhost", "localhost.localdomain") or host_only.endswith(".localhost"):
        raise ValueError(f"Host de registry local no permitido: {registry!r}")
    try:
        ip = ipaddress.ip_address(host_only)
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_private
        ):
            raise ValueError(f"Dirección IP interna/reservada no permitida como registry: {registry!r}")
    except ValueError as exc:
        if "no permitida" in str(exc):
            raise
    return cleaned


def _parent_domain(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def _can_forward_basic_auth_to_realm(registry: str, realm_host: str) -> bool:
    reg_host = registry.strip().lower().split(":", 1)[0]
    r_host = realm_host.strip().lower().split(":", 1)[0]
    if reg_host == r_host:
        return True
    allowed = _KNOWN_REGISTRY_AUTH_REALM_HOSTS.get(reg_host)
    if allowed and r_host in allowed:
        return True
    reg_parent = _parent_domain(reg_host)
    if "." in reg_parent and reg_parent == _parent_domain(r_host):
        return True
    return False


def parse_www_authenticate_bearer(header: str) -> dict[str, str] | None:
    """Parse an OCI Distribution v2 `WWW-Authenticate: Bearer realm=...,service=...,scope=...` challenge."""
    if not header or not header.strip().lower().startswith("bearer "):
        return None
    params = {k.lower(): v for k, v in _WWW_AUTH_PARAM_RE.findall(header)}
    if "realm" not in params:
        return None
    return params


async def oci_v2_negotiate_auth(
    client: httpx.AsyncClient,
    www_auth_header: str,
    registry: str,
    config_path: Path | None = None,
) -> dict[str, str]:
    """Negotiate Authorization headers from an OCI v2 401 `WWW-Authenticate` header."""
    basic_b64 = load_docker_config_auth(registry, config_path=config_path)
    low = (www_auth_header or "").strip().lower()
    if low.startswith("basic"):
        return {"Authorization": f"Basic {basic_b64}"} if basic_b64 else {}

    bearer = parse_www_authenticate_bearer(www_auth_header)
    if not bearer:
        return {}

    realm = (bearer.get("realm") or "").strip()
    parsed_realm = urlparse(realm)
    if parsed_realm.scheme.lower() != "https" or not parsed_realm.hostname:
        return {}
    try:
        validate_registry_host(parsed_realm.netloc)
    except ValueError:
        return {}

    params: dict[str, str] = {}
    if bearer.get("service"):
        params["service"] = bearer["service"]
    if bearer.get("scope"):
        params["scope"] = bearer["scope"]

    req_headers: dict[str, str] = {}
    if basic_b64 and _can_forward_basic_auth_to_realm(registry, parsed_realm.hostname):
        req_headers["Authorization"] = f"Basic {basic_b64}"

    try:
        tok_resp = await client.get(realm, params=params, headers=req_headers, timeout=12.0)
        if tok_resp.status_code == 200:
            data = tok_resp.json()
            tok = data.get("token") or data.get("access_token")
            if isinstance(tok, str) and tok:
                return {"Authorization": f"Bearer {tok}"}
    except Exception:
        pass
    return {}


async def oci_v2_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    registry: str,
    headers: dict[str, str] | None = None,
    timeout: float = 12.0,
    config_path: Path | None = None,
) -> httpx.Response:
    """Perform an OCI Distribution v2 HTTP request with automatic Bearer/Basic 401 negotiation."""
    base_headers = dict(headers or {})
    resp = await client.request(method, url, headers=base_headers, timeout=timeout)
    if resp.status_code == 401:
        www_auth = resp.headers.get("www-authenticate") or ""
        auth_headers = await oci_v2_negotiate_auth(
            client, www_auth, registry, config_path=config_path
        )
        if auth_headers:
            resp = await client.request(
                method, url, headers={**base_headers, **auth_headers}, timeout=timeout
            )
    return resp


async def _fetch_oci_v2_tags(
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    registry: str,
    namespace: str,
    repo: str,
    *,
    max_pages: int = 5,
    config_path: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Fetch tag list from ANY OCI Distribution v2 registry (ghcr.io, mcr.microsoft.com,
    gcr.io, *.pkg.dev, registry.k8s.io, registry.gitlab.com, public.ecr.aws, lscr.io, private)."""
    reg_host = "registry-1.docker.io" if registry == "docker.io" else registry
    full = f"{namespace}/{repo}" if namespace else repo
    cache_key = f"docker:oci:v2:{reg_host}/{full}"
    cached = cache.get_kv(cache_key)
    if isinstance(cached, dict) and isinstance(cached.get("tags"), list):
        return cached["tags"], dict(cached.get("dates") or {})

    tags: list[str] = []
    next_url: str | None = f"https://{reg_host}/v2/{full}/tags/list?n=500"
    auth_headers: dict[str, str] = {}

    try:
        for _ in range(max_pages):
            if not next_url:
                break
            resp = await client.get(next_url, headers=auth_headers, timeout=12.0)
            if resp.status_code == 401:
                www_auth = resp.headers.get("www-authenticate") or ""
                auth_headers = await oci_v2_negotiate_auth(
                    client, www_auth, registry, config_path=config_path
                )
                if not auth_headers:
                    break
                resp = await client.get(next_url, headers=auth_headers, timeout=12.0)
            if resp.status_code != 200:
                break
            data = resp.json()
            page_tags = data.get("tags") or []
            if isinstance(page_tags, list):
                tags.extend(t for t in page_tags if isinstance(t, str))
            link_hdr = resp.headers.get("link") or ""
            m_next = _LINK_NEXT_RE.search(link_hdr)
            next_url = urljoin(next_url, m_next.group(1)) if m_next else None
    except Exception:
        pass

    if tags:
        cache.set_kv(cache_key, {"tags": tags, "dates": {}}, DOCKER_TAGS_CACHE_TTL)
    return tags, {}


async def _fetch_ghcr_tags(
    client: httpx.AsyncClient, cache: HawkeyeCache, namespace: str, repo: str
) -> list[str]:
    tags, _ = await _fetch_oci_v2_tags(client, cache, "ghcr.io", namespace, repo)
    return tags


MANIFEST_ACCEPT_HEADER = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json, "
    "application/vnd.oci.image.manifest.v1+json"
)


async def resolve_docker_manifest_digest(
    image: str, tag: str, client: httpx.AsyncClient | None = None
) -> str | None:
    """Resolve the official sha256 manifest digest for image:tag via OCI Distribution v2."""
    _, registry, namespace, repo, parsed_tag = _split_image_ref(f"{image}:{tag}")
    full_repo = f"{namespace}/{repo}" if namespace else repo
    reg_host = "registry-1.docker.io" if registry == "docker.io" else registry

    own_client = client is None
    http = client or httpx.AsyncClient(follow_redirects=True, timeout=15.0)
    try:
        headers = {"Accept": MANIFEST_ACCEPT_HEADER}
        manifest_url = f"https://{reg_host}/v2/{full_repo}/manifests/{parsed_tag}"
        resp = await oci_v2_request(
            http, "HEAD", manifest_url, registry=registry, headers=headers, timeout=15.0
        )
        if resp.status_code == 405 or (resp.status_code == 200 and not resp.headers.get("Docker-Content-Digest")):
            resp = await oci_v2_request(
                http, "GET", manifest_url, registry=registry, headers=headers, timeout=15.0
            )
        if resp.status_code != 200:
            return None
        digest = (resp.headers.get("Docker-Content-Digest") or "").strip()
        if digest.startswith("sha256:") and len(digest) > 16:
            return digest
        return None
    except Exception:
        return None
    finally:
        if own_client:
            await http.aclose()


def assess_docker_migration(img: DockerImageItem) -> tuple[bool, str | None, str | None, bool]:
    """Identify Docker updates requiring explicit migration.
    Returns (requires_migration, reason, builtin_strategy, testable)."""
    if img.status != "outdated" or not img.latest_tag:
        return (False, None, None, False)

    orig_key = (img.registry, img.namespace, img.repository)
    if orig_key in RENAMED_DOCKER_REPOS:
        return (
            True,
            img.note or "Repositorio Docker migrado: cambiar nombre de imagen antes de subir el tag.",
            None,
            False,
        )

    # Services belonging solely to dev/test Compose profiles never hold production stateful data
    if img.is_dev_service:
        return (False, None, None, False)

    cur_norm = normalize_docker_tag(img.current_tag)
    lat_norm = normalize_docker_tag(img.latest_tag)
    if not cur_norm or not lat_norm:
        return (False, None, None, False)
    cur_nums, lat_nums = cur_norm[1], lat_norm[1]
    major_jump = len(cur_nums) >= 1 and len(lat_nums) >= 1 and cur_nums[0] != lat_nums[0]
    minor_or_major_jump = (
        major_jump
        or (len(cur_nums) >= 2 and len(lat_nums) >= 2 and cur_nums[1] != lat_nums[1])
    )

    canonical = img.image.lower().removeprefix("docker.io/").removeprefix("library/")

    pg_images = {
        "postgres",
        "pgvector/pgvector",
        "postgis/postgis",
        "timescale/timescaledb",
        "timescale/timescaledb-ha",
    }
    if canonical in pg_images and major_jump:
        return (
            True,
            f"Salto mayor de PostgreSQL ({img.current_tag} → {img.latest_tag}): el volumen PGDATA existente no arranca directo; requiere pg_dumpall / pg_upgrade.",
            "pg_dumpall_restore",
            True,
        )

    if canonical in {"mysql", "mariadb", "mongo"} and major_jump:
        return (
            True,
            f"Salto mayor de base de datos stateful ({img.current_tag} → {img.latest_tag}): requiere validar arranque sobre volumen existente y planificar backup antes de subir.",
            "volume_upgrade_smoke",
            True,
        )

    other_db_images = {
        "elasticsearch",
        "opensearchproject/opensearch",
    }
    if canonical in other_db_images and major_jump:
        return (
            True,
            f"Salto mayor de motor stateful ({img.current_tag} → {img.latest_tag}): requiere migración planificada de datos.",
            None,
            False,
        )

    if canonical == "rabbitmq" and major_jump:
        return (
            True,
            f"Salto mayor de RabbitMQ ({img.current_tag} → {img.latest_tag}): requiere validar feature flags, arranque sobre volumen existente y colas quorum antes de subir.",
            "volume_upgrade_smoke",
            True,
        )

    if canonical in {"dcm4che/dcm4chee-arc-psql", "dcm4che/slapd-dcm4chee"} and minor_or_major_jump:
        return (
            True,
            f"Salto menor/mayor de DCM4CHEE ({img.current_tag} → {img.latest_tag}): requiere migración de esquema Postgres (DDL), LDAP y configuración WildFly.",
            None,
            False,
        )

    if canonical in {"quay.io/keycloak/keycloak", "keycloak/keycloak"} and major_jump:
        return (
            True,
            f"Salto mayor de Keycloak ({img.current_tag} → {img.latest_tag}): requiere backup de BD y revisión de breaking changes.",
            None,
            False,
        )

    return (False, None, None, False)


async def enrich_docker_releases(
    images: list[DockerImageItem], client: httpx.AsyncClient, cache: HawkeyeCache
) -> None:
    """Check published Docker registry releases (never main branch commits) for every image."""
    if not images:
        return

    sem = asyncio.Semaphore(8)
    unique_queries: dict[tuple[str, str, str, str | None], tuple[list[str], dict[str, str]]] = {}
    for img in images:
        if img.status == "internal":
            continue
        target_reg, target_ns, target_repo = RENAMED_DOCKER_REPOS.get(
            (img.registry, img.namespace, img.repository),
            (img.registry, img.namespace, img.repository),
        )
        if target_reg and target_reg != "local":
            unique_queries[(target_reg, target_ns, target_repo, None)] = ([], {})
            # For Docker Hub images with a tag suffix (e.g. 'jre-alpine' on eclipse-temurin with 3900+ tags),
            # also query with ?name=<suffix> so server-side filtering never misses recent matching tags.
            cur_shape = tag_shape(img.current_tag)
            if (
                target_reg == "docker.io"
                and cur_shape is not None
                and cur_shape[2]
                and cur_shape[2] != "__VENDOR_NUM__"
            ):
                unique_queries[(target_reg, target_ns, target_repo, cur_shape[2])] = ([], {})

    async def _fetch(registry: str, ns: str, repo: str, name_filter: str | None) -> None:
        async with sem:
            if registry == "docker.io":
                tags, dates = await _fetch_docker_hub_tags(client, cache, ns, repo, name_filter=name_filter)
            elif registry == "quay.io":
                tags, dates = await _fetch_quay_tags(client, cache, ns, repo)
            else:
                # Universal OCI Distribution v2 client (ghcr.io, mcr.microsoft.com, gcr.io,
                # *.pkg.dev, registry.k8s.io, registry.gitlab.com, public.ecr.aws, lscr.io, private)
                tags, dates = await _fetch_oci_v2_tags(client, cache, registry, ns, repo)
            unique_queries[(registry, ns, repo, name_filter)] = (tags, dates)

    await asyncio.gather(*(_fetch(r, ns, repo, nf) for r, ns, repo, nf in unique_queries))

    gh_repos_needed: set[str] = set()
    for img in images:
        if img.status == "internal":
            continue
        orig_key = (img.registry, img.namespace, img.repository)
        target_key = RENAMED_DOCKER_REPOS.get(orig_key, orig_key)
        gate = GITHUB_RELEASE_GATED_DOCKER_IMAGES.get(target_key)
        if gate:
            gh_repos_needed.add(gate[0])
    gh_releases_map: dict[str, set[str] | None] = {}
    if gh_repos_needed:
        async def _fetch_gh(gh_repo: str) -> None:
            gh_releases_map[gh_repo] = await _fetch_github_release_tags(client, cache, gh_repo)

        await asyncio.gather(*(_fetch_gh(r) for r in gh_repos_needed))

    for img in images:
        if img.status == "internal":
            continue

        cur_shape = tag_shape(img.current_tag)
        if cur_shape is None:
            img.status = "unknown"
            img.risk = "DESCONOCIDO"
            img.note = f"Tag no versionado ({img.current_tag}); no comparable por release semántico"
            continue

        orig_key = (img.registry, img.namespace, img.repository)
        renamed_target = RENAMED_DOCKER_REPOS.get(orig_key)
        target_reg, target_ns, target_repo = renamed_target or orig_key

        base_tags, base_dates = unique_queries.get((target_reg, target_ns, target_repo, None), ([], {}))
        tags = list(base_tags)
        dates = dict(base_dates)
        if cur_shape[2] and cur_shape[2] != "__VENDOR_NUM__":
            sub_tags, sub_dates = unique_queries.get((target_reg, target_ns, target_repo, cur_shape[2]), ([], {}))
            tags.extend(sub_tags)
            dates.update(sub_dates)

        if not tags:
            img.status = "unknown"
            img.risk = "DESCONOCIDO"
            img.note = "Sin respuesta del registry o repositorio privado"
            continue

        comparable_newer = [
            t
            for t in set(tags)
            if tag_shape(t) == cur_shape and is_newer_tag(t, img.current_tag)
        ]
        gate = GITHUB_RELEASE_GATED_DOCKER_IMAGES.get((target_reg, target_ns, target_repo))
        if gate and comparable_newer:
            released = gh_releases_map.get(gate[0])
            if released is not None:
                comparable_newer = filter_github_released_docker_tags(
                    comparable_newer, released, gate[1]
                )
            else:
                # Fail closed: never surface unverified rolling-master builds when GitHub Releases check fails
                comparable_newer = []
        comparable_newer.sort(key=lambda t: normalize_docker_tag(t)[1], reverse=True)  # type: ignore[index]

        if comparable_newer:
            img.latest_tag = comparable_newer[0]
            img.newer_tags = comparable_newer[:8]
            img.tag_published_at = {t: dates[t] for t in img.newer_tags if t in dates}
            img.status = "outdated"
            img.risk = docker_tag_risk(img.current_tag, comparable_newer[0])
        else:
            img.latest_tag = img.current_tag
            img.newer_tags = []
            img.tag_published_at = {}
            img.status = "up_to_date"
            img.risk = "AL_DIA"

        if renamed_target:
            new_ref = (
                f"{target_ns}/{target_repo}"
                if target_reg == "docker.io"
                else f"{target_reg}/{target_ns}/{target_repo}"
            )
            img.registry_url = _registry_web_url(target_reg, target_ns, target_repo)
            img.note = (
                f"Repositorio Docker migrado: actualizar imagen de {img.image} a {new_ref}"
                + (f" (último tag: {img.latest_tag})" if img.latest_tag else "")
            )

        req_mig, mig_reason, mig_strategy, mig_testable = assess_docker_migration(img)
        img.requires_migration = req_mig
        img.migration_reason = mig_reason
        img.migration_strategy = mig_strategy
        img.migration_testable = mig_testable
