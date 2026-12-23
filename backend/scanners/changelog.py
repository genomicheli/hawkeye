from __future__ import annotations

import os
import re
import subprocess
from typing import Any

import httpx
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from backend.cache import HawkeyeCache

CHANGELOG_CACHE_TTL = 21600  # 6 hours

GITHUB_REPO_RE = re.compile(
    r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git|/|#|\?|$)", re.IGNORECASE
)
BREAKING_RE = re.compile(
    r"(breaking\s+change|breaking:|incompatible|removed\s+support|migration\s+guide|upgrade\s+notes)",
    re.IGNORECASE,
)
VERSION_NUM_RE = re.compile(r"(\d+(?:\.\d+){1,3})")

DOCKER_GITHUB_REPOS: dict[str, str] = {
    "quay.io/keycloak/keycloak": "keycloak/keycloak",
    "quay.io/oauth2-proxy/oauth2-proxy": "oauth2-proxy/oauth2-proxy",
    "dcm4che/dcm4chee-arc-psql": "dcm4che/dcm4chee-arc-light",
    "dcm4che/slapd-dcm4chee": "dcm4che/dcm4chee-arc-light",
    "nextgenhealthcare/connect": "nextgenhealthcare/connect",
    "chatwoot/chatwoot": "chatwoot/chatwoot",
    "apache/activemq-classic": "apache/activemq",
    "apache/activemq": "apache/activemq",
    "axllent/mailpit": "axllent/mailpit",
    "evoapicloud/evolution-api": "EvolutionAPI/evolution-api",
    "rabbitmq": "rabbitmq/rabbitmq-server",
    "library/rabbitmq": "rabbitmq/rabbitmq-server",
    "nginx": "nginx/nginx",
    "library/nginx": "nginx/nginx",
    "nginxinc/nginx-unprivileged": "nginx/nginx",
    "redis": "redis/redis",
    "library/redis": "redis/redis",
    "postgres": "postgres/postgres",
    "library/postgres": "postgres/postgres",
    "pgvector/pgvector": "pgvector/pgvector",
    "node": "nodejs/node",
    "library/node": "nodejs/node",
    "python": "python/cpython",
    "library/python": "python/cpython",
}

_GH_TOKEN_CACHE: str | None = None
_GH_TOKEN_CHECKED = False


def _get_github_token() -> str | None:
    global _GH_TOKEN_CACHE, _GH_TOKEN_CHECKED
    env_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env_tok:
        return env_tok.strip()
    if _GH_TOKEN_CHECKED:
        return _GH_TOKEN_CACHE
    _GH_TOKEN_CHECKED = True
    try:
        res = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            _GH_TOKEN_CACHE = res.stdout.strip()
    except Exception:
        _GH_TOKEN_CACHE = None
    return _GH_TOKEN_CACHE


class ReleaseNoteEntry(BaseModel):
    tag: str
    name: str
    published_at: str | None = None
    url: str | None = None
    body: str = ""
    has_breaking: bool = False
    prerelease: bool = False


class ChangelogReport(BaseModel):
    ecosystem: str
    name: str
    from_version: str
    to_version: str
    github_repo: str | None = None
    releases_url: str | None = None
    compare_url: str | None = None
    has_breaking: bool = False
    releases: list[ReleaseNoteEntry] = Field(default_factory=list)
    note: str | None = None


def _extract_github_slug(urls: list[str]) -> str | None:
    for u in urls:
        if not u or not isinstance(u, str):
            continue
        m = GITHUB_REPO_RE.search(u)
        if m:
            owner, repo = m.group(1), m.group(2)
            if repo.endswith(".git"):
                repo = repo[:-4]
            return f"{owner}/{repo}"
    return None


def _parse_ver_loose(raw: str) -> Version | None:
    s = raw.strip()
    if not s:
        return None
    # Handle dcm4che vendor suffix like 2.6.14-35.2 -> 35.2
    m_vendor = re.match(r"^\d+\.\d+\.\d+-(\d+\.\d+)$", s)
    if m_vendor:
        s = m_vendor.group(1)
    # Strip leading prefixes like v, pg, rel-, release-
    s = re.sub(r"^(?:rel(?:ease)?[-_]?|v|pg)", "", s, flags=re.IGNORECASE)
    # Strip Docker suffixes like -alpine, -slim, -secure, -bookworm-slim
    m = VERSION_NUM_RE.search(s)
    if not m:
        return None
    try:
        return Version(m.group(1))
    except InvalidVersion:
        return None


async def _resolve_github_repo(
    ecosystem: str, name: str, client: httpx.AsyncClient, cache: HawkeyeCache
) -> str | None:
    cache_key = f"ghrepo:{ecosystem}:{name.lower()}"
    cached = cache.get_kv(cache_key)
    if cached is not None:
        return cached.get("repo")

    slug: str | None = None
    if ecosystem == "Docker":
        slug = DOCKER_GITHUB_REPOS.get(name) or DOCKER_GITHUB_REPOS.get(name.lower())
    elif ecosystem == "PyPI":
        norm = name.lower().replace("_", "-")
        try:
            resp = await client.get(f"https://pypi.org/pypi/{norm}/json", timeout=10.0)
            if resp.status_code == 200:
                info = resp.json().get("info") or {}
                urls = list((info.get("project_urls") or {}).values())
                if info.get("home_page"):
                    urls.append(info["home_page"])
                slug = _extract_github_slug(urls)
        except Exception:
            pass
    elif ecosystem == "npm":
        try:
            enc = name.replace("/", "%2F")
            resp = await client.get(
                f"https://registry.npmjs.org/{enc}",
                headers={"Accept": "application/json"},
                timeout=10.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                urls: list[str] = []
                repo_field = data.get("repository")
                if isinstance(repo_field, dict) and repo_field.get("url"):
                    urls.append(str(repo_field["url"]))
                elif isinstance(repo_field, str):
                    urls.append(repo_field)
                if data.get("homepage"):
                    urls.append(str(data["homepage"]))
                bugs = data.get("bugs")
                if isinstance(bugs, dict) and bugs.get("url"):
                    urls.append(str(bugs["url"]))
                slug = _extract_github_slug(urls)
        except Exception:
            pass

    cache.set_kv(cache_key, {"repo": slug}, CHANGELOG_CACHE_TTL)
    return slug


async def fetch_changelog_report(
    *,
    ecosystem: str,
    name: str,
    from_version: str,
    to_version: str,
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
) -> ChangelogReport:
    """Fetch official GitHub Releases notes between from_version and to_version."""
    cache_key = f"changelog:{ecosystem}:{name.lower()}:{from_version}:{to_version}"
    cached = cache.get_kv(cache_key)
    if cached is not None:
        return ChangelogReport(**cached)

    slug = await _resolve_github_repo(ecosystem, name, client, cache)
    if not slug:
        return ChangelogReport(
            ecosystem=ecosystem,
            name=name,
            from_version=from_version,
            to_version=to_version,
            note="No se detectó un repositorio GitHub oficial asociado a este paquete.",
        )

    releases_url = f"https://github.com/{slug}/releases"
    headers = {"Accept": "application/vnd.github+json"}
    token = _get_github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    raw_releases: list[dict[str, Any]] = []
    api_err: str | None = None
    try:
        resp = await client.get(
            f"https://api.github.com/repos/{slug}/releases",
            params={"per_page": 35},
            headers=headers,
            timeout=12.0,
        )
        if resp.status_code == 200:
            raw_releases = resp.json() or []
        else:
            api_err = f"GitHub API devolvió HTTP {resp.status_code}."
    except Exception as exc:
        api_err = f"No se pudo consultar GitHub Releases: {exc}"

    v_from = _parse_ver_loose(from_version)
    v_to = _parse_ver_loose(to_version)

    entries: list[ReleaseNoteEntry] = []
    matched_from_tag: str | None = None
    matched_to_tag: str | None = None

    for rel in raw_releases:
        if rel.get("draft"):
            continue
        tag = str(rel.get("tag_name") or "")
        if not tag:
            continue
        v_rel = _parse_ver_loose(tag)
        if v_from and v_rel == v_from and not matched_from_tag:
            matched_from_tag = tag
        if v_to and v_rel == v_to and not matched_to_tag:
            matched_to_tag = tag

        in_range = False
        if v_from and v_to and v_rel:
            in_range = v_from < v_rel <= v_to
        elif v_to and v_rel:
            in_range = v_rel == v_to

        if in_range:
            body = str(rel.get("body") or "").strip()
            has_brk = bool(BREAKING_RE.search(body))
            entries.append(
                ReleaseNoteEntry(
                    tag=tag,
                    name=str(rel.get("name") or tag),
                    published_at=rel.get("published_at"),
                    url=rel.get("html_url"),
                    body=body[:4000],
                    has_breaking=has_brk,
                    prerelease=bool(rel.get("prerelease")),
                )
            )

    # If exact range returned nothing (e.g. monorepo tags or major gap > 35 releases), show latest 5
    note = api_err
    if not entries and raw_releases and not api_err:
        for rel in raw_releases[:5]:
            if rel.get("draft"):
                continue
            tag = str(rel.get("tag_name") or "")
            body = str(rel.get("body") or "").strip()
            entries.append(
                ReleaseNoteEntry(
                    tag=tag,
                    name=str(rel.get("name") or tag),
                    published_at=rel.get("published_at"),
                    url=rel.get("html_url"),
                    body=body[:3000],
                    has_breaking=bool(BREAKING_RE.search(body)),
                    prerelease=bool(rel.get("prerelease")),
                )
            )
        note = (
            "No hubo coincidencia exacta en los últimos 35 releases de GitHub; "
            "se muestran los releases más recientes del repositorio."
        )
    elif not entries and not api_err:
        note = "Este repositorio no publica notas en GitHub Releases (revisá el enlace oficial)."

    compare_url = (
        f"https://github.com/{slug}/compare/{matched_from_tag}...{matched_to_tag}"
        if matched_from_tag and matched_to_tag
        else None
    )

    report = ChangelogReport(
        ecosystem=ecosystem,
        name=name,
        from_version=from_version,
        to_version=to_version,
        github_repo=slug,
        releases_url=releases_url,
        compare_url=compare_url,
        has_breaking=any(e.has_breaking for e in entries),
        releases=entries[:12],
        note=note,
    )
    if not api_err:
        cache.set_kv(cache_key, report.model_dump(), CHANGELOG_CACHE_TTL)
    return report
