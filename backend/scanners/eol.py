from __future__ import annotations

import asyncio
import re
from datetime import date
from typing import Any

import httpx

from backend.cache import HawkeyeCache
from backend.models import DockerImageItem

EOL_CACHE_TTL = 86400  # 24 hours

# Map Docker image names -> endoflife.date product slug
EOL_PRODUCT_MAP: dict[str, str] = {
    "python": "python",
    "library/python": "python",
    "node": "nodejs",
    "library/node": "nodejs",
    "postgres": "postgresql",
    "library/postgres": "postgresql",
    "pgvector/pgvector": "postgresql",
    "redis": "redis",
    "library/redis": "redis",
    "nginx": "nginx",
    "library/nginx": "nginx",
    "nginxinc/nginx-unprivileged": "nginx",
    "quay.io/keycloak/keycloak": "keycloak",
    "rabbitmq": "rabbitmq",
    "library/rabbitmq": "rabbitmq",
    "debian": "debian",
    "library/debian": "debian",
    "amazoncorretto": "amazon-corretto",
    "eclipse-temurin": "eclipse-temurin",
    "apache/activemq-classic": "activemq",
    "apache/activemq": "activemq",
}

DEBIAN_CODENAME_CYCLE = {
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
}

NUM_PARTS_RE = re.compile(r"^(?:v|pg)?(\d+(?:\.\d+)*)")


def _candidate_cycles(product: str, tag: str) -> list[str]:
    t = tag.strip().lower()
    if product == "debian":
        for codename, num in DEBIAN_CODENAME_CYCLE.items():
            if t == codename or t.startswith(f"{codename}-"):
                return [num]
    m = NUM_PARTS_RE.match(t)
    if not m:
        return []
    parts = m.group(1).split(".")
    cands: list[str] = []
    if len(parts) >= 2:
        cands.append(f"{parts[0]}.{parts[1]}")
    cands.append(parts[0])
    return cands


def _match_cycle(cycles: list[dict[str, Any]], candidates: list[str]) -> dict[str, Any] | None:
    if not candidates or not cycles:
        return None
    by_cycle = {str(c.get("cycle", "")).lower(): c for c in cycles}
    for cand in candidates:
        if cand in by_cycle:
            return by_cycle[cand]
    # Prefix fallback (e.g. redis:7-alpine -> latest 7.x cycle)
    for cand in candidates:
        for c in cycles:
            cyc = str(c.get("cycle", "")).lower()
            if cyc.startswith(f"{cand}."):
                return c
    return None


async def _fetch_eol_product(
    client: httpx.AsyncClient, cache: HawkeyeCache, product: str
) -> list[dict[str, Any]]:
    ckey = f"eol:v1:{product}"
    cached = cache.get_kv(ckey)
    if cached is not None:
        return cached
    try:
        resp = await client.get(f"https://endoflife.date/api/{product}.json", timeout=10.0)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                cache.set_kv(ckey, data, EOL_CACHE_TTL)
                return data
    except Exception:
        pass
    return []


async def enrich_docker_eol(
    images: list[DockerImageItem], client: httpx.AsyncClient, cache: HawkeyeCache
) -> None:
    """Attach End-of-Life dates and LTS status from endoflife.date to Docker images."""
    if not images:
        return

    needed_products: set[str] = set()
    for img in images:
        if img.status == "internal":
            continue
        prod = EOL_PRODUCT_MAP.get(img.image) or EOL_PRODUCT_MAP.get(img.image.lower())
        if prod:
            needed_products.add(prod)

    if not needed_products:
        return

    sem = asyncio.Semaphore(6)
    product_data: dict[str, list[dict[str, Any]]] = {}

    async def _get(p: str) -> None:
        async with sem:
            product_data[p] = await _fetch_eol_product(client, cache, p)

    await asyncio.gather(*(_get(p) for p in needed_products))

    today = date.today()
    for img in images:
        if img.status == "internal":
            continue
        prod = EOL_PRODUCT_MAP.get(img.image) or EOL_PRODUCT_MAP.get(img.image.lower())
        if not prod:
            continue
        cycles = product_data.get(prod) or []
        cands = _candidate_cycles(prod, img.current_tag)
        matched = _match_cycle(cycles, cands)
        if not matched:
            continue

        img.eol_url = f"https://endoflife.date/{prod}"
        img.is_lts = bool(matched.get("lts"))
        eol_val = matched.get("eol")
        if isinstance(eol_val, bool):
            img.is_eol = eol_val
            img.eol_date = "Vencido" if eol_val else None
            img.eol_days_left = -1 if eol_val else None
        elif isinstance(eol_val, str) and re.match(r"^\d{4}-\d{2}-\d{2}$", eol_val):
            img.eol_date = eol_val
            try:
                eol_d = date.fromisoformat(eol_val)
                delta = (eol_d - today).days
                img.eol_days_left = delta
                img.is_eol = delta < 0
            except ValueError:
                pass
