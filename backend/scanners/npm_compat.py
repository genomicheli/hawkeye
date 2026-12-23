from __future__ import annotations

import re

import httpx
from packaging.version import InvalidVersion, Version

from backend.cache import HawkeyeCache

NPM_VERSIONS_CACHE_TTL = 3600  # 1 hour

PEER_CONFLICT_RE = re.compile(
    r"peer(?:Optional)?\s+(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@\"([^\"]+)\"\s+from\s+(\S+)",
    re.IGNORECASE,
)
COMPARATOR_RE = re.compile(r"^(>=|<=|>|<|=|\^|~)?v?(\d+(?:\.(?:\d+|x|\*)){0,2})$", re.IGNORECASE)


def parse_npm_eresolve_conflict(logs: list[str]) -> tuple[str, str, str] | None:
    """Extract (package_name, required_semver_range, requester) from npm ERESOLVE logs."""
    for line in logs:
        m = PEER_CONFLICT_RE.search(line)
        if m:
            return m.group(1), m.group(2).strip(), m.group(3).strip()
    return None


def _parse_triplet(raw: str) -> tuple[int, int, int, int]:
    """Return (major, minor, patch, parts_specified) treating x/* as wildcards."""
    parts = raw.lower().split(".")
    nums: list[int] = []
    for p in parts:
        if p in ("x", "*"):
            break
        nums.append(int(p))
    spec = len(nums)
    while len(nums) < 3:
        nums.append(0)
    return nums[0], nums[1], nums[2], spec


def _matches_single_comparator(v: Version, token: str) -> bool:
    tok = token.strip()
    if not tok or tok in ("*", "x", "X", "latest"):
        return True
    m = COMPARATOR_RE.match(tok)
    if not m:
        return True
    op = m.group(1) or "="
    raw_num = m.group(2)
    maj, min_, pat, spec = _parse_triplet(raw_num)
    base = Version(f"{maj}.{min_}.{pat}")

    if op == ">=":
        return v >= base
    if op == "<=":
        if spec == 1:
            return v < Version(f"{maj + 1}.0.0")
        if spec == 2:
            return v < Version(f"{maj}.{min_ + 1}.0")
        return v <= base
    if op == ">":
        if spec == 1:
            return v >= Version(f"{maj + 1}.0.0")
        if spec == 2:
            return v >= Version(f"{maj}.{min_ + 1}.0")
        return v > base
    if op == "<":
        return v < base
    if op == "^":
        if v < base:
            return False
        if maj > 0:
            upper = Version(f"{maj + 1}.0.0")
        elif min_ > 0:
            upper = Version(f"0.{min_ + 1}.0")
        else:
            upper = Version(f"0.0.{pat + 1}")
        return v < upper
    if op == "~":
        if v < base:
            return False
        if spec == 1:
            upper = Version(f"{maj + 1}.0.0")
        else:
            upper = Version(f"{maj}.{min_ + 1}.0")
        return v < upper
    # Exact / wildcard '='
    if spec == 1:
        return base <= v < Version(f"{maj + 1}.0.0")
    if spec == 2:
        return base <= v < Version(f"{maj}.{min_ + 1}.0")
    return v == base


def satisfies_npm_range(version_str: str, range_str: str) -> bool:
    """Evaluate an npm semver range (supports ||, space-AND, >=, <=, >, <, ^, ~, x)."""
    try:
        v = Version(version_str.lstrip("v"))
    except InvalidVersion:
        return False

    # Normalize spaces after operators like ">= 4.8.4" -> ">=4.8.4"
    cleaned = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", range_str.strip())
    for branch in cleaned.split("||"):
        branch = branch.strip()
        if not branch:
            continue
        tokens = branch.split()
        if all(_matches_single_comparator(v, t) for t in tokens):
            return True
    return False


def pick_highest_compatible_npm_version(
    versions: list[str], range_str: str, max_below: str | None = None
) -> str | None:
    """Return the highest stable version satisfying range_str (and < max_below if specified)."""
    cap: Version | None = None
    if max_below:
        try:
            cap = Version(max_below.lstrip("v"))
        except InvalidVersion:
            cap = None

    candidates: list[tuple[Version, str]] = []
    for raw in versions:
        if "-" in raw:  # skip prereleases (-alpha, -beta, -rc, -dev)
            continue
        try:
            v = Version(raw.lstrip("v"))
        except InvalidVersion:
            continue
        if v.is_prerelease or v.is_devrelease:
            continue
        if cap is not None and v >= cap:
            continue
        if satisfies_npm_range(raw, range_str):
            candidates.append((v, raw))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


async def resolve_highest_compatible_npm(
    package: str,
    range_str: str,
    failed_version: str | None,
    cache: HawkeyeCache,
) -> str | None:
    """Query npm abbreviated metadata and return the highest stable version matching range_str."""
    ckey = f"npm:allvers:{package}"
    versions: list[str] | None = cache.get_kv(ckey)

    if versions is None:
        encoded = package.replace("/", "%2F")
        try:
            async with httpx.AsyncClient(
                headers={
                    "User-Agent": "Hawkeye-Dependency-Monitor/2.0",
                    "Accept": "application/vnd.npm.install-v1+json",
                },
                timeout=12.0,
            ) as client:
                resp = await client.get(f"https://registry.npmjs.org/{encoded}")
                if resp.status_code == 200:
                    data = resp.json()
                    versions = [
                        v
                        for v in (data.get("versions") or {})
                        if isinstance(v, str) and "-" not in v
                    ]
                    cache.set_kv(ckey, versions, NPM_VERSIONS_CACHE_TTL)
        except Exception:
            return None

    if not versions:
        return None
    return pick_highest_compatible_npm_version(versions, range_str, max_below=failed_version)
