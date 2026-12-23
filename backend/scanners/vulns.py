from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx
from packaging.version import InvalidVersion, Version

from backend.cache import HawkeyeCache
from backend.models import DependencyItem, DockerImageItem, VulnerabilityRef

VULN_CACHE_TTL = 3600  # 1 hour
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
VERSION_CORE_RE = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?)")

# Canonical mapping from open-source Docker images to OSV packages and/or NVD CPE vendor:product
# Used strictly to check CVEs affecting the exact pinned version of open-source software components.
DOCKER_VULN_TARGETS: dict[str, dict[str, Any]] = {
    "quay.io/keycloak/keycloak": {
        "osv": ("Maven", "org.keycloak:keycloak-core"),
        "nvd_cpe": ("redhat", "keycloak"),
    },
    "quay.io/oauth2-proxy/oauth2-proxy": {
        "osv": ("Go", "github.com/oauth2-proxy/oauth2-proxy/v7"),
    },
    "apache/activemq-classic": {
        "osv": ("Maven", "org.apache.activemq:activemq-broker"),
        "nvd_cpe": ("apache", "activemq"),
    },
    "apache/activemq": {
        "osv": ("Maven", "org.apache.activemq:activemq-broker"),
        "nvd_cpe": ("apache", "activemq"),
    },
    "nextgenhealthcare/connect": {
        "nvd_cpe": ("nextgen", "mirth_connect"),
    },
    "chatwoot/chatwoot": {
        "nvd_cpe": ("chatwoot", "chatwoot"),
    },
    "axllent/mailpit": {
        "osv": ("Go", "github.com/axllent/mailpit"),
    },
    "dcm4che/dcm4chee-arc-psql": {
        "osv": ("Maven", "org.dcm4che:dcm4che-core"),
    },
    "nginx": {
        "nvd_cpe": ("f5", "nginx"),
        "require_patch": True,
    },
    "library/nginx": {
        "nvd_cpe": ("f5", "nginx"),
        "require_patch": True,
    },
    "redis": {
        "nvd_cpe": ("redis", "redis"),
        "require_patch": True,
    },
    "postgres": {
        "nvd_cpe": ("postgresql", "postgresql"),
        "require_patch": True,
    },
}


def _extract_severity_and_score(vuln: dict[str, Any]) -> tuple[str, float | None]:
    score: float | None = None
    severity = "UNKNOWN"

    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec.get("severity"), str):
        sev_raw = db_spec["severity"].upper()
        if sev_raw == "MODERATE":
            sev_raw = "MEDIUM"
        if sev_raw in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            severity = sev_raw

    for s in vuln.get("severity", []) or []:
        val = s.get("score")
        if isinstance(val, (int, float)):
            score = float(val)
        elif isinstance(val, str):
            try:
                score = float(val)
            except ValueError:
                pass

    if severity == "UNKNOWN":
        # Debian / Ubuntu OSV records store urgency in affected[].ecosystem_specific.urgency
        urgency_map = {
            "high": "HIGH",
            "medium": "MEDIUM",
            "low": "LOW",
            "unimportant": "LOW",
            "not yet assigned": "UNKNOWN",
        }
        for aff in vuln.get("affected", []) or []:
            urg = ((aff.get("ecosystem_specific") or {}).get("urgency") or "").lower()
            if urg in urgency_map and urgency_map[urg] != "UNKNOWN":
                severity = urgency_map[urg]
                break

    if score is not None and severity == "UNKNOWN":
        if score >= 9.0:
            severity = "CRITICAL"
        elif score >= 7.0:
            severity = "HIGH"
        elif score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

    return severity, score


def _extract_fixed_version(
    vuln: dict[str, Any],
    pkg_name: str | None = None,
    ecosystem: str | None = None,
    installed_version: str | None = None,
) -> str | None:
    inst_v: Version | None = None
    if installed_version:
        try:
            inst_v = Version(installed_version.strip().lstrip("vV"))
        except InvalidVersion:
            inst_v = None

    pairs: list[tuple[str | None, str]] = []
    for aff in vuln.get("affected", []) or []:
        pkg_obj = aff.get("package") or {}
        if ecosystem:
            aeco = pkg_obj.get("ecosystem", "")
            if aeco and aeco.lower() != ecosystem.lower():
                continue
        if pkg_name:
            apkg = pkg_obj.get("name", "")
            if apkg and apkg.lower().replace("_", "-") != pkg_name.lower().replace("_", "-"):
                continue
        for rng in aff.get("ranges", []) or []:
            cur_intro: str | None = None
            for ev in rng.get("events", []) or []:
                if isinstance(ev.get("introduced"), str):
                    cur_intro = ev["introduced"]
                elif isinstance(ev.get("fixed"), str):
                    pairs.append((cur_intro, ev["fixed"]))

    if not pairs:
        return None

    if inst_v is not None:
        bracketing: list[tuple[Version, str]] = []
        same_major: list[tuple[Version, str]] = []
        higher: list[tuple[Version, str]] = []
        inst_maj = inst_v.release[0] if inst_v.release else None

        for intro_raw, fixed_raw in pairs:
            try:
                fv = Version(fixed_raw.strip().lstrip("vV"))
            except InvalidVersion:
                continue
            if fv <= inst_v:
                continue
            higher.append((fv, fixed_raw))
            if inst_maj is not None and fv.release and fv.release[0] == inst_maj:
                same_major.append((fv, fixed_raw))
            if intro_raw and intro_raw != "0":
                try:
                    iv = Version(intro_raw.strip().lstrip("vV"))
                    if iv <= inst_v < fv:
                        bracketing.append((fv, fixed_raw))
                except InvalidVersion:
                    pass
            elif intro_raw == "0" and inst_v < fv:
                bracketing.append((fv, fixed_raw))

        if bracketing:
            # Lowest fixed version among ranges that explicitly bracket installed_version (avoids jumping majors unnecessarily),
            # preferring same major if multiple ranges start at "0".
            same_maj_br = [
                x for x in bracketing if inst_maj is not None and x[0].release and x[0].release[0] == inst_maj
            ]
            pool = same_maj_br or bracketing
            return min(pool, key=lambda x: x[0])[1]
        if same_major:
            return min(same_major, key=lambda x: x[0])[1]
        if higher:
            return min(higher, key=lambda x: x[0])[1]
        return None

    return pairs[0][1]


def _osv_vuln_to_ref(
    vuln: dict[str, Any],
    component_name: str,
    component_type: str,
    subproject: str | None,
    *,
    is_transitive: bool = False,
    manifest_file: str | None = None,
    ecosystem: str | None = None,
    pkg_name: str | None = None,
    installed_version: str | None = None,
    parent_package: str | None = None,
) -> VulnerabilityRef:
    osv_id = vuln.get("id", "UNKNOWN")
    aliases = [a for a in (vuln.get("aliases") or []) if isinstance(a, str)]
    cve_id: str | None = None
    if CVE_RE.fullmatch(osv_id):
        cve_id = osv_id.upper()
    else:
        for a in aliases:
            if CVE_RE.fullmatch(a):
                cve_id = a.upper()
                break
        if not cve_id:
            m_emb = CVE_RE.search(osv_id)
            if m_emb:
                cve_id = m_emb.group(0).upper()

    display_id = cve_id or osv_id
    severity, score = _extract_severity_and_score(vuln)
    summary = vuln.get("summary") or (vuln.get("details") or "").splitlines()[0][:180]
    fixed = _extract_fixed_version(
        vuln,
        pkg_name=pkg_name,
        ecosystem=ecosystem,
        installed_version=installed_version,
    )
    official_url = (
        f"https://www.cve.org/CVERecord?id={cve_id}"
        if cve_id
        else f"https://osv.dev/vulnerability/{osv_id}"
    )

    return VulnerabilityRef(
        id=display_id,
        cve_id=cve_id,
        aliases=list(dict.fromkeys([osv_id, *aliases])),
        summary=summary.strip(),
        severity=severity,
        cvss_score=score,
        fixed_version=fixed,
        source="osv",
        official_url=official_url,
        affected_component=component_name,
        package_name=pkg_name,
        installed_version=installed_version,
        ecosystem=ecosystem,
        parent_package=parent_package,
        component_type=component_type,  # type: ignore[arg-type]
        is_transitive=is_transitive,
        manifest_file=manifest_file,
        subproject=subproject,
    )


async def _fetch_osv_vuln_detail(
    client: httpx.AsyncClient, cache: HawkeyeCache, osv_id: str
) -> dict[str, Any] | None:
    cache_key = f"osv:vuln:{osv_id}"
    cached = cache.get_kv(cache_key)
    if cached is not None:
        return cached
    try:
        resp = await client.get(f"https://api.osv.dev/v1/vulns/{osv_id}", timeout=10.0)
        if resp.status_code == 200:
            data = resp.json()
            cache.set_kv(cache_key, data, VULN_CACHE_TTL)
            return data
    except Exception:
        pass
    return None


async def _query_osv_batch(
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    queries: list[tuple[str, str, str]],  # (ecosystem, package_name, version)
) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    """Batch query OSV.dev and hydrate matched vulnerability objects."""
    if not queries:
        return {}

    results_map: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    uncached: list[tuple[str, str, str]] = []

    for q in dict.fromkeys(queries):
        ckey = f"osv:q:{q[0]}:{q[1]}:{q[2]}"
        cached = cache.get_kv(ckey)
        if cached is not None:
            results_map[q] = cached
        else:
            uncached.append(q)

    if not uncached:
        return results_map

    # Query OSV in chunks of 80; track only successful chunks so transient errors are never cached
    matched_ids_per_query: dict[tuple[str, str, str], list[str]] = {}
    all_vuln_ids: set[str] = set()

    for i in range(0, len(uncached), 80):
        chunk = uncached[i : i + 80]
        payload = {
            "queries": [
                {"package": {"ecosystem": eco, "name": pkg}, "version": ver}
                for eco, pkg, ver in chunk
            ]
        }
        try:
            resp = await client.post("https://api.osv.dev/v1/querybatch", json=payload, timeout=15.0)
            if resp.status_code != 200:
                for q in chunk:
                    results_map[q] = []
                continue
            batch_res = resp.json().get("results", []) or []
            for q, entry in zip(chunk, batch_res, strict=False):
                vids = [v["id"] for v in (entry.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
                matched_ids_per_query[q] = vids
                all_vuln_ids.update(vids)
        except Exception:
            for q in chunk:
                results_map[q] = []

    # Hydrate all unique matched vulnerability IDs concurrently
    sem = asyncio.Semaphore(10)
    hydrated: dict[str, dict[str, Any]] = {}

    async def _hydrate(vid: str) -> None:
        async with sem:
            data = await _fetch_osv_vuln_detail(client, cache, vid)
            if data:
                hydrated[vid] = data

    await asyncio.gather(*(_hydrate(vid) for vid in all_vuln_ids))

    for q, vids in matched_ids_per_query.items():
        vlist = [hydrated[vid] for vid in vids if vid in hydrated]
        results_map[q] = vlist
        ckey = f"osv:q:{q[0]}:{q[1]}:{q[2]}"
        cache.set_kv(ckey, vlist, VULN_CACHE_TTL)

    return results_map


def _version_matches_nvd_cpe(ver_str: str, cpe_match: dict[str, Any]) -> bool:
    """Verify whether ver_str falls inside an NVD cpeMatch version range."""
    if not cpe_match.get("vulnerable", True):
        return False
    try:
        v = Version(ver_str)
    except InvalidVersion:
        return True

    def _p(s: str | None) -> Version | None:
        if not s:
            return None
        try:
            return Version(s)
        except InvalidVersion:
            return None

    v_si = _p(cpe_match.get("versionStartIncluding"))
    v_se = _p(cpe_match.get("versionStartExcluding"))
    v_ei = _p(cpe_match.get("versionEndIncluding"))
    v_ee = _p(cpe_match.get("versionEndExcluding"))

    if v_si and v < v_si:
        return False
    if v_se and v <= v_se:
        return False
    if v_ei and v > v_ei:
        return False
    if v_ee and v >= v_ee:
        return False
    return True


async def _query_nvd_cpe_vulns(
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    vendor: str,
    product: str,
    version: str,
    component_name: str,
    subproject: str | None,
) -> list[VulnerabilityRef]:
    """Query official NVD v2 API for CVEs affecting a specific vendor:product:version."""
    cache_key = f"nvd:cpe:{vendor}:{product}:{version}"
    cached = cache.get_kv(cache_key)
    if cached is not None:
        return [
            VulnerabilityRef(
                **{**row, "affected_component": component_name, "subproject": subproject}
            )
            for row in cached
        ]

    cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    refs: list[VulnerabilityRef] = []
    try:
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cpeName": cpe_name, "resultsPerPage": 20},
            timeout=12.0,
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        for item in data.get("vulnerabilities", []) or []:
            cve = item.get("cve") or {}
            cve_id = cve.get("id")
            if not cve_id:
                continue
            if cve.get("vulnStatus") == "Rejected":
                continue

            # Double-check version match against configurations when present
            configs = cve.get("configurations") or []
            if configs:
                matched = False
                for cfg in configs:
                    for node in cfg.get("nodes") or []:
                        for cm in node.get("cpeMatch") or []:
                            crit = cm.get("criteria", "")
                            if f":{vendor}:{product}:" in crit and _version_matches_nvd_cpe(version, cm):
                                matched = True
                                break
                if not matched:
                    continue

            desc = ""
            for d in cve.get("descriptions") or []:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            score: float | None = None
            severity = "UNKNOWN"
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                arr = metrics.get(key)
                if arr and isinstance(arr, list):
                    cdata = arr[0].get("cvssData") or {}
                    if cdata.get("baseScore") is not None:
                        score = float(cdata["baseScore"])
                    sev = cdata.get("baseSeverity") or arr[0].get("baseSeverity")
                    if isinstance(sev, str):
                        severity = sev.upper()
                    break

            refs.append(
                VulnerabilityRef(
                    id=cve_id,
                    cve_id=cve_id,
                    aliases=[cve_id],
                    summary=desc[:200].strip(),
                    severity=severity,
                    cvss_score=score,
                    source="nvd",
                    official_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    affected_component=component_name,
                    component_type="docker",
                    subproject=subproject,
                )
            )
    except Exception:
        return []

    # Cache for 2 hours to respect NVD public rate limits cleanly
    cache.set_kv(cache_key, [r.model_dump() for r in refs], 7200)
    return refs


async def enrich_vulnerabilities(
    deps: list[DependencyItem],
    images: list[DockerImageItem],
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    transitive_pkgs: list[dict[str, str | None]] | None = None,
) -> list[VulnerabilityRef]:
    """Attach vulnerability references to direct deps, lockfile transitives, and Docker OSS pieces."""
    # 1. Batch query OSV for direct deps + lockfile transitives + OSV-mapped Docker components
    osv_eco_map = {
        "npm": "npm",
        "PyPI": "PyPI",
        "Go": "Go",
        "Maven": "Maven",
        "Cargo": "crates.io",
        "GitHub Actions": "GitHub Actions",
    }
    osv_queries: list[tuple[str, str, str]] = []
    for d in deps:
        osv_eco = osv_eco_map.get(d.ecosystem)
        if osv_eco and d.current_version:
            osv_queries.append((osv_eco, d.name, d.current_version))

    for tp in transitive_pkgs or []:
        eco, name, ver = tp.get("ecosystem"), tp.get("name"), tp.get("version")
        osv_eco = osv_eco_map.get(eco or "")
        if osv_eco and name and ver:
            osv_queries.append((osv_eco, name, ver))

    docker_osv_map: dict[int, tuple[str, str, str]] = {}
    docker_nvd_tasks: list[tuple[int, str, str, str]] = []

    for idx, img in enumerate(images):
        if img.status == "internal":
            continue
        target = DOCKER_VULN_TARGETS.get(img.image) or DOCKER_VULN_TARGETS.get(img.repository)
        if not target:
            continue
        m = VERSION_CORE_RE.match(img.current_tag)
        if not m:
            continue
        ver = m.group(1)
        if target.get("require_patch") and ver.count(".") < 2:
            continue

        if "osv" in target:
            eco, pkg = target["osv"]
            q = (eco, pkg, ver)
            docker_osv_map[idx] = q
            osv_queries.append(q)
        elif "nvd_cpe" in target:
            vendor, product = target["nvd_cpe"]
            docker_nvd_tasks.append((idx, vendor, product, ver))

    osv_results = await _query_osv_batch(client, cache, osv_queries)

    all_vulns: list[VulnerabilityRef] = []

    for d in deps:
        osv_eco = osv_eco_map.get(d.ecosystem)
        q = (osv_eco or d.ecosystem, d.name, d.current_version)
        matched = osv_results.get(q, [])
        refs: list[VulnerabilityRef] = []
        seen_ids: set[str] = set()
        for v in matched:
            ref = _osv_vuln_to_ref(
                v,
                f"{d.name}@{d.current_version}",
                "dependency",
                d.subproject,
                is_transitive=False,
                manifest_file=d.manifest_file,
                ecosystem=d.ecosystem,
                pkg_name=d.name,
                installed_version=d.current_version,
            )
            if ref.id not in seen_ids:
                seen_ids.add(ref.id)
                refs.append(ref)
        d.vulnerabilities = refs
        all_vulns.extend(refs)

    # Attach lockfile transitive vulnerabilities
    for tp in transitive_pkgs or []:
        eco, name, ver = tp.get("ecosystem"), tp.get("name"), tp.get("version")
        if not (eco and name and ver):
            continue
        osv_eco = osv_eco_map.get(eco, eco)
        matched = osv_results.get((osv_eco, name, ver), [])
        for v in matched:
            ref = _osv_vuln_to_ref(
                v,
                f"{name}@{ver}",
                "dependency",
                tp.get("subproject"),
                is_transitive=True,
                manifest_file=tp.get("manifest_file"),
                ecosystem=eco,
                pkg_name=name,
                installed_version=ver,
                parent_package=tp.get("parent_package"),
            )
            all_vulns.append(ref)

    # Attach OSV-mapped Docker image vulns
    for idx, q in docker_osv_map.items():
        img = images[idx]
        matched = osv_results.get(q, [])
        refs = []
        seen_ids = set()
        for v in matched:
            ref = _osv_vuln_to_ref(v, f"{img.image}:{img.current_tag}", "docker", img.subproject)
            if ref.id not in seen_ids:
                seen_ids.add(ref.id)
                refs.append(ref)
        img.vulnerabilities.extend(refs)
        all_vulns.extend(refs)

    # Query NVD CPE gently (serial/throttled to respect NVD public API limits)
    nvd_sem = asyncio.Semaphore(2)

    async def _run_nvd(idx: int, vendor: str, product: str, ver: str) -> None:
        img = images[idx]
        async with nvd_sem:
            refs = await _query_nvd_cpe_vulns(
                client,
                cache,
                vendor,
                product,
                ver,
                f"{img.image}:{img.current_tag}",
                img.subproject,
            )
            existing = {v.id for v in img.vulnerabilities}
            for r in refs:
                if r.id not in existing:
                    existing.add(r.id)
                    img.vulnerabilities.append(r)
                    all_vulns.append(r)

    if docker_nvd_tasks:
        await asyncio.gather(*(_run_nvd(*t) for t in docker_nvd_tasks))

    # Deduplicate project-level list by (vuln_id, component) and sort by severity/score
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    dedup_all: dict[tuple[str, str], VulnerabilityRef] = {}
    for v in all_vulns:
        dedup_all[(v.id, v.affected_component)] = v

    sorted_vulns = sorted(
        dedup_all.values(),
        key=lambda v: (sev_rank.get(v.severity, 4), -(v.cvss_score or 0.0), v.id),
    )
    return sorted_vulns
