from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from typing import Any

import httpx

from backend.cache import HawkeyeCache
from backend.models import CveAffectedProduct, CveOfficialRecord, CveReference

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


async def _fetch_cve_org(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    """Fetch official CVE JSON 5.x record from CVE.org (cveawg.mitre.org)."""
    try:
        resp = await client.get(
            f"https://cveawg.mitre.org/api/cve/{cve_id.upper()}",
            timeout=12.0,
        )
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


async def _fetch_nvd_official(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    """Fetch official NVD 2.0 record from NIST (services.nvd.nist.gov)."""
    try:
        resp = await client.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": cve_id.upper()},
            timeout=12.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities") or []
            if vulns:
                return vulns[0].get("cve")
    except Exception:
        pass
    return None


async def _fetch_osv_record(client: httpx.AsyncClient, vuln_id: str) -> dict[str, Any] | None:
    try:
        resp = await client.get(f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=10.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def _extract_cvss_from_cve_org(cna: dict[str, Any], adp_list: list[dict[str, Any]]) -> dict[str, Any]:
    containers = [cna, *adp_list]
    for cont in containers:
        for m in cont.get("metrics") or []:
            for key, ver_label in (
                ("cvssV4_0", "4.0"),
                ("cvssV3_1", "3.1"),
                ("cvssV3_0", "3.0"),
                ("cvssV2_0", "2.0"),
            ):
                if key in m and isinstance(m[key], dict):
                    cv = m[key]
                    return {
                        "version": cv.get("version") or ver_label,
                        "score": cv.get("baseScore"),
                        "severity": (cv.get("baseSeverity") or "UNKNOWN").upper(),
                        "vector": cv.get("vectorString"),
                        "metrics": {
                            k: v
                            for k, v in cv.items()
                            if k not in ("version", "baseScore", "baseSeverity", "vectorString")
                        },
                    }
    return {}


def _extract_cvss_from_nvd(nvd: dict[str, Any]) -> dict[str, Any]:
    metrics = nvd.get("metrics") or {}
    for key, ver_label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        arr = metrics.get(key)
        if arr and isinstance(arr, list):
            first = arr[0]
            cv = first.get("cvssData") or {}
            return {
                "version": cv.get("version") or ver_label,
                "score": cv.get("baseScore"),
                "severity": (cv.get("baseSeverity") or first.get("baseSeverity") or "UNKNOWN").upper(),
                "vector": cv.get("vectorString"),
                "metrics": {
                    k: v
                    for k, v in cv.items()
                    if k not in ("version", "baseScore", "baseSeverity", "vectorString")
                },
            }
    return {}


async def fetch_official_cve_record(
    vuln_id: str,
    client: httpx.AsyncClient,
    cache: HawkeyeCache,
    force_refresh: bool = False,
) -> CveOfficialRecord:
    """Extract authoritative CVE details directly from official CVE.org & NVD pages/APIs."""
    clean_id = vuln_id.strip()
    if not force_refresh:
        cached = cache.get_cve(clean_id)
        if cached:
            return CveOfficialRecord(**cached)

    resolved_cve_id: str | None = clean_id.upper() if CVE_ID_RE.match(clean_id) else None
    osv_data: dict[str, Any] | None = None

    # If the caller passed GHSA / PYSEC / etc., resolve CVE alias via OSV first
    if not resolved_cve_id:
        osv_data = await _fetch_osv_record(client, clean_id)
        if osv_data:
            for alias in osv_data.get("aliases") or []:
                if isinstance(alias, str) and CVE_ID_RE.match(alias):
                    resolved_cve_id = alias.upper()
                    break

    cve_org_data: dict[str, Any] | None = None
    nvd_data: dict[str, Any] | None = None

    if resolved_cve_id:
        cve_org_data, nvd_data = await asyncio.gather(
            _fetch_cve_org(client, resolved_cve_id),
            _fetch_nvd_official(client, resolved_cve_id),
        )
    if not cve_org_data and not nvd_data and osv_data is None:
        osv_data = await _fetch_osv_record(client, clean_id)

    now_iso = datetime.now(UTC).isoformat()
    sources_used: list[str] = []
    status = "PUBLISHED"
    assigner: str | None = None
    title: str | None = None
    description = ""
    published: str | None = None
    last_modified: str | None = None
    cvss: dict[str, Any] = {}
    cwes: list[str] = []
    affected: list[CveAffectedProduct] = []
    refs_map: dict[str, CveReference] = {}
    cisa_kev = False
    cisa_kev_date: str | None = None
    cisa_required_action: str | None = None

    # 1. Parse official CVE.org JSON 5.x record
    if cve_org_data:
        sources_used.append("CVE.org (MITRE)")
        meta = cve_org_data.get("cveMetadata") or {}
        status = meta.get("state") or status
        assigner = meta.get("assignerShortName")
        published = meta.get("datePublished") or published
        last_modified = meta.get("dateUpdated") or last_modified

        containers = cve_org_data.get("containers") or {}
        cna = containers.get("cna") or {}
        adp = containers.get("adp") or []

        title = cna.get("title") or title
        for d in cna.get("descriptions") or []:
            if (d.get("lang") or "").lower().startswith("en") and d.get("value"):
                description = d["value"].strip()
                break
        if not description and cna.get("descriptions"):
            description = (cna["descriptions"][0].get("value") or "").strip()

        cvss = _extract_cvss_from_cve_org(cna, adp)

        for cont in [cna, *adp]:
            for pt in cont.get("problemTypes") or []:
                for d in pt.get("descriptions") or []:
                    cwe_id = d.get("cweId")
                    cwe_desc = d.get("description")
                    if cwe_id and cwe_desc and cwe_id not in cwe_desc:
                        label = f"{cwe_id}: {cwe_desc}"
                    else:
                        label = cwe_id or cwe_desc
                    if label and label not in cwes:
                        cwes.append(label)

        for aff in cna.get("affected") or []:
            prod = aff.get("product") or aff.get("packageName")
            if not prod:
                continue
            ver_strs: list[str] = []
            for v in aff.get("versions") or []:
                ver = v.get("version")
                st = v.get("status", "")
                lt = v.get("lessThan")
                lte = v.get("lessThanOrEqual")
                if lt:
                    ver_strs.append(f"{ver} < {lt} ({st})")
                elif lte:
                    ver_strs.append(f"{ver} <= {lte} ({st})")
                elif ver:
                    ver_strs.append(f"{ver} ({st})" if st else ver)
            affected.append(
                CveAffectedProduct(
                    vendor=aff.get("vendor"),
                    product=prod,
                    versions=ver_strs[:8],
                )
            )

        for cont in [cna, *adp]:
            for r in cont.get("references") or []:
                url = r.get("url")
                if url and url not in refs_map:
                    refs_map[url] = CveReference(
                        url=url,
                        tags=r.get("tags") or [],
                        source="CVE.org",
                    )

    # 2. Enrich / cross-verify with official NIST NVD record
    if nvd_data:
        sources_used.append("NVD (NIST)")
        published = published or nvd_data.get("published")
        last_modified = nvd_data.get("lastModified") or last_modified
        assigner = assigner or nvd_data.get("sourceIdentifier")
        status = nvd_data.get("vulnStatus") or status

        if not description:
            for d in nvd_data.get("descriptions") or []:
                if d.get("lang") == "en" and d.get("value"):
                    description = d["value"].strip()
                    break

        nvd_cvss = _extract_cvss_from_nvd(nvd_data)
        if nvd_cvss and (not cvss or cvss.get("score") is None):
            cvss = nvd_cvss

        if nvd_data.get("cisaExploitAdd"):
            cisa_kev = True
            cisa_kev_date = nvd_data.get("cisaExploitAdd")
            cisa_required_action = nvd_data.get("cisaRequiredAction")

        for w in nvd_data.get("weaknesses") or []:
            for d in w.get("description") or []:
                val = d.get("value")
                if val and val != "NVD-CWE-noinfo" and not any(val in c for c in cwes):
                    cwes.append(val)

        for r in nvd_data.get("references") or []:
            url = r.get("url")
            if url and url not in refs_map:
                refs_map[url] = CveReference(
                    url=url,
                    tags=r.get("tags") or [],
                    source="NVD",
                )

    # 3. Fallback / supplement from OSV (for GHSA / PYSEC without CVE)
    if osv_data:
        sources_used.append("OSV.dev")
        title = title or osv_data.get("summary")
        if not description:
            description = (osv_data.get("details") or osv_data.get("summary") or "").strip()
        published = published or osv_data.get("published")
        last_modified = last_modified or osv_data.get("modified")
        if not affected:
            for aff in osv_data.get("affected") or []:
                pkg = (aff.get("package") or {}).get("name")
                eco = (aff.get("package") or {}).get("ecosystem")
                if not pkg:
                    continue
                vers: list[str] = []
                for rng in aff.get("ranges") or []:
                    for ev in rng.get("events") or []:
                        if "introduced" in ev:
                            vers.append(f"desde {ev['introduced']}")
                        if "fixed" in ev:
                            vers.append(f"corregido en {ev['fixed']}")
                affected.append(CveAffectedProduct(vendor=eco, product=pkg, versions=vers[:6]))
        for r in osv_data.get("references") or []:
            url = r.get("url")
            if url and url not in refs_map:
                refs_map[url] = CveReference(
                    url=url,
                    tags=[r.get("type")] if r.get("type") else [],
                    source="OSV",
                )

    record = CveOfficialRecord(
        id=resolved_cve_id or clean_id,
        cve_id=resolved_cve_id,
        source_authority=" · ".join(sources_used) if sources_used else "Sin respuesta oficial",
        status=status,
        assigner=assigner,
        title=title,
        description=description or "No se pudo obtener la descripción oficial para este identificador.",
        published=published,
        last_modified=last_modified,
        cvss_version=str(cvss.get("version")) if cvss.get("version") else None,
        cvss_score=float(cvss["score"]) if cvss.get("score") is not None else None,
        cvss_severity=cvss.get("severity", "UNKNOWN"),
        cvss_vector=cvss.get("vector"),
        cvss_metrics=cvss.get("metrics") or {},
        cwes=cwes[:8],
        cisa_kev=cisa_kev,
        cisa_kev_date=cisa_kev_date,
        cisa_required_action=cisa_required_action,
        affected=affected[:12],
        references=list(refs_map.values())[:20],
        official_cve_url=f"https://www.cve.org/CVERecord?id={resolved_cve_id}" if resolved_cve_id else None,
        official_nvd_url=f"https://nvd.nist.gov/vuln/detail/{resolved_cve_id}" if resolved_cve_id else None,
        official_osv_url=f"https://osv.dev/vulnerability/{clean_id}",
        fetched_at=now_iso,
    )

    if sources_used:
        cache.save_cve(clean_id, record.model_dump())
        if resolved_cve_id and resolved_cve_id != clean_id:
            cache.save_cve(resolved_cve_id, record.model_dump())

    return record
