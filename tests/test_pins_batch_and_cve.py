from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from backend.cache import HawkeyeCache
from backend.executor import UpdateExecutor
from backend.models import DependencyItem, DockerImageItem, ProjectReport, VulnerabilityRef
from backend.monitor import HawkeyeMonitor
from backend.scanners.cve_fetcher import fetch_official_cve_record


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@hawkeye.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Hawkeye Test"], cwd=repo, check=True)


def _git_commit_all(repo: Path, msg: str = "init") -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo, check=True, capture_output=True)


@pytest.mark.asyncio
async def test_batch_update_commits_unified_branch_without_touching_main(tmp_path: Path):
    repo = tmp_path / "stack-repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:16-alpine\n"
        "  cache:\n"
        "    image: redis:7-alpine\n",
        encoding="utf-8",
    )
    (repo / ".hawkeye.yml").write_text("version: 1\ntest: echo batch-ok\n", encoding="utf-8")
    _git_commit_all(repo)

    cache = HawkeyeCache(db_path=tmp_path / "hawkeye.db")
    ex = UpdateExecutor(
        cache=cache,
        on_broadcast=lambda _t, _d: None,
        on_activity=lambda _k, _m, _p: None,
    )
    job = ex.enqueue_update_batch(
        project="stack-repo",
        subproject=None,
        repo_path=repo,
        items=[
            {
                "kind": "update_docker",
                "component": "postgres",
                "service": "db",
                "ecosystem": "Docker",
                "source_file": "docker-compose.yml",
                "from_version": "16-alpine",
                "to_version": "17-alpine",
            },
            {
                "kind": "update_docker",
                "component": "redis",
                "service": "cache",
                "ecosystem": "Docker",
                "source_file": "docker-compose.yml",
                "from_version": "7-alpine",
                "to_version": "8-alpine",
            },
        ],
    )
    await ex._run_job(job)
    assert job.status == "passed"
    assert "postgres:17-alpine" in job.diff
    assert "redis:8-alpine" in job.diff

    committed = await ex.commit_job(job.id)
    assert committed.status == "committed"
    assert committed.commit_hash
    assert committed.worktree_path is None

    # Main branch working directory must remain completely untouched
    main_text = (repo / "docker-compose.yml").read_text(encoding="utf-8")
    assert "postgres:16-alpine" in main_text
    assert "redis:7-alpine" in main_text
    # New branch exists with the committed changes
    branch_file = subprocess.check_output(
        ["git", "-C", str(repo), "show", f"{committed.branch}:docker-compose.yml"], text=True
    )
    assert "postgres:17-alpine" in branch_file
    assert "redis:8-alpine" in branch_file


def test_pin_silences_update_counter_but_preserves_cve_alerts(tmp_path: Path):
    repo = tmp_path / "demo"
    repo.mkdir()
    mon = HawkeyeMonitor(projects_root=tmp_path)
    mon.cache = HawkeyeCache(db_path=tmp_path / "pins.db")

    cve = VulnerabilityRef(
        id="CVE-2026-99999",
        cve_id="CVE-2026-99999",
        severity="CRITICAL",
        affected_component="node:22-alpine",
        component_type="docker",
    )
    rep = ProjectReport(
        name="demo",
        path=str(repo),
        docker_images=[
            DockerImageItem(
                service="web",
                image="node",
                registry="docker.io",
                namespace="library",
                repository="node",
                current_tag="22-alpine",
                latest_tag="26-alpine",
                status="outdated",
                risk="ALTO",
                source_file="Dockerfile",
                vulnerabilities=[cve],
            )
        ],
        dependencies=[
            DependencyItem(
                name="fastapi",
                ecosystem="PyPI",
                current_version="0.139.0",
                spec_raw="==0.139.0",
                latest_version="0.140.0",
                status="outdated",
                risk="MEDIO",
                manifest_file="pyproject.toml",
            )
        ],
        vulnerabilities=[cve],
        outdated_docker_count=1,
        outdated_deps_count=1,
        vuln_count=1,
        critical_vuln_count=1,
    )
    mon.projects["demo"] = rep

    res = mon.pin_component("demo", None, "docker", "node", "Rama LTS 22")
    updated = res["project"]
    assert updated["outdated_docker_count"] == 0
    assert updated["pinned_count"] == 1
    assert updated["docker_images"][0]["status"] == "pinned"
    assert updated["docker_images"][0]["pin_reason"] == "Rama LTS 22"
    # Critically: CVEs must NEVER be silenced by a pin!
    assert updated["vuln_count"] == 1
    assert len(updated["docker_images"][0]["vulnerabilities"]) == 1

    # Exporting contract persists the pin into .hawkeye.yml
    saved = mon.write_project_contract("demo", None)
    assert "Rama LTS 22" in saved["yaml_preview"]

    # Unpinning restores outdated count
    unpinned = mon.unpin_component("demo", None, "docker", "node")["project"]
    assert unpinned["outdated_docker_count"] == 1
    assert unpinned["pinned_count"] == 0


@pytest.mark.asyncio
async def test_official_cve_fetcher_resolves_ghsa_and_merges_cve_org_nvd_kev(tmp_path: Path):
    cache = HawkeyeCache(db_path=tmp_path / "cve.db")

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.osv.dev/v1/vulns/GHSA-demo-1234" in url:
            return httpx.Response(200, json={"id": "GHSA-demo-1234", "aliases": ["CVE-2026-42424"]})
        if "cveawg.mitre.org/api/cve/CVE-2026-42424" in url:
            return httpx.Response(
                200,
                json={
                    "cveMetadata": {
                        "state": "PUBLISHED",
                        "assignerShortName": "github_m",
                        "datePublished": "2026-11-01T00:00:00Z",
                    },
                    "containers": {
                        "cna": {
                            "title": "Demo RCE vulnerability",
                            "descriptions": [{"lang": "en", "value": "Official CVE.org description."}],
                            "metrics": [
                                {
                                    "cvssV3_1": {
                                        "version": "3.1",
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        "attackVector": "NETWORK",
                                    }
                                }
                            ],
                            "affected": [
                                {
                                    "vendor": "acme",
                                    "product": "widget",
                                    "versions": [{"version": "1.0.0", "lessThan": "1.2.0", "status": "affected"}],
                                }
                            ],
                            "references": [{"url": "https://example.org/advisory", "tags": ["Vendor Advisory"]}],
                        }
                    },
                },
            )
        if "services.nvd.nist.gov" in url:
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2026-42424",
                                "vulnStatus": "Analyzed",
                                "cisaExploitAdd": "2026-11-05",
                                "cisaRequiredAction": "Apply vendor patch immediately.",
                                "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(mock_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        rec = await fetch_official_cve_record("GHSA-demo-1234", client, cache)

    assert rec.id == "CVE-2026-42424"
    assert rec.cve_id == "CVE-2026-42424"
    assert "CVE.org" in rec.source_authority
    assert "NVD" in rec.source_authority
    assert rec.cvss_score == 9.8
    assert rec.cvss_severity == "CRITICAL"
    assert rec.cisa_kev is True
    assert rec.cisa_kev_date == "2026-11-05"
    assert "CWE-78" in rec.cwes
    assert rec.affected[0].product == "widget"
    # Cached for subsequent offline reads
    assert cache.get_cve("CVE-2026-42424") is not None
