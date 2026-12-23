from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from backend.cache import HawkeyeCache
from backend.models import DependencyItem, DockerImageItem, ProjectReport
from backend.monitor import HawkeyeMonitor
from backend.scanners.changelog import fetch_changelog_report
from backend.scanners.eol import enrich_docker_eol


@pytest.mark.asyncio
async def test_changelog_filters_range_and_flags_breaking_changes(tmp_path: Path):
    cache = HawkeyeCache(db_path=tmp_path / "cl.db")

    def handler(request: httpx.Request) -> httpx.Response:
        if "api.github.com/repos/dcm4che/dcm4chee-arc-light/releases" in str(request.url):
            return httpx.Response(
                200,
                json=[
                    {
                        "tag_name": "5.36.0",
                        "name": "5.36.0",
                        "published_at": "2026-12-01T00:00:00Z",
                        "html_url": "https://github.com/dcm4che/dcm4chee-arc-light/releases/tag/5.36.0",
                        "body": "## Breaking Change\nLDAP schema updated; run migration guide.",
                        "draft": False,
                        "prerelease": False,
                    },
                    {
                        "tag_name": "5.35.3",
                        "name": "5.35.3",
                        "published_at": "2026-11-10T00:00:00Z",
                        "html_url": "https://github.com/dcm4che/dcm4chee-arc-light/releases/tag/5.35.3",
                        "body": "Minor bug fixes.",
                        "draft": False,
                        "prerelease": False,
                    },
                    {
                        "tag_name": "5.35.2",
                        "name": "5.35.2",
                        "published_at": "2026-10-01T00:00:00Z",
                        "html_url": "https://github.com/dcm4che/dcm4chee-arc-light/releases/tag/5.35.2",
                        "body": "Current release.",
                        "draft": False,
                        "prerelease": False,
                    },
                ],
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        rep = await fetch_changelog_report(
            ecosystem="Docker",
            name="dcm4che/dcm4chee-arc-psql",
            from_version="5.35.2-secure",
            to_version="5.36.0-secure",
            client=client,
            cache=cache,
        )

    assert rep.github_repo == "dcm4che/dcm4chee-arc-light"
    assert rep.has_breaking is True
    assert [r.tag for r in rep.releases] == ["5.36.0", "5.35.3"]
    assert rep.compare_url == "https://github.com/dcm4che/dcm4chee-arc-light/compare/5.35.2...5.36.0"


@pytest.mark.asyncio
async def test_eol_enrichment_detects_active_lts_and_expired_cycles(tmp_path: Path):
    cache = HawkeyeCache(db_path=tmp_path / "eol.db")

    def handler(request: httpx.Request) -> httpx.Response:
        if "endoflife.date/api/nodejs.json" in str(request.url):
            return httpx.Response(
                200,
                json=[
                    {"cycle": "22", "eol": "2027-04-30", "lts": "2024-10-29"},
                    {"cycle": "20", "eol": "2026-04-30", "lts": "2023-10-24"},
                ],
            )
        return httpx.Response(404)

    imgs = [
        DockerImageItem(
            service="web",
            image="node",
            registry="docker.io",
            namespace="library",
            repository="node",
            current_tag="22-alpine",
            source_file="Dockerfile",
        ),
        DockerImageItem(
            service="legacy",
            image="node",
            registry="docker.io",
            namespace="library",
            repository="node",
            current_tag="20-bookworm-slim",
            source_file="visor/Dockerfile",
        ),
    ]
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await enrich_docker_eol(imgs, client, cache)

    assert imgs[0].eol_date == "2027-04-30"
    assert imgs[0].is_lts is True
    assert imgs[0].is_eol is False
    assert imgs[1].eol_date == "2026-04-30"
    assert imgs[1].is_eol is True
    assert (imgs[1].eol_days_left or 0) < 0


def test_compute_version_drifts_flags_mismatched_and_ignores_aligned():
    rep = ProjectReport(
        name="platform-stack",
        path="/tmp/platform-stack",
        is_composite=True,
        subprojects=["web-viewer", "customer-portal"],
        dependencies=[
            DependencyItem(
                name="react",
                ecosystem="npm",
                current_version="19.3.0",
                spec_raw="^19.3.0",
                manifest_file="web-viewer/package.json",
                subproject="web-viewer",
            ),
            DependencyItem(
                name="react",
                ecosystem="npm",
                current_version="19.3.0",
                spec_raw="^19.3.0",
                manifest_file="customer-portal/web/package.json",
                subproject="customer-portal",
            ),
            DependencyItem(
                name="zod",
                ecosystem="npm",
                current_version="4.6.2",
                spec_raw="^4.6.2",
                manifest_file="web-viewer/package.json",
                subproject="web-viewer",
            ),
            DependencyItem(
                name="zod",
                ecosystem="npm",
                current_version="4.6.5",
                spec_raw="^4.6.5",
                manifest_file="customer-portal/web/package.json",
                subproject="customer-portal",
            ),
        ],
        docker_images=[
            DockerImageItem(
                service="mwl",
                image="node",
                registry="docker.io",
                namespace="library",
                repository="node",
                current_tag="22-alpine",
                source_file="web-viewer/Dockerfile",
                subproject="web-viewer",
            ),
            DockerImageItem(
                service="visor",
                image="node",
                registry="docker.io",
                namespace="library",
                repository="node",
                current_tag="20-bookworm-slim",
                source_file="customer-portal/visor/Dockerfile",
                subproject="customer-portal",
            ),
        ],
    )
    drifts = HawkeyeMonitor.compute_version_drifts(rep)
    comps = {d.component: d.versions for d in drifts}
    assert "react" not in comps
    assert comps["zod"] == ["4.6.2", "4.6.5"]
    assert comps["node"] == ["20-bookworm-slim", "22-alpine"]


def test_logo_assets_exist_with_valid_signatures():
    assets = Path(__file__).resolve().parent.parent / "frontend" / "assets"
    png_bytes = (assets / "hawkeye-logo.png").read_bytes()
    ico_bytes = (assets / "favicon.ico").read_bytes()
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert ico_bytes.startswith(b"\x00\x00\x01\x00")
