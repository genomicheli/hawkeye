from __future__ import annotations

from pathlib import Path

import pytest

from backend.cache import HawkeyeCache
from backend.scanners.deps import (
    _compare_versions,
    parse_lockfile_transitive_packages,
    parse_project_dependencies,
)
from backend.scanners.discovery import DiscoveredProject
from backend.scanners.docker import (
    _read_env_file,
    docker_tag_risk,
    is_newer_tag,
    normalize_docker_tag,
    parse_project_docker_images,
    tag_shape,
)


def test_docker_tag_shape_and_dcm4che_vendor_ordering():
    assert tag_shape("2.6.14-35.2") == tag_shape("2.6.15-36.0")
    assert is_newer_tag("2.6.15-36.0", "2.6.14-35.2") is True
    assert is_newer_tag("2.6.14-35.1", "2.6.14-35.2") is False
    assert docker_tag_risk("2.6.14-35.2", "2.6.15-36.0") == "ALTO"
    # Non-release tags are rejected
    assert normalize_docker_tag("latest") is None
    assert normalize_docker_tag("5.36.0-rc1") is None
    assert normalize_docker_tag("26.9.0-beta.1") is None
    # Prefixed tags like pg16 and v7.15.6 work cleanly
    assert tag_shape("pg16") == tag_shape("pg18")
    assert is_newer_tag("pg18", "pg16") is True
    assert tag_shape("v7.15.6") == tag_shape("v7.16.0")
    assert docker_tag_risk("v7.15.6", "v7.16.0") == "MEDIO"


def test_env_file_strips_unquoted_inline_comments(tmp_path: Path):
    """Preventive bug #7: unquoted inline comments in versions.env/.env must not pollute tags."""
    env_file = tmp_path / "versions.env"
    env_file.write_text(
        'NGINX_IMAGE_TAG=1.30-alpine # stable mainline\n'
        'QUOTED_VAL="foo#bar"\n'
        "KEYCLOAK_IMAGE_TAG=26.8.2\n",
        encoding="utf-8",
    )
    vals = _read_env_file(env_file)
    assert vals["NGINX_IMAGE_TAG"] == "1.30-alpine"
    assert vals["QUOTED_VAL"] == "foo#bar"
    assert vals["KEYCLOAK_IMAGE_TAG"] == "26.8.2"


def test_parse_docker_compose_and_versions_env_interpolation(tmp_path: Path):
    (tmp_path / "versions.env").write_text("ARC_IMAGE_TAG=5.35.2-secure\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  arc:\n"
        "    image: dcm4che/dcm4chee-arc-psql:${ARC_IMAGE_TAG}\n"
        "  custom:\n"
        "    image: ghcr.io/example-org/portal-api:0.1.3\n",
        encoding="utf-8",
    )
    proj = DiscoveredProject(
        name="stack-test", path=tmp_path, internal_prefixes=("ghcr.io/example-org/",)
    )
    imgs = parse_project_docker_images(proj)
    by_img = {i.image: i for i in imgs}
    assert by_img["dcm4che/dcm4chee-arc-psql"].current_tag == "5.35.2-secure"
    assert "versions.env (ARC_IMAGE_TAG)" in (by_img["dcm4che/dcm4chee-arc-psql"].version_source or "")
    assert by_img["ghcr.io/example-org/portal-api"].status == "internal"


def test_parse_lockfile_transitives_excludes_direct_deps(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "^19.3.0"}}\n', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {'
        '  "": {},'
        '  "node_modules/react": {"version": "19.3.0"},'
        '  "node_modules/cross-spawn": {"version": "7.0.6"},'
        '  "node_modules/vite/node_modules/esbuild": {"version": "0.24.0"}'
        "}}\n",
        encoding="utf-8",
    )
    proj = DiscoveredProject(name="web-app", path=tmp_path)
    direct = parse_project_dependencies(proj)
    trans = parse_lockfile_transitive_packages(proj, direct)
    names = {(t["name"], t["version"]) for t in trans}
    assert ("react", "19.3.0") not in names
    assert ("cross-spawn", "7.0.6") in names
    assert ("esbuild", "0.24.0") in names


@pytest.mark.asyncio
async def test_osv_transient_failure_is_not_cached(tmp_path: Path):
    """Preventive bug #8: a failed HTTP call to OSV.dev must NOT be cached as [] for 1 hour."""
    import httpx

    from backend.scanners.vulns import _query_osv_batch

    cache = HawkeyeCache(db_path=tmp_path / "test.db")

    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    transport = httpx.MockTransport(failing_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        res = await _query_osv_batch(client, cache, [("PyPI", "fastapi", "0.139.0")])

    assert res[("PyPI", "fastapi", "0.139.0")] == []
    # Critically: the failed query must NOT have been written to cache!
    assert cache.get_kv("osv:q:PyPI:fastapi:0.139.0") is None


def test_compare_versions_risk_levels():
    assert _compare_versions("1.2.3", "2.0.0") == ("outdated", "ALTO")
    assert _compare_versions("1.2.3", "1.3.0") == ("outdated", "MEDIO")
    assert _compare_versions("1.2.3", "1.2.4") == ("outdated", "BAJO")
    assert _compare_versions("1.2.3", "1.2.3") == ("up_to_date", "AL_DIA")


@pytest.mark.asyncio
async def test_docker_renamed_repo_and_suffix_filter(tmp_path: Path):
    """Verify apache/activemq-classic queries apache/activemq with migration note,
    and huge repos like eclipse-temurin use ?name=<suffix> to find matching tags."""
    import httpx

    from backend.models import DockerImageItem
    from backend.scanners.docker import enrich_docker_releases

    cache = HawkeyeCache(db_path=tmp_path / "docker.db")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if "/repositories/apache/activemq/tags" in url:
            return httpx.Response(200, json={"results": [{"name": "6.4.0"}, {"name": "6.3.3"}, {"name": "6.2.10"}]})
        if "/repositories/library/eclipse-temurin/tags" in url:
            if "name=jre-alpine" in url:
                return httpx.Response(200, json={"results": [{"name": "27-jre-alpine"}, {"name": "25-jre-alpine"}, {"name": "21-jre-alpine"}]})
            return httpx.Response(200, json={"results": [{"name": "27-ubi10-minimal"}, {"name": "25-ubi10-minimal"}]})
        return httpx.Response(404)

    amq = DockerImageItem(
        service="activemq",
        image="apache/activemq-classic",
        registry="docker.io",
        namespace="apache",
        repository="activemq-classic",
        current_tag="6.2.0",
        source_file="docker-compose.yml",
    )
    temurin = DockerImageItem(
        service="storescp",
        image="eclipse-temurin",
        registry="docker.io",
        namespace="library",
        repository="eclipse-temurin",
        current_tag="21-jre-alpine",
        source_file="storescp/Dockerfile",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await enrich_docker_releases([amq, temurin], client, cache)

    assert amq.status == "outdated"
    assert amq.latest_tag == "6.4.0"
    assert amq.note and "apache/activemq" in amq.note
    assert any("/apache/activemq/tags" in u for u in seen_urls)
    assert temurin.status == "outdated"
    assert temurin.latest_tag == "27-jre-alpine"
    assert any("name=jre-alpine" in u for u in seen_urls)


def test_assess_docker_migration_flags_stateful_and_digest_jumps():
    """Stateful DB majors, DCM4CHEE minor/major jumps, RabbitMQ majors, and digest-pinned
    images must be marked requires_migration=True; safe bumps stay False."""
    from backend.models import DockerImageItem
    from backend.scanners.docker import assess_docker_migration

    def _mk(image: str, cur: str, lat: str, *, digest_pinned: bool = False) -> DockerImageItem:
        return DockerImageItem(
            service="svc",
            image=image,
            registry="docker.io",
            namespace="library" if "/" not in image else image.split("/")[0],
            repository=image.split("/")[-1],
            current_tag=cur,
            latest_tag=lat,
            status="outdated",
            source_file="docker-compose.yml",
            digest_pinned=digest_pinned,
        )

    pg_res = assess_docker_migration(_mk("pgvector/pgvector", "pg16", "pg19"))
    assert pg_res[0] is True and pg_res[2] == "pg_dumpall_restore" and pg_res[3] is True
    assert assess_docker_migration(_mk("postgres", "16-alpine", "19-alpine"))[0] is True
    rmq_res = assess_docker_migration(_mk("rabbitmq", "3.13-management-alpine", "4.4-management-alpine"))
    assert rmq_res[0] is True and rmq_res[2] == "volume_upgrade_smoke" and rmq_res[3] is True
    mysql_res = assess_docker_migration(_mk("mysql", "8.0", "9.1"))
    assert mysql_res[0] is True and mysql_res[2] == "volume_upgrade_smoke" and mysql_res[3] is True
    mongo_res = assess_docker_migration(_mk("mongo", "7.0", "8.0"))
    assert mongo_res[0] is True and mongo_res[2] == "volume_upgrade_smoke" and mongo_res[3] is True
    # Dev/test-only Compose services never require production stateful migrations
    dev_rmq = _mk("rabbitmq", "3.13-management-alpine", "4.4-management-alpine")
    dev_rmq.compose_profiles = ["dev"]
    dev_rmq.is_dev_service = True
    assert assess_docker_migration(dev_rmq) == (False, None, None, False)
    assert assess_docker_migration(_mk("dcm4che/dcm4chee-arc-psql", "5.35.2-secure", "5.36.0-secure"))[0] is True
    assert assess_docker_migration(_mk("dcm4che/dcm4chee-arc-psql", "5.35.2-secure", "5.35.3-secure"))[0] is False
    assert assess_docker_migration(_mk("dcm4che/slapd-dcm4chee", "2.6.14-35.2", "2.6.15-36.0"))[0] is True
    # Digest-pinned images are now auto-resolved via OCI v2 -> not blocked as manual migration
    assert assess_docker_migration(_mk("amazoncorretto", "21-al2023", "27-al2023", digest_pinned=True))[0] is False
    assert assess_docker_migration(_mk("nginx", "1.30-alpine", "1.31-alpine")) == (False, None, None, False)
    assert assess_docker_migration(_mk("python", "3.12-slim", "3.15-slim")) == (False, None, None, False)


def test_parse_compose_detects_dev_profiles_and_merges_safely(tmp_path: Path):
    """Compose services with only dev/test profiles get is_dev_service=True;
    if the same image is also used by a non-dev service, is_dev_service stays False."""
    from backend.scanners.discovery import DiscoveredProject
    from backend.scanners.docker import parse_project_docker_images

    repo = tmp_path / "sample-compose"
    repo.mkdir()
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  rabbitmq-dev:\n"
        "    image: rabbitmq:3.13-management-alpine\n"
        "    profiles: ['dev']\n"
        "  redis-shared-dev:\n"
        "    image: redis:7-alpine\n"
        "    profiles: ['dev', 'test']\n"
        "  redis-prod:\n"
        "    image: redis:7-alpine\n"
        "  pg-mixed:\n"
        "    image: postgres:16-alpine\n"
        "    profiles: ['dev', 'prod']\n",
        encoding="utf-8",
    )
    proj = DiscoveredProject(name="sample-compose", path=repo, is_composite=False, subprojects=[])
    imgs = {img.image: img for img in parse_project_docker_images(proj)}

    assert imgs["rabbitmq"].is_dev_service is True
    assert imgs["rabbitmq"].compose_profiles == ["dev"]
    # Shared with redis-prod (no profile) -> NOT dev-only
    assert imgs["redis"].is_dev_service is False
    # Includes 'prod' profile -> NOT dev-only
    assert imgs["postgres"].is_dev_service is False


def test_split_and_interpolate_required_compose_tag():
    from backend.scanners.docker import _interpolate, _split_image_ref

    raw = "${DESVIOS_IMAGEN:-ghcr.io/acme-org/routing-api}:${TAG:?TAG obligatorio, p. ej. TAG=sha-1a2b3c4}"
    resolved, sources = _interpolate(raw, {}, {})
    assert resolved == "ghcr.io/acme-org/routing-api:${TAG}"
    assert "default (DESVIOS_IMAGEN)" in sources
    assert "env requerida (TAG)" in sources

    repo, reg, ns, name, tag = _split_image_ref(resolved)
    assert repo == "ghcr.io/acme-org/routing-api"
    assert reg == "ghcr.io"
    assert ns == "acme-org"
    assert name == "routing-api"
    assert tag == "${TAG}"

    # Also protect _split_image_ref directly if a raw ${TAG:?msg} is passed without _interpolate
    repo2, _, _, _, tag2 = _split_image_ref("ghcr.io/org/app:${TAG:?required}")
    assert repo2 == "ghcr.io/org/app"
    assert tag2 == "${TAG:?required}"


@pytest.mark.asyncio
async def test_dcm4chee_filters_unreleased_master_docker_hub_tags(tmp_path: Path):
    """dcm4che pushes master builds under future release tags (5.36.0-secure / 2.6.15-36.0)
    before cutting an official GitHub release; Hawkeye must ignore them until released."""
    import httpx

    from backend.cache import HawkeyeCache
    from backend.models import DockerImageItem
    from backend.scanners.docker import enrich_docker_releases, filter_github_released_docker_tags

    released = {"5.35.2", "5.35.1", "5.35.0"}
    assert filter_github_released_docker_tags(["5.36.0-secure", "5.35.2-secure"], released, "arc") == [
        "5.35.2-secure"
    ]
    assert filter_github_released_docker_tags(["2.6.15-36.0", "2.6.14-35.2"], released, "slapd") == [
        "2.6.14-35.2"
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "dcm4chee-arc-psql/tags" in url:
            return httpx.Response(200, json={"results": [{"name": "5.35.2-secure"}, {"name": "5.36.0-secure"}]})
        if "slapd-dcm4chee/tags" in url:
            return httpx.Response(200, json={"results": [{"name": "2.6.14-35.2"}, {"name": "2.6.15-36.0"}]})
        if "api.github.com/repos/dcm4che/dcm4chee-arc-light/releases" in url:
            return httpx.Response(
                200,
                json=[
                    {"tag_name": "5.36.0", "draft": True, "prerelease": False},
                    {"tag_name": "5.35.2", "draft": False, "prerelease": False},
                ],
            )
        return httpx.Response(404)

    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    arc = DockerImageItem(
        service="arc",
        image="dcm4che/dcm4chee-arc-psql",
        registry="docker.io",
        namespace="dcm4che",
        repository="dcm4chee-arc-psql",
        current_tag="5.35.2-secure",
        source_file="docker-compose.yml",
    )
    slapd = DockerImageItem(
        service="ldap",
        image="dcm4che/slapd-dcm4chee",
        registry="docker.io",
        namespace="dcm4che",
        repository="slapd-dcm4chee",
        current_tag="2.6.14-35.2",
        source_file="docker-compose.yml",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await enrich_docker_releases([arc, slapd], client, cache)

    assert arc.status == "up_to_date"
    assert arc.latest_tag == "5.35.2-secure"
    assert arc.requires_migration is False
    assert slapd.status == "up_to_date"
    assert slapd.latest_tag == "2.6.14-35.2"
    assert slapd.requires_migration is False

    # Regression: if GitHub API rate-limits (HTTP 403), gate must fail CLOSED (not expose 5.36.0)
    def rate_limited_handler(req: httpx.Request) -> httpx.Response:
        if "api.github.com" in str(req.url):
            return httpx.Response(403, json={"message": "API rate limit exceeded"})
        return handler(req)

    cache2 = HawkeyeCache(tmp_path / "hawkeye2.db")
    arc2 = DockerImageItem(
        service="arc",
        image="dcm4che/dcm4chee-arc-psql",
        registry="docker.io",
        namespace="dcm4che",
        repository="dcm4chee-arc-psql",
        current_tag="5.35.2-secure",
        source_file="docker-compose.yml",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(rate_limited_handler)) as client:
        await enrich_docker_releases([arc2], client, cache2)
    assert arc2.status == "up_to_date"
    assert arc2.latest_tag == "5.35.2-secure"


@pytest.mark.asyncio
async def test_generic_oci_v2_registry_tags_pagination_bearer_and_private_auth(tmp_path: Path):
    """Universal OCI Distribution v2 client must work with MCR, GCR, GitLab, private
    registries (~/.docker/config.json), Link pagination, and Bearer 401 negotiation."""
    import json

    import httpx

    from backend.cache import HawkeyeCache
    from backend.models import DockerImageItem
    from backend.scanners.docker import (
        _fetch_oci_v2_tags,
        enrich_docker_releases,
        load_docker_config_auth,
        parse_www_authenticate_bearer,
        resolve_docker_manifest_digest,
    )

    parsed = parse_www_authenticate_bearer(
        'Bearer realm="https://auth.example.io/token",service="registry.example.io",scope="repository:team/app:pull"'
    )
    assert parsed == {
        "realm": "https://auth.example.io/token",
        "service": "registry.example.io",
        "scope": "repository:team/app:pull",
    }

    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps({"auths": {"https://harbor.corp.local/v1/": {"auth": "dXNlcjpwYXNz"}}}),
        encoding="utf-8",
    )
    assert load_docker_config_auth("harbor.corp.local", config_path=cfg_file) == "dXNlcjpwYXNz"

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.startswith("https://mcr.microsoft.com/v2/dotnet/sdk/tags/list") and "last=" not in url:
            return httpx.Response(
                200,
                json={"name": "dotnet/sdk", "tags": ["7.0", "8.0"]},
                headers={"Link": '</v2/dotnet/sdk/tags/list?last=8.0&n=500>; rel="next"'},
            )
        if "mcr.microsoft.com/v2/dotnet/sdk/tags/list?last=8.0" in url:
            return httpx.Response(200, json={"name": "dotnet/sdk", "tags": ["9.0", "9.0-preview"]})

        if url.startswith("https://harbor.corp.local/v2/team/app/tags/list"):
            if req.headers.get("authorization") != "Bearer tok-harbor-123":
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": 'Bearer realm="https://harbor.corp.local/service/token",service="harbor-registry",scope="repository:team/app:pull"'
                    },
                )
            return httpx.Response(200, json={"name": "team/app", "tags": ["1.0.0", "1.2.0"]})
        if url.startswith("https://harbor.corp.local/service/token"):
            if req.headers.get("authorization") != "Basic dXNlcjpwYXNz":
                return httpx.Response(403)
            return httpx.Response(200, json={"token": "tok-harbor-123"})

        if url == "https://mcr.microsoft.com/v2/dotnet/sdk/manifests/9.0":
            return httpx.Response(
                200,
                headers={"Docker-Content-Digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"},
            )
        return httpx.Response(404)

    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        priv_tags, _ = await _fetch_oci_v2_tags(
            client, cache, "harbor.corp.local", "team", "app", config_path=cfg_file
        )
        assert priv_tags == ["1.0.0", "1.2.0"]

        mcr_img = DockerImageItem(
            service="dotnet",
            image="mcr.microsoft.com/dotnet/sdk",
            registry="mcr.microsoft.com",
            namespace="dotnet",
            repository="sdk",
            current_tag="8.0",
            status="unknown",
            source_file="Dockerfile",
        )
        await enrich_docker_releases([mcr_img], client, cache)
        assert mcr_img.status == "outdated"
        assert mcr_img.latest_tag == "9.0"

        digest = await resolve_docker_manifest_digest("mcr.microsoft.com/dotnet/sdk", "9.0", client=client)
        assert digest == "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


