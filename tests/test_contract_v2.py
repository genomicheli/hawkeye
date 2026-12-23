from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.cache import HawkeyeCache
from backend.contract import export_json_schema, resolve_repo_contract
from backend.executor import ExecutionJob, UpdateExecutor
from backend.models import DependencyItem, DockerImageItem, ProjectReport, VulnerabilityRef
from backend.monitor import HawkeyeMonitor


def test_v2_schema_strict_validation_surfaces_typos(tmp_path: Path):
    """Unknown keys in .hawkeye.yml v2 must be flagged in validation_errors instead of silently ignored."""
    repo = tmp_path / "bad-yaml"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: bad-yaml\n"
        "migratinos:\n"
        "  - component: postgres\n",
        encoding="utf-8",
    )
    c = resolve_repo_contract(repo, "bad-yaml")
    assert c.source == "auto"
    assert any("migratinos" in e for e in c.validation_errors)


def test_v2_policy_lts_only_allow_major_groups_pins_and_vex_suppressions(tmp_path: Path):
    """End-to-end test of v2 policy, atomic groups, expiring pins, and VEX CVE suppressions."""
    repo = tmp_path / "demo-stack"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: demo-stack\n"
        "role: Stack de prueba v2\n"
        "policy:\n"
        "  allow_major: [eclipse-temurin]\n"
        "  lts_only: [eclipse-temurin, node]\n"
        "verify:\n"
        "  unit: echo ok\n"
        "groups:\n"
        "  - name: core-pair\n"
        "    components: [eclipse-temurin, nginx]\n"
        "    atomic: true\n"
        "components:\n"
        "  redis:\n"
        "    pin:\n"
        "      version: '7-alpine'\n"
        "      reason: Compatibilidad temporal\n"
        "      expires: '2099-01-01'\n"
        "  expired-img:\n"
        "    pin:\n"
        "      reason: Pin vencido\n"
        "      expires: '2020-01-01'\n"
        "security:\n"
        "  ignore_cves:\n"
        "    - id: CVE-2026-11111\n"
        "      component: nginx\n"
        "      reason: Módulo no compilado\n"
        "      expires: '2099-01-01'\n"
        "    - id: CVE-2026-22222\n"
        "      component: nginx\n"
        "      reason: Supresión vencida\n"
        "      expires: '2020-01-01'\n",
        encoding="utf-8",
    )

    c = resolve_repo_contract(repo, "demo-stack")
    assert c.schema_version == 2
    assert any("Pin vencido" in w for w in c.validation_errors)
    assert any("Supresión CVE vencida" in w for w in c.validation_errors)

    mon = HawkeyeMonitor(projects_root=tmp_path)
    mon.cache = HawkeyeCache(db_path=tmp_path / "test.db")
    v_active = VulnerabilityRef(
        id="CVE-2026-11111", severity="HIGH", affected_component="nginx", component_type="docker"
    )
    v_expired = VulnerabilityRef(
        id="CVE-2026-22222", severity="CRITICAL", affected_component="nginx", component_type="docker"
    )
    rep = ProjectReport(
        name="demo-stack",
        path=str(repo),
        docker_images=[
            DockerImageItem(
                service="jvm",
                image="eclipse-temurin",
                registry="docker.io",
                namespace="library",
                repository="eclipse-temurin",
                current_tag="21-jre-alpine",
                latest_tag="27-jre-alpine",
                newer_tags=["27-jre-alpine", "26-jre-alpine", "25-jre-alpine"],
                status="outdated",
                source_file="Dockerfile",
            ),
            DockerImageItem(
                service="proxy",
                image="nginx",
                registry="docker.io",
                namespace="library",
                repository="nginx",
                current_tag="1.30-alpine",
                latest_tag="2.0-alpine",
                newer_tags=["2.0-alpine", "1.31-alpine"],
                status="outdated",
                source_file="docker-compose.yml",
                vulnerabilities=[v_active, v_expired],
            ),
            DockerImageItem(
                service="cache",
                image="redis",
                registry="docker.io",
                namespace="library",
                repository="redis",
                current_tag="7-alpine",
                latest_tag="8-alpine",
                newer_tags=["8-alpine"],
                status="outdated",
                source_file="docker-compose.yml",
            ),
        ],
        dependencies=[
            DependencyItem(
                name="eslint",
                ecosystem="npm",
                current_version="9.0.0",
                spec_raw="^9.0.0",
                manifest_file="package.json",
            )
        ],
        vulnerabilities=[v_active, v_expired],
        vuln_count=2,
        critical_vuln_count=1,
    )

    mon._apply_pins_to_report(rep)

    by_img = {i.image: i for i in rep.docker_images}
    # lts_only filtered 27 & 26 out, leaving LTS 25-jre-alpine
    assert by_img["eclipse-temurin"].latest_tag == "25-jre-alpine"
    assert by_img["eclipse-temurin"].group_name == "core-pair"
    assert by_img["eclipse-temurin"].group_atomic is True
    # allow_major excluded nginx 2.0-alpine, keeping same-major 1.31-alpine
    assert by_img["nginx"].latest_tag == "1.31-alpine"
    assert by_img["nginx"].group_name == "core-pair"
    # active pin applied to redis
    assert by_img["redis"].pinned is True
    # VEX suppressed CVE-2026-11111 (active) but kept CVE-2026-22222 (expired suppression)
    assert [v.id for v in by_img["nginx"].vulnerabilities] == ["CVE-2026-22222"]
    assert rep.vuln_count == 1
    assert rep.suppressed_vuln_count == 1


@pytest.mark.asyncio
async def test_v2_seed_files_config_overrides_and_extra_test(tmp_path: Path):
    """Verify verify.seed_files hydrates gitignored files in worktree and components config_overrides + extra_test run."""
    repo = tmp_path / "amq-demo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@hawkeye.local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "cfg").mkdir()
    (repo / "cfg" / "secret.example").write_text("user=pass\n", encoding="utf-8")
    (repo / ".gitignore").write_text("cfg/secret\n", encoding="utf-8")
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: amq-demo\n"
        "verify:\n"
        "  seed_files:\n"
        "    - from: cfg/secret.example\n"
        "      to: cfg/secret\n"
        "  unit: echo ok\n"
        "components:\n"
        "  apache/activemq:\n"
        "    extra_test: echo stomp-ok\n"
        "    config_overrides:\n"
        "      - local: activemq/activemq.xml\n"
        "        upstream: /opt/apache-activemq/conf/activemq.xml\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    contract = resolve_repo_contract(repo, "amq-demo")
    ex = UpdateExecutor(
        cache=HawkeyeCache(db_path=tmp_path / "exec.db"),
        on_broadcast=lambda _t, _d: None,
        on_activity=lambda _k, _m, _p: None,
    )
    job = ExecutionJob(
        id="j-v2-1",
        kind="update_docker",
        project="amq-demo",
        repo_path=str(repo),
        component="apache/activemq",
        from_version="6.4.0",
        to_version="6.5.0",
        branch="hawkeye/test-v2-seed",
        created_at="2026-12-16T00:00:00Z",
    )

    wt = await ex._create_worktree(job, contract)
    try:
        assert (wt / "cfg" / "secret").exists()
        assert (wt / "cfg" / "secret").read_text(encoding="utf-8") == "user=pass\n"
    finally:
        job.worktree_path = str(wt)
        await ex._cleanup_worktree(job, delete_branch=True)

    extra_cmds = UpdateExecutor._component_extra_commands(job, contract)
    assert any("/opt/apache-activemq/conf/activemq.xml" in cmd for cmd in extra_cmds)
    assert "echo stomp-ok" in extra_cmds


def test_json_schema_file_is_in_sync_with_pydantic_models():
    schema_path = Path(__file__).resolve().parent.parent / "docs" / "hawkeye.schema.json"
    assert schema_path.exists()
    expected = export_json_schema()
    import json

    actual = json.loads(schema_path.read_text(encoding="utf-8"))
    assert actual == expected


def test_v2_policy_ignore_paths_excludes_e2e_manifests(tmp_path: Path):
    """Regression test: policy.ignore_paths: ['e2e/**'] must exclude e2e/package.json from reports."""
    repo = tmp_path / "helpdesk-demo"
    repo.mkdir()
    (repo / ".hawkeye.yml").write_text(
        "version: 2\n"
        "name: helpdesk-demo\n"
        "policy:\n"
        "  ignore_paths:\n"
        "    - e2e/**\n"
        "verify:\n"
        "  unit: make test\n",
        encoding="utf-8",
    )
    mon = HawkeyeMonitor(projects_root=tmp_path)
    mon.cache = HawkeyeCache(db_path=tmp_path / "ig.db")
    rep = ProjectReport(
        name="helpdesk-demo",
        path=str(repo),
        dependencies=[
            DependencyItem(
                name="eslint",
                ecosystem="npm",
                current_version="9.0.0",
                latest_version="10.0.0",
                spec_raw="^9.0.0",
                status="outdated",
                manifest_file="portal/package.json",
            ),
            DependencyItem(
                name="@playwright/test",
                ecosystem="npm",
                current_version="1.50.0",
                latest_version="1.59.0",
                spec_raw="^1.50.0",
                status="outdated",
                manifest_file="e2e/package.json",
            ),
        ],
    )
    mon._apply_pins_to_report(rep)
    assert [d.name for d in rep.dependencies] == ["eslint"]
    assert rep.outdated_deps_count == 1
