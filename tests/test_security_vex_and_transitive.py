from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import yaml

from backend.cache import HawkeyeCache
from backend.contract import (
    IgnoredCveRule,
    iso_date_days_left,
    remove_vex_rule_from_yaml,
    resolve_repo_contract,
    upsert_vex_rule_in_yaml,
)
from backend.executor import ExecutionJob, UpdateExecutor, find_coupled_version_references
from backend.models import DependencyItem
from backend.scanners.deps import (
    _map_npm_lock_parents,
    _map_toml_lock_parents,
    enrich_dependencies_latest,
)
from backend.scanners.vulns import _extract_fixed_version


def test_vex_yaml_upsert_and_remove_preserves_other_sections(tmp_path: Path):
    cfg = tmp_path / ".hawkeye.yml"
    cfg.write_text(
        "# yaml-language-server: $schema=./schema.json\n"
        "version: 2\n"
        "name: demo-service\n"
        "policy:\n"
        "  allow_major: false\n"
        "verify:\n"
        "  unit: pytest -q\n"
        "deploy:\n"
        "  method: ssh_compose\n"
        "  target: prod-host\n",
        encoding="utf-8",
    )

    rule1 = IgnoredCveRule(
        id="cve-2026-137940",
        component="pillow",
        reason="PIL.ImageMath no se invoca",
        expires="2027-02-01",
    )
    upsert_vex_rule_in_yaml(tmp_path, rule1)

    parsed = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert parsed["deploy"]["target"] == "prod-host"
    assert parsed["policy"]["allow_major"] is False
    assert len(parsed["security"]["ignore_cves"]) == 1
    assert parsed["security"]["ignore_cves"][0]["id"] == "CVE-2026-137940"
    assert cfg.read_text(encoding="utf-8").startswith("# yaml-language-server:")

    # Updating same CVE+component replaces in-place instead of duplicating
    rule1_upd = IgnoredCveRule(
        id="CVE-2026-137940",
        component="pillow",
        reason="Actualizado tras revisión",
        expires="2027-03-01",
    )
    upsert_vex_rule_in_yaml(tmp_path, rule1_upd)
    c = resolve_repo_contract(tmp_path, "demo-service")
    assert len(c.security.ignore_cves) == 1
    assert c.security.ignore_cves[0].expires == "2027-03-01"

    # Removing VEX keeps deploy/verify untouched
    assert remove_vex_rule_from_yaml(tmp_path, "CVE-2026-137940", component="pillow") is True
    parsed_after = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert parsed_after["deploy"]["target"] == "prod-host"
    assert "security" not in parsed_after


def test_iso_date_days_left():
    today = date(2026, 12, 22)
    assert iso_date_days_left("2026-12-20", today=today) == -2
    assert iso_date_days_left("2027-01-01", today=today) == 10
    assert iso_date_days_left(None, today=today) is None


def test_inject_npm_override_updates_package_json(tmp_path: Path):
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(json.dumps({"name": "web", "dependencies": {"vite": "6.0.0"}}), encoding="utf-8")

    assert UpdateExecutor._inject_npm_override(pkg_json, "cross-spawn", "7.0.6") is True
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    assert data["overrides"]["cross-spawn"] == "^7.0.6"
    assert data["dependencies"]["vite"] == "6.0.0"
    # Idempotent
    assert UpdateExecutor._inject_npm_override(pkg_json, "cross-spawn", "7.0.6") is False


@pytest.mark.asyncio
async def test_apply_transitive_bump_npm_override_fallback_and_uv(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    ex = UpdateExecutor(cache=cache, on_broadcast=lambda *_: None, on_activity=lambda *_: None)

    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "package.json").write_text(json.dumps({"name": "web"}), encoding="utf-8")
    (wt / "package-lock.json").write_text("{}", encoding="utf-8")

    npm_job = ExecutionJob(
        id="job-tr-1",
        kind="update_transitive",
        project="web",
        repo_path=str(wt),
        component="cross-spawn",
        ecosystem="npm",
        source_file="package-lock.json",
        from_version="7.0.3",
        to_version="7.0.6",
        created_at="2026-12-22T12:00:00+00:00",
    )

    # First npm update leaves empty diff -> triggers overrides injection + npm install --package-lock-only
    stream_mock = AsyncMock(side_effect=[0, 0])
    with (
        patch.object(ex, "_stream_command", new=stream_mock),
        patch("backend.executor._run_capture", new=AsyncMock(return_value=(0, ""))),
    ):
        msg = await ex._apply_transitive_bump(npm_job, wt)

    assert "cross-spawn" in msg
    assert stream_mock.call_count == 2
    assert "npm update cross-spawn --package-lock-only" in stream_mock.call_args_list[0].args[1]
    assert "-u \"$(id -u):$(id -g)\"" in stream_mock.call_args_list[0].args[1]
    assert "npm install --package-lock-only" in stream_mock.call_args_list[1].args[1]
    pkg_data = json.loads((wt / "package.json").read_text(encoding="utf-8"))
    assert pkg_data["overrides"]["cross-spawn"] == "^7.0.6"

    # uv.lock path
    (wt / "uv.lock").write_text("# uv lock\n", encoding="utf-8")
    uv_job = npm_job.model_copy(
        update={
            "id": "job-tr-2",
            "component": "urllib3",
            "ecosystem": "PyPI",
            "source_file": "uv.lock",
            "from_version": "2.2.0",
            "to_version": "2.3.0",
        }
    )
    uv_stream = AsyncMock(return_value=0)
    with patch.object(ex, "_stream_command", new=uv_stream):
        uv_msg = await ex._apply_transitive_bump(uv_job, wt)
    assert "urllib3" in uv_msg
    assert "uv lock --upgrade-package urllib3" in uv_stream.call_args.args[1]


@pytest.mark.asyncio
async def test_enrich_dependencies_flags_yanked_and_deprecated(tmp_path: Path):
    cache = HawkeyeCache(tmp_path / "test.db")
    deps = [
        DependencyItem(
            name="old-py-pkg",
            ecosystem="PyPI",
            current_version="1.0.0",
            spec_raw="==1.0.0",
            manifest_file="pyproject.toml",
        ),
        DependencyItem(
            name="old-npm-pkg",
            ecosystem="npm",
            current_version="2.0.0",
            spec_raw="2.0.0",
            manifest_file="package.json",
        ),
        DependencyItem(
            name="old-crate",
            ecosystem="Cargo",
            current_version="0.5.0",
            spec_raw="0.5.0",
            manifest_file="Cargo.toml",
        ),
    ]

    cache.set_kv(
        "pypi:latest:old-py-pkg",
        {
            "version": "1.1.0",
            "versions": ["1.1.0"],
            "times": {},
            "yanked_versions": {"1.0.0": "Critical regression"},
        },
        3600,
    )
    cache.set_kv(
        "npm:latest:old-npm-pkg",
        {
            "version": "2.0.0",
            "versions": ["2.0.0"],
            "times": {},
            "deprecated_versions": {"2.0.0": "Package no longer maintained, use new-npm-pkg"},
        },
        3600,
    )
    cache.set_kv(
        "cargo:latest:old-crate",
        {
            "version": "0.5.1",
            "versions": ["0.5.1"],
            "times": {},
            "yanked_versions": {"0.5.0": "Versión retirada (yanked) en crates.io"},
        },
        3600,
    )

    async with httpx.AsyncClient() as client:
        await enrich_dependencies_latest(deps, client, cache)

    assert deps[0].yanked is True
    assert deps[0].deprecated_reason == "Critical regression"
    assert deps[1].deprecated is True
    assert "no longer maintained" in (deps[1].deprecated_reason or "")
    assert deps[2].yanked is True


def test_lockfile_direct_parent_resolution_npm_and_toml():
    npm_packages = {
        "": {"devDependencies": {"@playwright/test": "1.49.1"}},
        "node_modules/@playwright/test": {
            "version": "1.49.1",
            "dependencies": {"playwright": "1.49.1"},
        },
        "node_modules/playwright": {
            "version": "1.49.1",
            "dependencies": {"playwright-core": "1.49.1"},
        },
        "node_modules/playwright-core": {"version": "1.49.1"},
    }
    npm_parents = _map_npm_lock_parents(npm_packages)
    assert npm_parents["playwright"] == "@playwright/test"
    assert npm_parents["playwright-core"] == "@playwright/test"

    toml_pkgs = [
        {"name": "fastapi", "version": "0.115.0", "dependencies": [{"name": "starlette"}]},
        {"name": "starlette", "version": "0.41.0", "dependencies": [{"name": "anyio"}]},
        {"name": "anyio", "version": "4.6.0"},
    ]
    py_parents = _map_toml_lock_parents(toml_pkgs, {"fastapi": "fastapi"})
    assert py_parents["starlette"] == "fastapi"
    assert py_parents["anyio"] == "fastapi"


def test_find_coupled_version_references_detects_untouched_makefile_and_skips_diff(tmp_path: Path):
    (tmp_path / "e2e").mkdir()
    (tmp_path / "e2e" / "package.json").write_text(
        '{"devDependencies": {"@playwright/test": "1.66.1"}}\n', encoding="utf-8"
    )
    (tmp_path / "Makefile").write_text(
        "e2e:\n"
        "\tdocker run --rm mcr.microsoft.com/playwright:v1.49.1-noble npx playwright test\n"
        "\t# unrelated 1.49.10 should never match\n"
        "\tdocker run --rm mcr.microsoft.com/playwright:v1.49.10-noble true\n",
        encoding="utf-8",
    )
    diff_txt = (
        "diff --git a/e2e/package.json b/e2e/package.json\n"
        "--- a/e2e/package.json\n"
        "+++ b/e2e/package.json\n"
    )
    hits = find_coupled_version_references(tmp_path, "@playwright/test", "1.49.1", diff_txt)
    assert len(hits) == 1
    assert hits[0]["file"] == "Makefile"
    assert hits[0]["line"] == 2
    assert "v1.49.1-noble" in hits[0]["snippet"]


def test_extract_fixed_version_picks_matching_branch_above_installed():
    osv_vuln = {
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "semver"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "5.0.0"},
                            {"fixed": "5.7.3"},
                            {"introduced": "6.0.0"},
                            {"fixed": "6.3.2"},
                            {"introduced": "7.0.0"},
                            {"fixed": "7.5.2"},
                        ],
                    }
                ],
            }
        ]
    }
    assert (
        _extract_fixed_version(
            osv_vuln, pkg_name="semver", ecosystem="npm", installed_version="6.3.1"
        )
        == "6.3.2"
    )
    assert (
        _extract_fixed_version(
            osv_vuln, pkg_name="semver", ecosystem="npm", installed_version="7.1.0"
        )
        == "7.5.2"
    )

