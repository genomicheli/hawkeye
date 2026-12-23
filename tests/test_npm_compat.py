from __future__ import annotations

from backend.scanners.npm_compat import (
    parse_npm_eresolve_conflict,
    pick_highest_compatible_npm_version,
    satisfies_npm_range,
)


def test_parse_npm_eresolve_conflict_from_real_npm_logs():
    logs = [
        "npm error code ERESOLVE",
        "npm error ERESOLVE unable to resolve dependency tree",
        "npm error While resolving: web-viewer@0.6.3",
        "npm error Found: typescript@7.0.2",
        "npm error Could not resolve dependency:",
        'npm error peer typescript@">=4.8.4 <6.1.0" from typescript-eslint@8.76.0',
        "npm error node_modules/typescript-eslint",
    ]
    parsed = parse_npm_eresolve_conflict(logs)
    assert parsed == ("typescript", ">=4.8.4 <6.1.0", "typescript-eslint@8.76.0")


def test_parse_npm_eresolve_scoped_package_and_or_range():
    logs = [
        "npm error Could not resolve dependency:",
        'npm error peer @types/react@"^18.0.0 || ^19.0.0" from @testing-library/react@16.3.3',
    ]
    parsed = parse_npm_eresolve_conflict(logs)
    assert parsed == ("@types/react", "^18.0.0 || ^19.0.0", "@testing-library/react@16.3.3")


def test_satisfies_npm_range_comparators_carets_tildes_and_or():
    assert satisfies_npm_range("6.0.3", ">=4.8.4 <6.1.0") is True
    assert satisfies_npm_range("7.0.2", ">=4.8.4 <6.1.0") is False
    assert satisfies_npm_range("4.8.3", ">=4.8.4 <6.1.0") is False
    assert satisfies_npm_range("19.3.1", "^18.0.0 || ^19.0.0") is True
    assert satisfies_npm_range("20.0.0", "^18.0.0 || ^19.0.0") is False
    assert satisfies_npm_range("5.9.9", "~5.9.3") is True
    assert satisfies_npm_range("5.10.0", "~5.9.3") is False
    assert satisfies_npm_range("0.2.9", "^0.2.3") is True
    assert satisfies_npm_range("0.3.0", "^0.2.3") is False
    assert satisfies_npm_range("18.20.4", "18.x") is True


def test_pick_highest_compatible_npm_version_skips_prereleases():
    versions = [
        "5.9.3",
        "6.0.0-beta.1",
        "6.0.2",
        "6.0.3",
        "6.1.0-rc.1",
        "7.0.2",
    ]
    best = pick_highest_compatible_npm_version(versions, ">=4.8.4 <6.1.0", max_below="7.0.2")
    assert best == "6.0.3"


def test_sync_npm_lock_resolves_eresolve_warning_with_zero_exit(tmp_path, monkeypatch):
    """Regression: `npm install --package-lock-only` can exit 0 with `npm warn ERESOLVE overriding peer dependency`."""
    import asyncio
    import json

    from backend import executor as ex_mod
    from backend.cache import HawkeyeCache
    from backend.executor import ExecutionJob, UpdateExecutor

    wt = tmp_path / "wt"
    wt.mkdir()
    pkg = wt / "package.json"
    pkg.write_text(
        json.dumps(
            {
                "name": "web-viewer",
                "devDependencies": {
                    "typescript": "~7.1.2",
                    "typescript-eslint": "^8.76.0",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    ex = UpdateExecutor(cache, lambda *_: None, lambda *_: None)
    job = ExecutionJob(
        id="j-warn-eresolve",
        kind="update_batch",
        project="platform-stack",
        subproject="web-viewer",
        repo_path=str(tmp_path),
        component="Lote (3)",
        created_at="2026-12-21T00:00:00Z",
    )

    calls = 0

    async def fake_stream(j, _cmd, **_kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            j.logs.extend(
                [
                    "npm warn ERESOLVE overriding peer dependency",
                    "npm warn Could not resolve dependency:",
                    'npm warn peer typescript@">=4.8.4 <6.1.0" from typescript-eslint@8.76.0',
                    "up to date in 12s",
                ]
            )
            return 0
        j.logs.append("up to date in 5s")
        return 0

    async def fake_resolve(_pkg, _rng, _cur, _cache):
        return "6.0.3"

    monkeypatch.setattr(ex, "_stream_command", fake_stream)
    monkeypatch.setattr(ex_mod, "resolve_highest_compatible_npm", fake_resolve)

    asyncio.run(
        ex._sync_npm_lock_with_auto_resolve(
            job,
            wt,
            wt,
            "package.json",
            {"typescript": "~6.0.3", "typescript-eslint": "^8.76.0"},
        )
    )
    assert calls == 2
    updated = json.loads(pkg.read_text(encoding="utf-8"))
    assert updated["devDependencies"]["typescript"] == "~6.0.3"


def test_detect_dependency_peer_conflicts_npm_and_pypi(tmp_path):
    """Static peer conflict detection marks hard blockers and ignores companion upgrades."""
    import json

    from backend.cache import HawkeyeCache
    from backend.models import DependencyItem
    from backend.scanners.deps import detect_dependency_peer_conflicts

    # npm case: typescript 7.1.2 blocked by up-to-date typescript-eslint@8.76.0,
    # while vite 9.0.0 is NOT marked blocked because @vitejs/plugin-react is also outdated.
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "devDependencies": {
                            "typescript": "~6.0.3",
                            "typescript-eslint": "^8.76.0",
                            "vite": "^8.4.4",
                            "@vitejs/plugin-react": "^6.3.1",
                        }
                    },
                    "node_modules/typescript-eslint": {
                        "version": "8.76.0",
                        "peerDependencies": {"typescript": ">=4.8.4 <6.1.0"},
                    },
                    "node_modules/@vitejs/plugin-react": {
                        "version": "6.3.1",
                        "peerDependencies": {"vite": "^8.0.0"},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    npm_deps = [
        DependencyItem(
            name="typescript",
            ecosystem="npm",
            current_version="6.0.3",
            spec_raw="~6.0.3",
            latest_version="7.1.2",
            status="outdated",
            risk="ALTO",
            is_dev=True,
            manifest_file="package.json",
        ),
        DependencyItem(
            name="typescript-eslint",
            ecosystem="npm",
            current_version="8.76.0",
            spec_raw="^8.76.0",
            latest_version="8.76.0",
            status="up_to_date",
            risk="AL_DIA",
            is_dev=True,
            manifest_file="package.json",
        ),
        DependencyItem(
            name="vite",
            ecosystem="npm",
            current_version="8.4.4",
            spec_raw="^8.4.4",
            latest_version="9.0.0",
            status="outdated",
            risk="ALTO",
            is_dev=True,
            manifest_file="package.json",
        ),
        DependencyItem(
            name="@vitejs/plugin-react",
            ecosystem="npm",
            current_version="6.3.1",
            spec_raw="^6.3.1",
            latest_version="7.0.0",
            status="outdated",
            risk="ALTO",
            is_dev=True,
            manifest_file="package.json",
        ),
    ]
    detect_dependency_peer_conflicts(tmp_path, npm_deps)
    assert npm_deps[0].peer_blocked is True
    assert "typescript-eslint@8.76.0" in (npm_deps[0].peer_blocker or "")
    assert npm_deps[2].peer_blocked is False

    # PyPI case: starlette 0.47.0 blocked by up-to-date fastapi==0.115.0 (<0.47.0)
    cache = HawkeyeCache(tmp_path / "hawkeye.db")
    cache.set_kv(
        "pypi:latest:fastapi",
        {"version": "0.115.0", "requires_dist": ["starlette<0.47.0,>=0.40.0", "pytest>=8; extra == 'dev'"]},
        1800,
    )
    py_deps = [
        DependencyItem(
            name="fastapi",
            ecosystem="PyPI",
            current_version="0.115.0",
            spec_raw="==0.115.0",
            latest_version="0.115.0",
            status="up_to_date",
            risk="AL_DIA",
            manifest_file="pyproject.toml",
        ),
        DependencyItem(
            name="starlette",
            ecosystem="PyPI",
            current_version="0.46.2",
            spec_raw="==0.46.2",
            latest_version="0.47.0",
            status="outdated",
            risk="MEDIO",
            manifest_file="pyproject.toml",
        ),
    ]
    detect_dependency_peer_conflicts(tmp_path, py_deps, cache)
    assert py_deps[1].peer_blocked is True
    assert "fastapi==0.115.0" in (py_deps[1].peer_blocker or "")


