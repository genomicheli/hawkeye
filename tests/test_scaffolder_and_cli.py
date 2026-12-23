from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from backend.cli import main as cli_main
from backend.contract import HawkeyeYamlV2, resolve_repo_contract
from backend.scaffolder import scaffold_hawkeye_yaml


def test_scaffolder_infers_overrides_migrations_groups_lts_and_seeds(tmp_path: Path):
    """Smart scaffolder must infer config_overrides, pg_dumpall_restore, atomic groups,
    lts_only, digest: auto, extra_test, seed_files, and release bump_files from standard repo files."""
    repo = tmp_path / "smart-demo"
    (repo / "activemq").mkdir(parents=True)
    (repo / "portal").mkdir()
    (repo / ".github" / "workflows").mkdir(parents=True)

    (repo / ".gitignore").write_text("activemq/users.properties\n.env\n", encoding="utf-8")
    (repo / "activemq" / "users.properties.example").write_text("admin=admin\n", encoding="utf-8")
    (repo / "activemq" / "activemq.xml").write_text("<broker/>\n", encoding="utf-8")
    (repo / "Makefile").write_text(
        "config-check:\n\techo ok\n"
        "test:\n\techo test\n"
        "edge-test:\n\techo edge\n",
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  db:\n"
        "    image: pgvector/pgvector:pg16\n"
        "  broker:\n"
        "    image: apache/activemq:6.4.0\n"
        "    volumes:\n"
        "      - ./activemq/activemq.xml:/opt/apache-activemq/conf/activemq.xml:ro\n"
        "      - ./activemq/users.properties:/opt/apache-activemq/conf/users.properties:ro\n"
        "  chat:\n"
        "    image: chatwoot/chatwoot:v4.17.1\n",
        encoding="utf-8",
    )
    (repo / "portal" / "Dockerfile").write_text(
        "FROM node:22-alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        encoding="utf-8",
    )
    (repo / "portal" / "package.json").write_text(
        '{"name":"p","version":"1.0.0","scripts":{"test":"node --test"},'
        '"devDependencies":{"eslint":"^9.0.0","@eslint/js":"^9.0.0","globals":"^15.0.0"}}\n',
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "release.yml").write_text(
        "on:\n  push:\n    tags: ['v*.*.*']\n", encoding="utf-8"
    )

    out_yaml = scaffold_hawkeye_yaml(repo)
    parsed = yaml.safe_load(out_yaml)
    spec = HawkeyeYamlV2.model_validate(parsed)

    assert spec.version == 2
    assert "node" in spec.policy.lts_only
    assert spec.verify.fast == "make config-check"
    assert spec.verify.unit == "make test"
    assert any(s.to_path == "activemq/users.properties" for s in spec.verify.seed_files)
    assert any(g.name == "eslint-toolchain" and g.atomic for g in spec.groups)
    assert "apache/activemq" in spec.components
    assert any(
        ov.upstream == "/opt/apache-activemq/conf/activemq.xml"
        for ov in spec.components["apache/activemq"].config_overrides
    )
    assert spec.components["node"].digest == "auto"
    assert "trusted_public_keys" not in out_yaml
    assert any(
        m.component == "pgvector/pgvector" and m.strategy == "pg_dumpall_restore" and "vector" in m.extensions
        for m in spec.migrations
    )
    assert spec.release.tag_prefix == "v"
    assert "portal/package.json" in spec.release.bump_files


def test_cli_init_refuses_overwrite_without_force_and_validate_works(tmp_path: Path, capsys):
    repo = tmp_path / "cli-repo"
    repo.mkdir()
    (repo / "tests").mkdir()
    (repo / "tool.py").write_text("print('ok')\n", encoding="utf-8")

    # 1. init creates valid .hawkeye.yml
    rc1 = cli_main(["init", str(repo)])
    assert rc1 == 0
    assert (repo / ".hawkeye.yml").exists()
    c = resolve_repo_contract(repo)
    assert c.source == ".hawkeye.yml" and c.schema_version == 2 and not c.validation_errors

    # 2. second init without --force must refuse to overwrite
    rc2 = cli_main(["init", str(repo)])
    assert rc2 == 1

    # 3. validate succeeds on valid repo
    rc3 = cli_main(["validate", str(repo)])
    assert rc3 == 0

    # 4. corrupt .hawkeye.yml -> validate exits non-zero
    (repo / ".hawkeye.yml").write_text("version: 2\nbogus_key: 123\n", encoding="utf-8")
    rc4 = cli_main(["validate", str(repo)])
    assert rc4 == 1


def test_scaffolder_mines_git_history_ci_workflows_deploy_scripts_and_hawkeye_jobs(tmp_path: Path):
    repo = tmp_path / "payments-svc"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "deploy").mkdir()
    (repo / "scripts").mkdir()
    (repo / "docs").mkdir()
    (repo / "web").mkdir()

    # README with badges + real description paragraph
    (repo / "README.md").write_text(
        "# Payments Service\n\n"
        "[![CI](https://example.com/badge.svg)](https://example.com)\n\n"
        "Pasarela interna de pagos y conciliación automática con PostgreSQL y colas asíncronas.\n",
        encoding="utf-8",
    )
    (repo / "docs" / "runbook.md").write_text(
        "# Operaciones\n\n## Backup y restauración\nPasos de pg_dumpall.\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "relock.sh").write_text("#!/usr/bin/env bash\nuv lock\n", encoding="utf-8")
    (repo / "scripts" / "deploy.sh").write_text(
        "#!/usr/bin/env bash\n"
        "DEPLOY_HOST=prod-payments.example.internal\n"
        "REMOTE_DIR=/opt/payments\n"
        "ssh \"$DEPLOY_HOST\" \"cd $REMOTE_DIR && docker compose up -d\"\n"
        "curl -fsS https://payments.example.org/healthz\n",
        encoding="utf-8",
    )
    (repo / ".env.example").write_text("APP_IMAGE=ghcr.io/acme/payments:0.2.0\n", encoding="utf-8")
    (repo / "deploy" / "compose.yaml").write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:17-alpine\n"
        "  api:\n"
        "    image: ${APP_IMAGE:-ghcr.io/acme/payments:0.2.0}\n",
        encoding="utf-8",
    )
    (repo / "deploy" / "compose.prod.yaml").write_text(
        "services:\n  api:\n    restart: always\n",
        encoding="utf-8",
    )
    (repo / "web" / "package.json").write_text(
        '{"name":"web","dependencies":{"@tanstack/react-query":"^5.60.0","@tanstack/react-table":"^8.20.0"}}\n',
        encoding="utf-8",
    )
    (repo / "VERSION").write_text("0.1.0\n", encoding="utf-8")

    # CI workflows: custom publish.yml on numeric tags + ci.yml building GHCR image on main & running ruff/pytest
    (repo / ".github" / "workflows" / "publish.yml").write_text(
        "name: Publish\non:\n  push:\n    tags:\n      - '[0-9]+.[0-9]+.[0-9]+'\njobs:\n  rel:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: ruff check .\n"
        "      - run: pytest -q\n"
        "      - uses: docker/build-push-action@v6\n"
        "        with:\n"
        "          tags: ghcr.io/acme/payments:latest\n",
        encoding="utf-8",
    )

    # Initialize real git history with numeric SemVer tags (no 'v' prefix) touching VERSION
    git_env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "PATH": "/usr/bin:/bin",
    }
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "tag", "0.1.0"], cwd=repo, env=git_env, check=True, capture_output=True)
    (repo / "VERSION").write_text("0.2.0\n", encoding="utf-8")
    subprocess.run(["git", "add", "VERSION"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "chore(release): 0.2.0"], cwd=repo, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "tag", "0.2.0"], cwd=repo, env=git_env, check=True, capture_output=True)

    hist_jobs = [
        {"component": "legacy-lib", "status": "failed"},
        {"component": "legacy-lib", "status": "failed"},
    ]
    out_yaml = scaffold_hawkeye_yaml(repo, historical_jobs=hist_jobs)
    assert "# Evidencia detectada automáticamente:" in out_yaml
    assert "legacy-lib" in out_yaml

    spec = HawkeyeYamlV2.model_validate(yaml.safe_load(out_yaml))
    assert "Pasarela interna de pagos" in spec.role
    assert spec.verify.fast == "ruff check ."
    assert spec.verify.unit == "pytest -q"
    assert spec.verify.relock_command == "bash scripts/relock.sh"
    assert any(g.name == "tanstack-family" for g in spec.groups)
    assert spec.migrations[0].runbook == "docs/runbook.md#backup-y-restauración"
    assert spec.release.tag_prefix == ""
    assert spec.release.workflow == "publish.yml"
    assert "VERSION" in spec.release.bump_files
    assert spec.deploy.method == "ssh_docker_load"
    assert spec.deploy.target == "prod-payments.example.internal"
    assert spec.deploy.remote_dir == "/opt/payments"
    assert spec.deploy.image == "ghcr.io/acme/payments"
    assert spec.deploy.env_image_var == "APP_IMAGE"
    assert spec.deploy.wait_workflow == "ci.yml"
    assert spec.deploy.compose_files == ["deploy/compose.yaml", "deploy/compose.prod.yaml"]
    assert spec.deploy.post_checks[0].url == "https://payments.example.org/healthz"
