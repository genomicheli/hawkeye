"""Release tagging, deployment & rollback planning, remote SSH probe parsing, and HTTP post-checks."""

from __future__ import annotations

import asyncio
import re
import shlex
from pathlib import Path
from typing import Any

import httpx

from backend.contract import PostDeployCheck, RepoContract, canonical_component_name
from backend.scanners.docker import is_dev_compose_service, normalize_docker_tag

SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._@:-]+$")
SAFE_GIT_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/@~^-]{0,79}$")
SEMVER_TAG_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def _rel_in_repo(source_file: str | None, subproject: str | None) -> str | None:
    if not source_file:
        return None
    if subproject and source_file.startswith(f"{subproject}/"):
        return source_file[len(subproject) + 1 :]
    return source_file


async def _run_capture(
    cmd: list[str], cwd: Path, timeout: int = 30
) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        return 124, "Tiempo de espera agotado."
    return proc.returncode or 0, out.decode("utf-8", errors="replace").strip()


def ssh_failure_hint(output: str, target: str) -> str | None:
    """Explain a known SSH failure found in a failed step's output (None if not recognised)."""
    if "Too many authentication failures" in (output or ""):
        return (
            f"El servidor cortó la conexión porque el agente SSH ofreció demasiadas claves antes de la correcta. "
            f"Agregá `IdentitiesOnly yes` al bloque `Host {target}` de ~/.ssh/config (o quitá claves del agente) "
            f"y reintentá el despliegue."
        )
    return None


def suggest_next_semver_tags(latest: str | None, prefix: str = "v") -> dict[str, str]:
    """Compute sequential next patch/minor/major SemVer tags from the latest tag."""
    if latest:
        m = SEMVER_TAG_RE.match(latest.strip())
        if m:
            maj, mino, pat = int(m.group(1)), int(m.group(2)), int(m.group(3))
            eff_prefix = (
                "v"
                if latest.strip().startswith("v")
                else ("" if latest.strip()[0].isdigit() else prefix)
            )
            return {
                "patch": f"{eff_prefix}{maj}.{mino}.{pat + 1}",
                "minor": f"{eff_prefix}{maj}.{mino + 1}.0",
                "major": f"{eff_prefix}{maj + 1}.0.0",
            }
    return {
        "patch": f"{prefix}0.1.0",
        "minor": f"{prefix}0.2.0",
        "major": f"{prefix}1.0.0",
    }


async def list_repo_tags(repo_path: Path, prefix: str = "v", limit: int = 8) -> dict[str, Any]:
    """Return latest git tag, recent version-sorted tags, and suggested next SemVer tags."""
    recent: list[str] = []
    if (repo_path / ".git").exists():
        rc, out = await _run_capture(["git", "tag", "--sort=-v:refname"], cwd=repo_path, timeout=10)
        if rc == 0 and out:
            for line in out.splitlines():
                t = line.strip()
                if t and SAFE_TAG_RE.fullmatch(t):
                    recent.append(t)
                    if len(recent) >= limit:
                        break
    latest = recent[0] if recent else None
    commits_since_latest = 0
    if (repo_path / ".git").exists():
        rev_range = f"{latest}..HEAD" if latest else "HEAD"
        rc_cnt, out_cnt = await _run_capture(
            ["git", "rev-list", "--count", rev_range], cwd=repo_path, timeout=10
        )
        if rc_cnt == 0 and out_cnt.strip().isdigit():
            commits_since_latest = int(out_cnt.strip())
    return {
        "latest": latest,
        "recent": recent,
        "prefix": prefix,
        "commits_since_latest": commits_since_latest,
        "next": suggest_next_semver_tags(latest, prefix=prefix),
    }


def _validate_tag(tag: str) -> str:
    clean = tag.strip()
    if not SAFE_TAG_RE.fullmatch(clean):
        raise ValueError(f"Tag inválido '{tag}': solo se permiten letras, números, '.', '_' y '-'.")
    return clean


def ensure_release_tag(tag: str, contract: RepoContract) -> str:
    """Validate and ensure release.tag_prefix is present for git release tags."""
    clean = _validate_tag(tag)
    prefix = contract.release.tag_prefix or ""
    if prefix and not clean.startswith(prefix) and clean[0].isdigit():
        clean = f"{prefix}{clean}"
    return clean


def normalize_deploy_tag(tag: str, contract: RepoContract) -> str:
    """Validate and optionally strip release.tag_prefix for image/deploy tags."""
    clean = _validate_tag(tag)
    if contract.deploy.strip_tag_prefix and contract.deploy.method != "github_release":
        prefix = contract.release.tag_prefix or "v"
        if prefix and clean.startswith(prefix) and len(clean) > len(prefix):
            clean = clean[len(prefix) :]
    return clean


def _version_jump_kind(from_ver: str | None, to_ver: str | None) -> str | None:
    if not from_ver or not to_ver:
        return None
    fn = normalize_docker_tag(from_ver)
    tn = normalize_docker_tag(to_ver)
    if not fn or not tn or not fn[1] or not tn[1]:
        return "any"
    f_nums = fn[1]
    t_nums = tn[1]
    if f_nums[0] != t_nums[0]:
        return "major"
    if len(f_nums) > 1 and len(t_nums) > 1 and f_nums[1] != t_nums[1]:
        return "minor"
    return "patch"


def job_touches_downtime_migration(
    job: Any, contract: RepoContract
) -> str | None:
    """Return blocking reason if a merged job touched a stateful migration requiring downtime."""
    if not job or not contract.migrations:
        return None
    touched: list[tuple[str, str | None, str | None, str | None, str | None]] = []
    if job.kind == "update_docker":
        touched.append((job.component, job.from_version, job.to_version, job.source_file, job.service))
    elif job.kind == "update_batch":
        for it in job.batch_items:
            if it.get("kind") == "update_docker":
                touched.append(
                    (
                        str(it.get("component") or ""),
                        it.get("from_version"),
                        it.get("to_version"),
                        it.get("source_file"),
                        it.get("service"),
                    )
                )
    if not touched:
        return None

    repo_root = Path(job.repo_path) if job.repo_path else None
    for comp, fver, tver, src_file, svc_name in touched:
        if repo_root and repo_root.is_dir():
            rel_src = _rel_in_repo(src_file, job.subproject)
            if is_dev_compose_service(repo_root, rel_src, svc_name):
                continue
        canon = canonical_component_name(comp)
        jump = _version_jump_kind(fver, tver)
        for rule in contract.migrations:
            if not rule.requires_downtime:
                continue
            if canonical_component_name(rule.component) != canon:
                continue
            triggered = (
                rule.trigger == "any"
                or (rule.trigger == "major" and jump == "major")
                or (rule.trigger == "minor" and jump in ("major", "minor"))
            )
            if triggered:
                rb = f" (ver runbook: {rule.runbook})" if rule.runbook else ""
                return (
                    f"Despliegue automático bloqueado: '{comp}' ({fver} → {tver}) requiere migración "
                    f"con downtime según .hawkeye.yml{rb}."
                )
    return None


def _compose_has_build(repo_path: Path, compose_files: list[str]) -> bool:
    """Return True if any configured compose file declares a local `build:` section."""
    files = compose_files if compose_files else ["docker-compose.yml"]
    for rel in files:
        p = repo_path / rel
        if not p.is_file():
            continue
        try:
            if re.search(
                r"^\s+build\s*:", p.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE
            ):
                return True
        except OSError:
            pass
    return False


def _compose_cmd_str(
    compose_files: list[str],
    env_file: str | None,
    profiles: list[str],
    env_files: list[str] | None = None,
) -> str:
    parts = ["docker compose"]
    all_envs = list(env_files or [])
    if env_file and env_file not in all_envs:
        all_envs.insert(0, env_file)
    for ef in all_envs:
        parts.append(f"--env-file {shlex.quote(ef)}")
    files = compose_files if compose_files else ["docker-compose.yml"]
    for cf in files:
        parts.append(f"-f {shlex.quote(cf)}")
    for prof in profiles:
        parts.append(f"--profile {shlex.quote(prof)}")
    return " ".join(parts)


def _build_release_steps(
    contract: RepoContract, release_tag: str, *, dry_run: bool = False
) -> list[tuple[str, str]]:
    """Build shell steps to create/push an annotated git tag and watch its release workflow."""
    wf_name = contract.release.workflow or "release.yml"
    wf = shlex.quote(wf_name)
    tq = shlex.quote(release_tag)
    if dry_run:
        return [
            (
                "Simulación GitHub Release",
                f'echo "[hawkeye-deploy] [dry-run] Crearía y pushearía tag {release_tag} y seguiría workflow {wf_name}"',
            )
        ]
    return [
        (
            f"Crear y pushear tag {release_tag}",
            f'test -z "$(git status --porcelain)" || {{ echo "Árbol git local con cambios sin commitear." >&2; exit 1; }}; '
            f'git rev-parse -q --verify "refs/tags/{release_tag}" >/dev/null || git tag -a {tq} -m {shlex.quote(f"Release {release_tag}")}; '
            f"git push origin {tq}",
        ),
        (
            f"Seguir workflow {wf_name}",
            f"sleep 4; RUN_ID=$(gh run list --workflow {wf} --limit 5 --json databaseId,headBranch "
            f"-q {shlex.quote(f'.[] | select(.headBranch == \"{release_tag}\") | .databaseId')} | head -n 1); "
            f'if [ -n "$RUN_ID" ]; then gh run watch "$RUN_ID" --exit-status; '
            f'else echo "[hawkeye-deploy] Tag pusheado; revisá Actions en GitHub."; fi',
        ),
    ]


def parse_remote_deploy_probe(stdout: str) -> dict[str, Any]:
    """Parse structured key/value + container lines returned by read-only SSH deploy probe."""
    res: dict[str, Any] = {
        "remote_commit": None,
        "remote_full_commit": None,
        "remote_tag": None,
        "remote_env_image": None,
        "containers": [],
    }
    in_containers = False
    for raw_ln in (stdout or "").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln == "---CONTAINERS---":
            in_containers = True
            continue
        if in_containers:
            parts = ln.split("\t")
            if len(parts) >= 3:
                res["containers"].append(
                    {
                        "name": parts[0].strip(),
                        "image": parts[1].strip(),
                        "state": parts[2].strip(),
                        "status": parts[3].strip() if len(parts) >= 4 else parts[2].strip(),
                    }
                )
            continue
        if "=" in ln:
            k, v = ln.split("=", 1)
            v = v.strip()
            if not v:
                continue
            if k == "COMMIT_SHORT":
                res["remote_commit"] = v
            elif k == "COMMIT_FULL":
                res["remote_full_commit"] = v
            elif k == "GIT_TAG":
                res["remote_tag"] = v
            elif k == "ENV_IMAGE":
                res["remote_env_image"] = v
    return res


def build_deploy_plan(
    contract: RepoContract,
    *,
    tag: str | None = None,
    dry_run: bool = False,
    create_release: bool = False,
    rollback_ref: str | None = None,
) -> list[tuple[str, str]]:
    """Build ordered (label, shell_command) steps for a repository's deploy or rollback contract."""
    dep = contract.deploy
    if dep.method in ("none", "manual") and not dep.command:
        raise ValueError(
            f"'{contract.repo_name}' no tiene despliegue automatizable configurado "
            f"(method='{dep.method}'). Definí deploy en .hawkeye.yml."
        )

    bundle_release = bool(create_release and dep.method != "github_release" and not rollback_ref)
    if rollback_ref and not SAFE_GIT_REF_RE.fullmatch(rollback_ref.strip()):
        raise ValueError(f"Referencia de rollback inválida: '{rollback_ref}'.")
    clean_rollback_ref = rollback_ref.strip() if rollback_ref else None
    release_tag = ensure_release_tag(tag, contract) if (tag and bundle_release) else None
    if bundle_release and not release_tag:
        raise ValueError("Para publicar un release antes de desplegar, especificá un tag (ej. v0.7.0).")

    raw_tag = release_tag or tag or (clean_rollback_ref if dep.method == "ssh_docker_load" else None)
    clean_tag = normalize_deploy_tag(raw_tag, contract) if raw_tag else None
    steps: list[tuple[str, str]] = []

    if dep.method == "github_release":
        if not clean_tag:
            raise ValueError("El método 'github_release' requiere especificar un tag (ej. v0.7.0).")
        return _build_release_steps(contract, clean_tag, dry_run=dry_run)

    target = (dep.target or "").strip()
    if not target or not SAFE_HOST_RE.fullmatch(target):
        raise ValueError(f"Target SSH inválido o vacío en .hawkeye.yml: '{target}'.")
    target_q = shlex.quote(target)
    rdir = (dep.remote_dir or "").strip()

    if target != "local":
        min_gb = int(dep.min_free_gb or 0)
        preflight_cmd = (
            f"ssh -o BatchMode=yes -o ConnectTimeout=5 {target_q} "
            + shlex.quote(
                f"set -e; hostname; AVAIL=$(df -BG --output=avail / | tail -n 1 | tr -dc '0-9'); "
                f'echo "Disco libre en /: ${{AVAIL}} GB"; '
                f'if [ "${{AVAIL:-0}}" -lt {min_gb} ]; then '
                f'echo "ERROR: menos de {min_gb} GB libres en /" >&2; exit 1; fi'
            )
        )
        steps.append((f"Preflight SSH y disco en {target}", preflight_cmd))

    if bundle_release and release_tag:
        steps.extend(_build_release_steps(contract, release_tag, dry_run=dry_run))

    if dep.command:
        formatted = (
            dep.command.replace("{target}", target_q)
            .replace("{remote_dir}", shlex.quote(rdir))
            .replace("{tag}", shlex.quote(clean_tag or clean_rollback_ref or ""))
        )
        if dry_run:
            steps.append(
                (
                    "Simulación comando custom",
                    f"echo {shlex.quote('[hawkeye-deploy] [dry-run] Ejecutaría: ' + formatted)}",
                )
            )
        else:
            steps.append(("Ejecutar comando de despliegue", formatted))
        return steps

    if not rdir:
        raise ValueError(
            f"deploy.remote_dir es obligatorio en .hawkeye.yml para method='{dep.method}'."
        )
    rdir_q = shlex.quote(rdir)

    if dep.sync == "git_pull":
        chk = (
            f"ssh -o BatchMode=yes {target_q} "
            + shlex.quote(
                f"set -e; cd {rdir_q}; "
                'if [ -d .git ] && [ -n "$(git status --porcelain --untracked-files=no)" ]; then '
                'echo "ERROR: el servidor tiene cambios locales en archivos trackeados:" >&2; '
                "git status -sb --untracked-files=no >&2; exit 1; fi"
            )
        )
        steps.append((f"Verificar árbol git limpio en {target}:{rdir}", chk))

    if dep.pre_backup and not dry_run:
        bkp = (
            f"ssh -o BatchMode=yes {target_q} "
            + shlex.quote(f"set -euo pipefail; cd {rdir_q}; {dep.pre_backup}")
        )
        steps.append((f"Backup previo en {target}", bkp))

    if dep.method == "ssh_docker_load" and dep.image:
        if not clean_tag:
            raise ValueError(
                f"deploy.method='ssh_docker_load' con image='{dep.image}' requiere especificar un tag (ej. v0.7.0)."
            )
        full_img = f"{dep.image}:{clean_tag}"
        img_q = shlex.quote(full_img)
        plat_q = shlex.quote(dep.platform or "linux/amd64")
        if dry_run:
            steps.append(
                (
                    f"Simulación transferencia {full_img}",
                    f"echo {shlex.quote(f'[hawkeye-deploy] [dry-run] Bajaría {full_img} ({dep.platform}) y lo cargaría en {target} vía SSH')}",
                )
            )
        else:
            login_part = ""
            if dep.image.startswith("ghcr.io/"):
                login_part = (
                    'GH_USER="$(gh api user -q .login 2>/dev/null || true)"; '
                    '[ -n "$GH_USER" ] || { echo "[hawkeye-deploy] ERROR: gh CLI no autenticado para acceder a ghcr.io (ejecutá gh auth login)." >&2; exit 1; }; '
                    'gh auth token | DOCKER_CONFIG="$DCFG" docker login ghcr.io -u "$GH_USER" --password-stdin && '
                )
            transfer_cmd = (
                'DCFG=$(mktemp -d); trap \'rm -rf "$DCFG"\' EXIT; '
                f"if ssh -o BatchMode=yes {target_q} {shlex.quote(f'docker image inspect {full_img} >/dev/null 2>&1')}; then "
                f"echo {shlex.quote(f'[hawkeye-deploy] Imagen {full_img} ya presente en {target}; omitiendo transferencia.')}; "
                "else "
                f"{login_part}"
                f'DOCKER_CONFIG="$DCFG" docker pull --platform {plat_q} {img_q} && '
                f"docker save {img_q} | gzip -1 | ssh -o BatchMode=yes {target_q} 'gunzip | docker load'; "
                "fi"
            )
            steps.append((f"Transferir imagen {full_img} a {target}", transfer_cmd))

        if dep.env_image_var and dep.env_file and not dry_run:
            if not SAFE_ENV_VAR_RE.fullmatch(dep.env_image_var):
                raise ValueError(f"Nombre de variable env_image_var inválido: '{dep.env_image_var}'.")
            ef_q = shlex.quote(dep.env_file)
            var_q = dep.env_image_var
            upd_env = (
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(
                    f"set -e; cd {rdir_q}; cp -p {ef_q} {ef_q}.bak-hawkeye; "
                    f"sed -i {shlex.quote(f's|^{var_q}=.*|{var_q}={full_img}|')} {ef_q}"
                )
            )
            steps.append((f"Actualizar {var_q} en {dep.env_file} remoto", upd_env))

    if dep.sync == "git_pull":
        if clean_rollback_ref:
            ref_q = shlex.quote(clean_rollback_ref)
            if dry_run:
                sync_cmd = (
                    f"ssh -o BatchMode=yes {target_q} "
                    + shlex.quote(
                        f"set -e; cd {rdir_q}; git fetch --quiet && git log -1 --oneline {ref_q}"
                    )
                )
                steps.append((f"Simulación rollback a {clean_rollback_ref} en {target}", sync_cmd))
            else:
                sync_cmd = (
                    f"ssh -o BatchMode=yes {target_q} "
                    + shlex.quote(
                        f"set -euo pipefail; cd {rdir_q}; git fetch --tags; "
                        f"if git merge-base --is-ancestor {ref_q} HEAD 2>/dev/null; then "
                        f"git reset --hard {ref_q}; else git checkout {ref_q}; fi"
                    )
                )
                steps.append((f"Rollback git a {clean_rollback_ref} en {target}", sync_cmd))
        elif dry_run:
            sync_cmd = (
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(
                    f"set -e; cd {rdir_q}; git fetch --quiet && git log --oneline HEAD..@{{u}} || true"
                )
            )
            steps.append((f"Simulación git pull en {target}", sync_cmd))
        else:
            sync_cmd = (
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(f"set -e; cd {rdir_q}; git fetch && git pull --ff-only")
            )
            steps.append((f"Sincronizar repo (git pull --ff-only) en {target}", sync_cmd))
    elif dep.sync == "rsync":
        paths = dep.sync_paths if dep.sync_paths else ["deploy", "scripts"]
        paths_q = " ".join(shlex.quote(p) for p in paths)
        rsync_flags = "-an --delete -i" if dry_run else "-a --delete"
        rsync_lines = [
            "set -euo pipefail",
            'TMPD=$(mktemp -d); trap \'rm -rf "$TMPD"\' EXIT',
            f'git archive HEAD {paths_q} | tar -x -C "$TMPD"',
        ]
        for p in paths:
            p_clean = p.strip("/")
            pq = shlex.quote(p_clean)
            rsync_lines.append(
                f'if [ -d "$TMPD/"{pq} ]; then rsync {rsync_flags} "$TMPD/"{pq}/ {shlex.quote(f"{target}:{rdir}/{p_clean}/")}; '
                f'elif [ -f "$TMPD/"{pq} ]; then rsync {rsync_flags} "$TMPD/"{pq} {shlex.quote(f"{target}:{rdir}/{p_clean}")}; fi'
            )
        steps.append(
            (
                f"{'Simulación rsync' if dry_run else 'Sincronizar rsync'} ({', '.join(paths)}) a {target}",
                "; ".join(rsync_lines),
            )
        )

    if dep.pre_command and not dry_run:
        steps.append(
            (
                f"Ejecutar pre_command en {target}",
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(f"set -euo pipefail; cd {rdir_q}; {dep.pre_command} </dev/null"),
            )
        )

    dc = _compose_cmd_str(dep.compose_files, dep.env_file, dep.compose_profiles, dep.env_files)
    use_build = dep.build == "always" or (
        dep.build == "auto"
        and dep.method == "ssh_compose"
        and _compose_has_build(Path(contract.repo_path), dep.compose_files)
    )
    build_flag = " --build" if use_build else ""
    if dry_run:
        steps.append(
            (
                f"Validar compose config en {target}",
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(f"set -e; cd {rdir_q}; {dc} config -q && echo 'compose config OK'"),
            )
        )
    else:
        steps.append(
            (
                f"Validar y levantar stack en {target}",
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(
                    f"set -euo pipefail; cd {rdir_q}; {dc} config -q && {dc} up -d{build_flag} --wait --wait-timeout 300 </dev/null"
                ),
            )
        )

    if dep.post_command and not dry_run:
        steps.append(
            (
                f"Ejecutar post_command en {target}",
                f"ssh -o BatchMode=yes {target_q} "
                + shlex.quote(f"set -euo pipefail; cd {rdir_q}; {dep.post_command} </dev/null"),
            )
        )

    return steps


async def check_post_deploy_urls(
    checks: list[PostDeployCheck], timeout: float = 10.0
) -> list[dict[str, Any]]:
    """Verify each declared post-deploy URL matches its expected HTTP status code."""
    results: list[dict[str, Any]] = []
    if not checks:
        return results
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        for chk in checks:
            try:
                resp = await client.get(chk.url)
                ok = resp.status_code == chk.expect_status
                results.append(
                    {
                        "url": chk.url,
                        "expected": chk.expect_status,
                        "actual": resp.status_code,
                        "ok": ok,
                        "description": chk.description,
                        "error": None
                        if ok
                        else f"Esperado HTTP {chk.expect_status}, obtuvo {resp.status_code}",
                    }
                )
            except Exception as exc:
                results.append(
                    {
                        "url": chk.url,
                        "expected": chk.expect_status,
                        "actual": None,
                        "ok": False,
                        "description": chk.description,
                        "error": str(exc),
                    }
                )
    return results
