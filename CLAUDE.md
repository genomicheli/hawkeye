# Hawkeye — contexto para agentes (CLAUDE.md / GEMINI.md)

App de escritorio (Windows y Linux, código abierto) que monitorea en tiempo real dependencias, imágenes Docker y CVEs de los repositorios locales del usuario y ejecuta las actualizaciones en aislamiento.

Qué hace y cómo se usa: `README.md`. Esquema de contratos por repo: `docs/CONTRATO.md`.

## Dónde corre

- **App de escritorio (Windows/Linux):** `desktop/launcher.py` (actualiza antes de arrancar) lanza `desktop/app_window.py`, que levanta Uvicorn en `127.0.0.1` con puerto efímero y abre una ventana nativa con `pywebview`. Detalle en `docs/DISTRIBUCION.md`.
- **Desarrollo:** `./run.sh` (Uvicorn sobre `backend.main:app`) en `http://127.0.0.1:8787`; `python -m desktop.launcher` para la ventana nativa.
- Persistencia SQLite en `data/hawkeye.db` en desarrollo; instalado, en `%LOCALAPPDATA%\Hawkeye\data` o `~/.local/share/hawkeye/data` (`HAWKEYE_DATA_DIR` lo sobreescribe), fuera de `versions/` para que las actualizaciones no la borren.
- Worktrees temporales de verificación bajo el directorio temporal del sistema (`/tmp/hawkeye-worktrees/<job-id>` en Linux, permisos `0700`).
- El host de desarrollo puede no tener Node.js ni PowerShell: el frontend se prueba con `make test-frontend` (Docker). Python 3.14+ requerido (`compression.zstd`).
- **El repositorio es público:** no incluir nombres de hosts, dominios, organizaciones, rutas personales ni repos privados en código, docs, tests o fixtures (hay un test que lo vigila). Usar nombres genéricos (`example.com`, `prod-srv-01`).

## Comandos

```bash
make test                        # ruff check backend desktop scripts tests + pytest -q (correr antes de cada cambio)
make test-frontend               # node --check + node --test en node:22-alpine (Docker)
make lint                        # solo ruff
make run                         # ./run.sh (http://127.0.0.1:8787)
scripts/dev-service.sh install   # servicio systemd de usuario (hawkeye-dev.service); restart|status|logs|uninstall
./hawkeye-cli validate --all     # valida los contratos .hawkeye.yml v2 de todos los workspaces
./hawkeye-cli schema             # regenera docs/hawkeye.schema.json
python3 scripts/release_tool.py keygen|sign-manifest|verify-manifest   # claves y firma de latest.json
./hawkeye-cli init <ruta>        # genera .hawkeye.yml v2 base sin pisar uno existente
```

## Arquitectura rápida

- `backend/main.py`: middleware de seguridad local (ver reglas) y endpoints REST (`/api/projects`, `/api/scan`, `/api/cve/{id}`, `/api/changelog`, `/api/oci-scan`, `/api/jobs/*` incluidos `/pr-status` y `/merge`, `/api/pins`) y stream SSE (`/api/events`).
- `backend/monitor.py`: coordina descubrimiento, escaneo periódico, `watchdog` sobre manifiestos y broadcast SSE.
- `backend/contract.py`: resuelve el contrato de pruebas desde `.hawkeye.yml` v2 (Pydantic v2 `extra="forbid"`) o auto-detección (`versions.env` + `scripts/update-test.sh`, `Makefile`, `pyproject.toml`, `package.json`, `docker-compose.yml`).
- `backend/executor.py`: cola FIFO de 1 job a la vez en `git worktree`, bumps de versiones, sincronización de lockfiles, verificación y acciones posteriores (`commit`, `pr`, `pr-status`, `merge`, `discard`).
- `backend/scanners/`: módulos independientes (`discovery`, `deps`, `docker`, `vulns`, `cve_fetcher`, `oci_os`, `npm_compat`, `changelog`, `eol`).
- `backend/executor_pr.py` (commit, PR, estado de CI, merge), `backend/executor_deploy.py` (deploy/release manuales), `backend/scaffolder.py` (generador de `.hawkeye.yml`), `backend/settings.py` (workspaces y ajustes), `backend/platform_utils.py` (rutas, procesos y bash en Windows/Linux), `backend/doctor.py` (diagnóstico).
- `backend/updater.py` + `backend/ed25519_verify.py`: actualizador firmado (SHA-256 + Ed25519 en Python puro, sin dependencias).
- `desktop/`: launcher bloqueante de actualización, ventana nativa y bloqueo de instancia única. `packaging/`: PyInstaller, Inno Setup (Windows), `.deb` (Linux) y `update_config.json`.
- `frontend/`: SPA estática sin bundler (`index.html`, `styles.css`, `app.js`, `modules/*.js` ES modules con tests en `tests/frontend/`, `assets/`).

## Reglas que no se aflojan

### Aislamiento, Git y ejecución segura
- **Nunca tocar la copia de trabajo del usuario ni hacer `push`/`deploy` automático.** Todo bump y test corre en `git worktree` bajo el directorio temporal (`/tmp/hawkeye-worktrees/` en Linux) en rama `hawkeye/update-*`.
- **Cola estricta de 1 job concurrente** para no saturar Docker ni RAM.
- **Sin shell injection ni subprocesos huérfanos:** todo placeholder (`{service}`, `{tag}`) se escapa con `shlex.quote`. Los comandos se lanzan con `start_new_session=True` y se detienen por grupo/árbol (`terminate_process_tree`; `os.killpg` en POSIX). Al descartar un job en curso, preservar `status="discarded"` (nunca sobreescribirlo con `"failed"`).
- **Sin timeout de reloj pared:** `_stream_command` corta únicamente por inactividad real (`idle_timeout`), nunca por tiempo total transcurrido (pulls de imágenes grandes pueden tardar varios minutos imprimiendo progreso).
- **URL de PR limpia y `gh` sin contaminación de `stderr`:** extraer la URL de `gh pr create` con `extract_github_pr_url()` para ignorar pies/tips del CLI de GitHub. En `_gh_pr_view_json()` (`GET /api/jobs/{id}/pr-status`), capturar `stdout` y `stderr` por separado (los `hint:` de `gh` en `stderr` romperían `json.loads`).
- **Merge seguro desde la app (`POST /api/jobs/{id}/merge`):** bloquear con HTTP `409` si `ci_state` es `pending`/`failed` o `mergeable == "CONFLICTING"`. Tras `gh pr merge --<method> --delete-branch`, sincronizar la rama base local con `git fetch` + `git merge --ff-only`, borrar la rama temporal local y disparar un re-escaneo.
- **Despliegue y release manuales (`POST /api/jobs/{id}/deploy`, `/api/projects/{name}/deploy`, `/api/projects/{name}/release`):** nunca automáticos tras CI. Exigen confirmación exacta del nombre del `target` (o `tag`), corren preflight SSH/disco/git limpio remoto, soportan `dry_run: true`, `pre_backup`, `ssh_compose`, `ssh_docker_load` (con `DOCKER_CONFIG` temporal + `rsync`/`git_pull`), `github_release` y `command:` custom (todo escapado con `shlex.quote`), bloquean con HTTP `409` si un PR mergeado tocó una migración con `requires_downtime: true` (`block_on_migration: true`), y validan `deploy.post_checks` HTTP al finalizar.

### API local y actualizador
- **La API local está protegida contra DNS rebinding y CSRF:** `Host` solo `127.0.0.1`/`localhost`/`[::1]` (si no, `421`), `Origin`/`Sec-Fetch-Site` externos rechazados (`403`) y token de sesión `X-Hawkeye-Token` (`hmac.compare_digest`) obligatorio en `POST`/`PUT`/`PATCH`/`DELETE`. El token se inyecta en el HTML servido; todo `fetch` mutante del frontend debe enviarlo. Mantener la CSP (`script-src 'self'`) y no agregar scripts ni handlers inline.
- **Fronteras de entrada:** toda ruta de usuario (`subproject`, `source_file`, `lockfile`) se resuelve con `is_relative_to` dentro del repo/worktree; los hosts de registry pasan por `validate_registry_host` (sin IPs privadas, loopback ni metadata cloud); credenciales `Basic` nunca a dominios ajenos al registry; las URLs externas del frontend pasan por `safeExternalUrl()`.
- **Actualizador (`updater.py`):** HTTPS obligatorio (salvo `HAWKEYE_ALLOW_LOCAL_UPDATE_FEED=1` en tests), sin redirecciones `https`→`http`, firma Ed25519 verificada **antes** de parsear el manifiesto, anti-rollback (`latest_seen_version`), topes de bytes al descargar/extraer y fail-closed si hay actualización obligatoria pendiente. La clave privada de firma vive solo como secret `HAWKEYE_SIGNING_PRIVATE_KEY`; nunca en el repo.
- **Multiplataforma:** usar `platform_utils` (no asumir POSIX): `docker_user_flag()` en vez de `-u "$(id -u):$(id -g)"` literal, `subprocess_session_kwargs()`/`terminate_process_tree()` en vez de `os.killpg` directo, y `resolve_bash_executable()` (en Windows evitar el stub de WSL).
- **CI:** las GitHub Actions se fijan por SHA de 40 caracteres y ningún `${{ inputs.* }}` se interpola dentro de `run:` (pasar por `env:`).

### Entornos de test (Python, Node, Docker)
- **Usar `bash -c` (nunca `bash -lc`):** el login shell sobreescribe `PATH` y rompe el `.venv` inyectado.
- **Fallback automático de `.venv`:** `_prepare_python_env` valida `_venv_is_healthy()` antes de symlinkear un `.venv` existente (evita shebangs rotos de repos movidos). Si falta o está roto —incluso en `update_docker`— crea un `.venv` efímero en el worktree, instala dependencias y corre `pip check`.
- **Node siempre en Docker no-root:** todo comando en `node:22-alpine` debe pasar `-u "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_cache=/tmp/.npm` para no dejar `node_modules` de `root`.
- **Compatibilidad `npm ERESOLVE`:** ante conflictos de `peerDependencies` al actualizar lockfiles, usar `backend/scanners/npm_compat.py` para ajustar al mayor rango compatible en vez de forzar `--legacy-peer-deps`.
- **Dockerfiles bajo contrato automático:** cuando se bumpea un `Dockerfile` en un repo con contrato `auto` (sin `.hawkeye.yml` explícito), compilar primero la imagen (`docker compose ... build --pull <svc>` o `docker build --pull`) antes de correr `test_command`. Respetar siempre un `.hawkeye.yml` explícito sin inyectar comandos extra.
- **Reemplazos de versiones con límites exactos:** los regex de bumps Docker y PyPI no deben corromper tags o paquetes que sean prefijo/subcadena de otros (hay tests de regresión en `tests/test_executor_and_sse.py`)
- **Dependencias transitivas con CVE:** agrupar por paquete, sugerir la versión corregida más alta que cubra todos los avisos y, si hay `parent_package` directo con actualización, ofrecer actualizar al padre primero..

### Escáneres, caché y SSE
- **Docker solo releases publicados:** comparar tags contra la misma forma semántica del tag actual; nunca sugerir commits a `main`.
- **Resolución automática de `@sha256:`:** `_apply_docker_bump` resuelve el nuevo digest oficial OCI v2 (`resolve_docker_manifest_digest`) y actualiza `imagen:<nuevo_tag>@sha256:<nuevo_digest>` juntos; si falla la resolución, aborta en vez de dejar un digest viejo.
- **Protección y ensayo de migraciones stateful:** `assess_docker_migration()` marca automáticamente como `requires_migration=True` saltos de major en BDs stateful (`postgres`, `pgvector`, `mysql`, `mariadb`, `mongo`), RabbitMQ major, DCM4CHEE minor/major y repos renombrados (excluyéndolos de `Probar todas (N)`). Soporta estrategia estándar built-in `pg_dumpall_restore` y reglas declarativas `migrations:` en `.hawkeye.yml` (con `{from}`, `{to}`, `{image}`, `{service}` escapados con `shlex.quote`). En `pg_dumpall_restore`: (a) filtrar la línea bootstrap `^CREATE ROLE postgres;$` para no abortar con `ON_ERROR_STOP=1`, (b) usar `pg_isready -h 127.0.0.1` para evitar la race condition contra el socket temporal de `initdb`, y (c) si el tag destino es PostgreSQL `>= 18`, fallar rápido si el `compose` todavía monta `/var/lib/postgresql/data` en vez de `/var/lib/postgresql` (`docker-library/postgres#1259`). Una vez que un ensayo aprueba (`exit_code === 0`), la UI marca la fila como `Migración ensayada (OK)`, desbloquea el checkbox/lote y ofrece `Ver ensayo / abrir PR`.
- **Escáner OCI en Python puro:** `backend/scanners/oci_os.py` no debe invocar `trivy` ni binarios externos; usar stdlib (`compression.zstd`, `tarfile`, `sqlite3`) y respetar whiteouts OCI (`.wh.*`, `.wh..wh..opq`).
- **No cachear fallos transitorios:** respuestas HTTP 5xx/red de OSV, NVD o registries nunca se guardan en caché como "sin vulnerabilidades".
- **Pines:** fijar un componente silencia su contador de actualizaciones pendientes, pero **nunca** oculta sus CVEs. Al despinear, limpiar también `.hawkeye.yml` si estaba ahí.
- **SSE resiliente:** la cola por suscriptor (`maxsize=2000`) descarta el evento más viejo si se llena; **nunca** desconectar al suscriptor. Mantener el polling de respaldo en el frontend para jobs activos y refresco en `visibilitychange`.

### Frontend (estándar estricto Anti-AI 100/100)
Cualquier cambio en `frontend/` debe conservar 100/100 en todas estas reglas:
- **Paleta editorial disciplinada:** tinta `#141517`, escala cálida de grises/papel (`#F7F6F2`–`#5C5A54`), morado Hawkeye `#6B238F` (marca, foco y estado activo, tomado del logo) y bermellón `#B8331F` reservado exclusivamente para alertas/CVEs/errores y acciones destructivas.
- **Cero gradientes** en fondos, tarjetas o botones.
- **`box-shadow` en a lo sumo 1 tipo de elemento:** solo `.cve-drawer`.
- **Tipografía:** `Newsreader` (encabezados), `IBM Plex Sans` (cuerpo), `IBM Plex Mono` (versiones/logs). Nunca `Inter`, `Roboto` ni `Open Sans`.
- **Cero emojis** en toda la interfaz; usar el logo oficial en `frontend/assets/hawkeye-logo.png` y `frontend/assets/favicon.ico`.
- **UX y layout:** máximo 2 botones CTA por sección; targets táctiles ≥ 44px en mobile; `body.drawer-open { overflow: hidden; }` para que el scroll del fondo no bloquee el drawer lateral. La barra inferior fija `#jobsDock` (`Hilos en ejecución`) permanece visible en toda la app (sin `box-shadow`, borde superior plano) y muestra la última línea de log en vivo vía SSE `job_log`.
- **Selección en tablas:** no agregar checkbox de "seleccionar todos" en los encabezados de tabla; mantener solo el botón superior `Probar todas (N)` y checkboxes individuales por fila.
- **Animación de entrada:** vive en `frontend/modules/intro*.js`, `frontend/intro.css` e `frontend/intro-boot.js` (script clásico que oculta la página hasta que monta el overlay, con red de seguridad de 3 s) (tres variantes `arrows`, `hawk-eye`, `single-arrow`, en rotación aleatoria). Usa solo morado/papel/tinta, sin gradientes ni sombras, nunca espera ni bloquea la carga de datos, se salta con clic o tecla y respeta `prefers-reduced-motion`. Se fuerza una variante con `?intro=<variante>`. Cualquier variante nueva debe reutilizar los símbolos y el cierre comunes de `intro-art.js`.

## Tests

Seguir TDD al corregir bugs o agregar comportamiento. La suite (pytest en `tests/`, JS en `tests/frontend/`) cubre escáneres, bumps seguros, `npm_compat`, escáner OCI, pines/lotes/CVEs, changelogs/EOL/drift, ejecutor/SSE, PR/CI/merge, deploy, scaffolder/CLI, actualizador/plataforma y endurecimiento de seguridad. Correr siempre `make test` antes de dar una tarea por terminada.
