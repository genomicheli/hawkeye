# Hawkeye

Aplicación de escritorio (Windows y Linux) que monitorea las dependencias, imágenes Docker y vulnerabilidades de tus repositorios locales, y prueba cada actualización en un entorno aislado antes de que toques tu código.

Todo corre en tu máquina: no hay servidor, cuenta ni telemetría. Las consultas salen únicamente hacia fuentes públicas (registries, OSV.dev, NVD, CISA KEV, endoflife.date y GitHub).

## Qué hace

- **Dependencias de librerías:** detecta actualizaciones en `package.json` / `package-lock.json` (npm), `pyproject.toml` / `requirements*.txt` (PyPI), `Cargo.toml` (Rust), `go.mod` (Go) y `.github/workflows/*.yml` (GitHub Actions). En monorepos agrupa en una fila las dependencias repetidas que comparten versión.
- **Imágenes Docker (solo releases publicados):** interpola `versions.env`, `.env` y `Dockerfile` (`FROM`/`ARG`) y consulta registries OCI (Docker Hub, Quay.io, GHCR y registries privados con credenciales de `~/.docker/config.json`). Compara tags de la misma forma semántica que el actual y nunca sugiere commits sueltos a `main`.
- **Seguridad y CVEs:**
  - Analiza dependencias directas y transitivas de lockfiles (`package-lock.json`, `uv.lock`, `poetry.lock`, `Cargo.lock`, entre otros) contra OSV.dev y NVD.
  - Agrupa las vulnerabilidades de una misma dependencia y propone la versión más alta entre las correcciones, que resuelve todas a la vez. Para las transitivas indica qué dependencia directa las arrastra y ofrece actualizar a ese padre.
  - **Escáner OCI de capas del sistema operativo en Python puro (sin Trivy):** descarga las capas desde registries OCI v2, lee `/etc/os-release` y las bases de paquetes (`apk`, `dpkg`, `rpmdb`) y las cruza con OSV y CISA KEV.
  - La ficha de cada CVE o GHSA se arma desde CVE.org (MITRE), NVD (NIST) y CISA KEV: severidad CVSS, CWE, versiones corregidas y referencias.
  - Supresiones con vencimiento (VEX) y pines que silencian actualizaciones pendientes pero nunca ocultan CVEs.
- **Changelogs, EOL y drift:** notas de GitHub Releases entre la versión actual y la nueva (con marcas de posibles *breaking changes*), ciclos de soporte de `endoflife.date` y detección de *version drift* entre subproyectos.
- **Actualización y verificación aislada:**
  - Cada prueba corre en un `git worktree` temporal, en una rama `hawkeye/update-*`. Tu copia de trabajo y tu rama activa no se tocan.
  - Python: `.venv` efímero + `pip check`. Node: `npm ERESOLVE` resuelto automáticamente, `npm ls`, typecheck y tests dentro de `node:22-alpine` con usuario no-root (no necesitás Node en el host). Docker: `docker compose build --pull` / `docker build --pull`. También usa tu `Makefile`, `scripts/update-test.sh` o el comando que declares en `.hawkeye.yml`.
  - Cola de un job a la vez. Sin timeout de reloj de pared: solo corta por inactividad real y podés cancelar desde la UI.
  - Si la verificación pasa, elegís **Guardar commit**, **Abrir PR** (vía `gh`) o **Descartar**. Desde la app también podés ver el estado del CI del PR y mergearlo (bloqueado si el CI falla o hay conflictos).
  - Migraciones stateful (PostgreSQL, MySQL, MongoDB, RabbitMQ, etc.) se marcan como riesgosas y se pueden ensayar con un dump/restore en contenedores efímeros antes de abrir el PR.
- **Despliegue y release manuales (opcional):** por repositorio podés declarar cómo desplegar (`ssh_compose`, `ssh_docker_load`, `github_release` o un comando propio). Nunca se ejecuta solo: exige confirmar el nombre del destino, admite `dry_run`, hace preflight y valida `post_checks` HTTP al terminar.
- **Animación de entrada:** al abrir la app rota al azar entre tres animaciones de marca (flechas y diana, mirada de halcón, una flecha). Se salta con un clic o una tecla y respeta la preferencia de reducción de movimiento. En desarrollo, `?intro=arrows`, `?intro=hawk-eye` o `?intro=single-arrow` fuerza una.
- **Tiempo real:** stream SSE, observador de archivos (`watchdog`) y re-escaneo periódico configurable.

## Instalación (usuarios)

Descargá el paquete de tu sistema desde la página de [Releases](../../releases):

| Sistema | Archivo |
|---|---|
| Windows 10/11 (x86_64) | `Hawkeye-Setup-win64.exe` (instala por usuario, sin permisos de administrador) |
| Debian / Ubuntu (x86_64) | `hawkeye-desktop_<versión>_amd64.deb` (`sudo apt install ./hawkeye-desktop_*.deb`) |

Al abrirse, Hawkeye revisa si hay una versión nueva. Si la hay, se actualiza antes de iniciar. Cada actualización está firmada con Ed25519 y se verifica antes de instalarse. Detalles en [docs/DISTRIBUCION.md](docs/DISTRIBUCION.md).

En la primera ejecución elegí en **Entorno** las carpetas donde están tus repositorios.

### Requisitos para usar todas las funciones

- `git` con soporte de `git worktree`.
- Docker, para verificar proyectos Node, compilar `Dockerfile`s y ensayar migraciones.
- `gh` autenticado, solo para abrir y mergear PRs desde la app.
- Linux: GTK3 y WebKit2GTK para la ventana nativa (el `.deb` los recomienda: `python3-gi` y `gir1.2-webkit2-4.1`). Windows: Microsoft Edge WebView2 (incluido en Windows 10/11 actualizados).

## Desarrollo

Requiere Python **3.14+** (el escáner OCI usa `compression.zstd` de la biblioteca estándar).

```bash
git clone https://github.com/genomicheli/hawkeye.git
cd hawkeye
python3 -m venv .venv
./.venv/bin/pip install -r requirements-dev.txt
./run.sh            # servidor en http://127.0.0.1:8787, para abrir en el navegador
```

Para dejarlo siempre disponible en Linux como servicio de usuario de systemd (arranca con tu sesión y se reinicia si falla): `scripts/dev-service.sh install` (también `restart`, `status`, `logs` y `uninstall`). Tras cambiar código del backend, `restart`; el frontend se actualiza recargando la página.

Para correr la ventana nativa en desarrollo, instalá además `requirements-desktop.txt` y ejecutá `python -m desktop.launcher`.

```bash
make test            # ruff check + pytest
make test-frontend   # node --check y node --test dentro de Docker
make lint            # solo ruff
./hawkeye-cli init <ruta>        # genera un .hawkeye.yml v2 base inspeccionando el repo
./hawkeye-cli validate --all     # valida los contratos de todos los workspaces
./hawkeye-cli schema             # regenera docs/hawkeye.schema.json desde Pydantic
```

### Variables de entorno

| Variable | Default | Descripción |
|---|---|---|
| `HAWKEYE_HOST` / `HAWKEYE_PORT` | `127.0.0.1` / `8787` | Interfaz y puerto de `run.sh` |
| `HAWKEYE_PROJECTS_DIR` | `~/Projects` | Carpeta inicial de repositorios (se puede cambiar desde la app) |
| `HAWKEYE_PROJECTS_DIRS` | | Varias carpetas separadas por `:` (`;` en Windows) |
| `HAWKEYE_REFRESH_SECONDS` | `900` | Intervalo de re-escaneo (60 a 86400) |
| `HAWKEYE_DATA_DIR` | `./data` en desarrollo; `%LOCALAPPDATA%\Hawkeye\data` o `~/.local/share/hawkeye/data` instalado | Base SQLite y estado |
| `HAWKEYE_INTERNAL_PREFIXES` | | Prefijos de imágenes propias a excluir del escaneo en registries públicos |
| `HAWKEYE_SCHEMA_URL` | | URL del JSON Schema escrita en los `.hawkeye.yml` generados |
| `HAWKEYE_BASH` | autodetectado | Ruta de `bash` en Windows (Git for Windows) |

## Seguridad

Hawkeye escucha solo en `127.0.0.1` y su API local está protegida contra páginas web maliciosas abiertas en tu navegador:

- Rechaza cualquier cabecera `Host` que no sea `127.0.0.1`, `localhost` o `[::1]` (DNS rebinding).
- Bloquea peticiones cross-origin y exige un token de sesión (`X-Hawkeye-Token`) en toda operación que modifica estado.
- Aplica una `Content-Security-Policy` estricta (scripts solo propios).
- Los comandos se construyen con `shlex.quote`, las rutas se validan dentro del worktree y las URLs externas del frontend solo admiten `http(s)`.
- Los registries se validan (sin IPs privadas ni de metadata cloud) y las credenciales nunca se reenvían a dominios ajenos al registry.
- El actualizador verifica SHA-256 y una firma Ed25519, rechaza redirecciones a `http://` y manifiestos con versión anterior a la ya vista.

Para reportar una vulnerabilidad, abrí un [security advisory privado](../../security/advisories/new) en GitHub en lugar de un issue público.

## Contrato por repositorio (`.hawkeye.yml`)

Cada repositorio puede declarar cómo probar sus actualizaciones. Sin archivo, Hawkeye lo auto-detecta (`Makefile`, `versions.env` + `scripts/update-test.sh`, `pyproject.toml`, `package.json`, `docker-compose.yml`, `go.mod`, `Cargo.toml`). `hawkeye-cli init` genera uno inicial leyendo el repo y su historial. El esquema completo está en [docs/CONTRATO.md](docs/CONTRATO.md) y el JSON Schema en [docs/hawkeye.schema.json](docs/hawkeye.schema.json).

## Estructura del proyecto

```text
hawkeye/
├── backend/
│   ├── main.py              # API FastAPI, SSE (/api/events), seguridad local y estáticos
│   ├── monitor.py           # Estado, watchdog y ciclo de escaneo
│   ├── cache.py             # Persistencia SQLite
│   ├── contract.py          # Resolución y validación de .hawkeye.yml
│   ├── scaffolder.py        # Generador de .hawkeye.yml (hawkeye-cli init)
│   ├── executor.py          # Cola de jobs en git worktree y verificación
│   ├── executor_pr.py       # Commit, PR, estado de CI y merge
│   ├── executor_deploy.py   # Despliegue y release manuales
│   ├── updater.py           # Actualizador firmado (manifiesto, descarga, rollback)
│   ├── ed25519_verify.py    # Verificación Ed25519 en Python puro
│   ├── platform_utils.py    # Rutas y procesos Windows/Linux
│   ├── settings.py, version.py, doctor.py, cli.py, models.py
│   └── scanners/            # discovery, deps, docker, vulns, cve_fetcher, oci_os,
│                            # npm_compat, changelog, eol
├── desktop/                 # Launcher con actualización previa al arranque y ventana nativa (pywebview)
├── frontend/                # SPA estática sin bundler: index.html, styles.css, app.js, modules/, assets/
├── packaging/               # PyInstaller, instalador Windows (Inno Setup), paquete Linux, update_config.json
├── scripts/release_tool.py  # Generación de claves y firma de latest.json
├── docs/                    # CONTRATO.md, DISTRIBUCION.md, hawkeye.schema.json
├── tests/                   # pytest y tests de frontend (node --test)
└── .github/workflows/       # ci.yml y release-desktop.yml
```

## Contribuir

Corré `make test` antes de abrir un PR. Las reglas de arquitectura, aislamiento y estilo del frontend están en [CLAUDE.md](CLAUDE.md).

## Licencia

Apache License 2.0. Ver [LICENSE](LICENSE).
