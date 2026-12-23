# Contrato declarativo `.hawkeye.yml` (v2)

`.hawkeye.yml` es la **fuente de verdad operativa** que Hawkeye consulta en cada repositorio para:
- controlar políticas de versiones (`policy`),
- preparar worktrees y ejecutar pruebas (`verify`),
- mantener componentes acoplados juntos (`groups`),
- validar overrides de configuración y tests extra por componente (`components`),
- ensayar migraciones stateful (`migrations`),
- administrar supresiones VEX con vencimiento (`security`),
- documentar releases, consumidores downstream y verificaciones post-deploy en cada PR (`release`, `deploy`).

El esquema formal JSON Schema se genera automáticamente desde Pydantic en [hawkeye.schema.json](./hawkeye.schema.json) (compatible con `yaml-language-server` en VS Code / Neovim). Hawkeye también mantiene compatibilidad con contratos `version: 1`.

## Esquema completo (`version: 2`)

```yaml
# yaml-language-server: $schema=./docs/hawkeye.schema.json
version: 2
name: ejemplo-servicio
role: Descripción corta del servicio o librería.

policy:
  allow_major: true                  # true | false | ["python", "node"]
  lts_only: [node, eclipse-temurin]  # filtra releases no-LTS (ej. Node impares, Java STS)
  cooldown_days: 0                   # días mínimos desde publicación
  batch: safe_only                   # safe_only | patch_only | by_ecosystem | disabled
  ignore_paths: ["backups/**"]

verify:
  seed_files:                        # archivos gitignored copiados al worktree antes de testear
    - from: activemq/users.properties.example
      to: activemq/users.properties
  fast: make config-check            # verificación rápida (sintaxis/lint)
  unit: make test                    # suite principal
  docker_update: bash scripts/update-test.sh {service} {tag}
  build_dockerfiles: auto            # auto | always | never
  python_dir: .                      # subdirectorio con pyproject.toml (si aplica)
  node_dirs: [web]                   # subdirectorios Node a probar en node:22-alpine
  idle_timeout: 900                  # segundos sin salida antes de abortar
  heavy: false
  skip: false

groups:
  - name: dcm4chee-core
    components: [dcm4che/dcm4chee-arc-psql, dcm4che/slapd-dcm4chee]
    atomic: true
    notes: Siempre actualizar juntos.

components:
  apache/activemq:
    extra_test: bash scripts/check-stomp.sh
    ports_required: [61616, 61613, 8161]
    config_overrides:                # Hawkeye valida que la ruta siga existiendo en la imagen nueva
      - local: activemq/activemq.xml
        upstream: /opt/apache-activemq/conf/activemq.xml
    digest: auto                     # auto | preserve | off
  nextgenhealthcare/connect:
    pin:
      version: "4.5.2"
      reason: NextGen cerró los releases open-source tras 4.5.2
      expires: "2027-06-01"          # opcional; al vencer vuelve a avisar

migrations:
  - component: pgvector/pgvector
    trigger: major                   # major | minor | any
    strategy: pg_dumpall_restore     # ensayo built-in de dump -> restore en contenedores efímeros
    extensions: [vector]
    runbook: docs/runbook.md
    requires_downtime: true
    notes: PGDATA no es compatible entre majors de Postgres.

security:
  oci_scan: true
  block_on: none                     # none | critical | high
  ignore_cves:
    - id: CVE-2026-00000
      component: ejemplo
      reason: Solo afecta Windows; el contenedor corre Linux.
      expires: "2027-03-01"

release:
  tag_prefix: v
  bump_files: [package.json, package-lock.json]
  downstream:
    - repo: platform-core
      file: versions.env
      var: WEB_VIEWER_IMAGE_TAG

deploy:
  target: prod-srv-01                # alias SSH de ~/.ssh/config | none
  method: ssh_docker_load            # ssh_compose | ssh_docker_load | github_release | manual | none
  remote_dir: /srv/platform-stack
  compose_profiles: [web-central]
  post_checks:
    - url: https://app.example.com/health
      expect_status: 200
      description: Healthcheck HTTP del servicio principal

notes: Notas operativas libres del repositorio.
```

## Validación estricta

En `version: 2`, todas las secciones usan `extra="forbid"`: cualquier clave mal escrita o tipo inválido se reporta explícitamente en la pestaña **Pruebas y Operaciones** (en lugar de ignorarse en silencio).

## Garantías de seguridad

- **Nunca** modifica tu directorio de trabajo actual ni hace `push`/`deploy` automático.
- Solo ejecuta **1 job a la vez** (cola FIFO) en `/tmp/hawkeye-worktrees/<job-id>`.
- Todos los placeholders (`{service}`, `{tag}`, `{from}`, `{to}`, `{image}`) se escapan con `shlex.quote`.
- Si los tests pasan, vos decidís desde la UI si **guardar el commit**, **abrir PR en GitHub** (con checklist automático de downstream/post-deploy) o **descartar**.

## Solución de problemas del despliegue por SSH

Si el preflight falla con `Too many authentication failures`, el agente SSH ofreció demasiadas claves antes de la del host y el servidor cortó la conexión. Agregá `IdentitiesOnly yes` al bloque `Host` correspondiente de `~/.ssh/config` (junto a su `IdentityFile`). Hawkeye muestra esta sugerencia en el log del hilo cuando detecta el error.
