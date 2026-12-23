# Distribución Desktop (Windows & Linux) y Auto-Update Firmado

Hawkeye se distribuye como **aplicación nativa de escritorio** para **Windows (`x86_64`)** y **Linux (`x86_64`)**, con un **actualizador pre-arranque bloqueante** validado mediante **SHA-256 + firmas criptográficas Ed25519 (RFC 8032)**.

## Arquitectura de 2 capas (sin bloqueos de archivos en Windows ni `sudo` en Linux)

1. **Launcher pre-arranque (`Hawkeye.exe` / `hawkeye-launcher` · [desktop/launcher.py](../desktop/launcher.py)):**
   - Es el ejecutable al que apuntan los accesos directos del Escritorio y del Menú Inicio.
   - Muestra una ventana nativa liviana (`Tkinter`, 100% stdlib, cero DLLs del core abiertas) antes de iniciar Hawkeye.
   - Consulta `latest.json` en **GitHub Releases**:
     - **Con conexión y versión nueva disponible:** **bloquea la apertura** de la aplicación hasta descargar el paquete del sistema operativo correspondiente, verificar su **SHA-256** y la **firma Ed25519** de `latest.json`, extraerlo atómicamente en `versions/<nueva_version>/` y actualizar `current.json`. Si la descarga o la verificación fallan mientras hay una actualización pendiente online, **no abre la versión vieja** (ofrece `Reintentar` / `Salir`).
     - **Sin conexión a internet:** permite abrir la versión instalada únicamente si `version_instalada >= min_supported_version` (comparando tanto el piso compilado como el último `min_supported_version` firmado cacheado en `policy_cache.json`). Si la versión fue deprecada debajo de `min_supported_version`, bloquea la apertura y exige conectarse para actualizar.
   - Conserva `previous_version` durante una versión y verifica `/api/health` durante el arranque: si un release recién actualizado crashea antes de levantar, revierte `current.json` automáticamente.

2. **Aplicación nativa (`HawkeyeCore.exe` / `hawkeye-core` · [desktop/app_window.py](../desktop/app_window.py)):**
   - Levanta el motor FastAPI/Uvicorn en `127.0.0.1` y abre una **ventana nativa real del sistema operativo** mediante `pywebview` (**Microsoft Edge WebView2** nativo en Windows 10/11; **GTK3 + WebKit2GTK** en Linux), sin barra de direcciones ni pestañas de navegador.
   - Expone integración nativa al frontend: selector de carpetas del sistema (`Elegir carpeta…` en `Entorno`) y apertura de links externos (`PRs`, `CVEs`) en el navegador predeterminado del usuario.
   - Guarda la base SQLite (`hawkeye.db`) fuera de `versions/`, en `%LOCALAPPDATA%\Hawkeye\data` (Windows) o `~/.local/share/hawkeye/data` (Linux), por lo que ninguna actualización borra el historial, pines ni configuración.

---

## Configuración inicial de tu clave maestra Ed25519 (una sola vez)

Ejecutá en la raíz del repositorio:

```bash
python3 scripts/release_tool.py keygen \
  --github-repo <tu-org-o-usuario>/hawkeye \
  --write-config
```

Esto hace dos cosas:
1. Escribe la **clave pública** y la URL de `latest.json` en [packaging/update_config.json](../packaging/update_config.json) (este archivo **sí** se commitea para que todos los clientes confíen únicamente en tus firmas).
2. Imprime por consola la **`Private Key` (64 caracteres hex)**. Guardala como **GitHub Actions Secret** con el nombre exacto:
   - `HAWKEYE_SIGNING_PRIVATE_KEY`
   - **Nunca** commitees la clave privada al repositorio.

---

## Cómo publicar una nueva versión para todos los usuarios

### Opción A — Por tag Git (flujo normal)

```bash
git tag v2.1.0
git push origin v2.1.0
```

El workflow [.github/workflows/release-desktop.yml](../.github/workflows/release-desktop.yml) compila en paralelo y publica automáticamente en **GitHub Releases**:
- **`Hawkeye-Setup-win64.exe`**: instalador nativo para Windows 10/11 (instala en `%LOCALAPPDATA%\Hawkeye` sin pedir permisos de Administrador/UAC, con accesos directos en Menú Inicio y Escritorio).
- **`hawkeye-desktop_<ver>_amd64.deb`**: paquete instalador para Debian/Ubuntu (`sudo apt install ./hawkeye-desktop_*.deb`, con entrada `.desktop` e ícono del sistema y actualizaciones posteriores en `~/.local/share/hawkeye` sin `sudo`).
- **`hawkeye-windows-x86_64.zip`** y **`hawkeye-linux-x86_64.tar.gz`**: payloads de auto-update consumidos automáticamente por el launcher de los usuarios existentes.
- **`latest.json`**: manifiesto firmado con Ed25519.

### Opción B — Forzar deprecación de versiones viejas (`min_supported_version`)

Cuando quieras invalidar cualquier versión anterior a `X.Y.Z` (incluso para usuarios que intenten abrirla después sin red habiendo recibido la política):
1. Actualizá `"min_supported_version": "2.1.0"` en [packaging/update_config.json](../packaging/update_config.json) (o dispará el workflow manualmente desde la pestaña **Actions → Release Desktop Packages → Run workflow** completando `min_supported_version`).
2. Todo cliente conectado se actualizará obligatoriamente antes de abrir Hawkeye, y ningún cliente por debajo de `min_supported_version` podrá ejecutarse.
