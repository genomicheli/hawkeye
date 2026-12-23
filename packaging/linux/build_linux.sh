#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PYTHON_BIN="${PYTHON_BIN:-python3}"
VERSION="$("$PYTHON_BIN" -c 'from backend.version import APP_VERSION; print(APP_VERSION)')"

echo "==> Compilando Hawkeye Desktop v${VERSION} para Linux (x86_64)..."

rm -rf build dist/HawkeyeCore dist/HawkeyeLauncher dist/deb-stage
mkdir -p dist/packages

# 1. Build hawkeye-core (FastAPI + pywebview native GTK/Qt window)
"$PYTHON_BIN" -m PyInstaller --noconfirm --clean packaging/pyinstaller/hawkeye_core.spec

# 2. Build hawkeye-launcher (Blocking pre-launch Tkinter updater)
"$PYTHON_BIN" -m PyInstaller --noconfirm --clean packaging/pyinstaller/hawkeye_launcher.spec

# 3. Headless smoke test of frozen hawkeye-core binary
echo "==> Ejecutando smoke check del binario hawkeye-core..."
SMOKE_DIR="$(mktemp -d)"
trap 'rm -rf "$SMOKE_DIR"' EXIT
HAWKEYE_DATA_DIR="$SMOKE_DIR" ./dist/HawkeyeCore/hawkeye-core --headless-smoke 2.0 --port 0

# 4. Build auto-update payload archive: dist/packages/hawkeye-linux-x86_64.tar.gz
TAR_PATH="$ROOT/dist/packages/hawkeye-linux-x86_64.tar.gz"
tar -C dist/HawkeyeCore -czf "$TAR_PATH" .
echo "==> Payload de auto-update generado: $TAR_PATH"

# 5. Build Debian/Ubuntu installer package: dist/packages/hawkeye-desktop_<ver>_amd64.deb
DEB_ROOT="$ROOT/dist/deb-stage/hawkeye-desktop_${VERSION}_amd64"
mkdir -p \
  "$DEB_ROOT/DEBIAN" \
  "$DEB_ROOT/opt/hawkeye/launcher" \
  "$DEB_ROOT/opt/hawkeye/seed" \
  "$DEB_ROOT/usr/bin" \
  "$DEB_ROOT/usr/share/applications" \
  "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps"

cp -a dist/HawkeyeLauncher/. "$DEB_ROOT/opt/hawkeye/launcher/"
cp -a dist/HawkeyeCore/. "$DEB_ROOT/opt/hawkeye/seed/"
cp frontend/assets/hawkeye-logo.png "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps/hawkeye.png"
cp packaging/linux/hawkeye.desktop "$DEB_ROOT/usr/share/applications/hawkeye.desktop"

cat > "$DEB_ROOT/usr/bin/hawkeye-desktop" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export HAWKEYE_PACKAGED=1
export HAWKEYE_SEED_DIR="/opt/hawkeye/seed"
exec /opt/hawkeye/launcher/hawkeye-launcher "$@"
EOF
chmod 0755 "$DEB_ROOT/usr/bin/hawkeye-desktop"

INSTALLED_KB="$(du -sk "$DEB_ROOT/opt" "$DEB_ROOT/usr" | awk '{sum += $1} END {print sum}')"
cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: hawkeye-desktop
Version: ${VERSION}
Section: devel
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Recommends: git, python3-gi, gir1.2-webkit2-4.1
Maintainer: Hawkeye Maintainers <maintainers@localhost>
Description: Monitor nativo de dependencias, imagenes Docker, CVEs y despliegues
 Aplicacion nativa de escritorio con actualizador pre-arranque firmado (Ed25519)
 y ejecucion aislada de actualizaciones en git worktree.
EOF

DEB_PATH="$ROOT/dist/packages/hawkeye-desktop_${VERSION}_amd64.deb"
dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_PATH"
echo "==> Paquete Debian/Ubuntu generado: $DEB_PATH"
