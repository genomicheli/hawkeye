#!/usr/bin/env bash
# Instala Hawkeye (modo desarrollo) como servicio de usuario de systemd.
# Uso: scripts/dev-service.sh {install|uninstall|restart|status|logs}
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT="hawkeye-dev.service"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

case "${1:-}" in
  install)
    [ -x "$REPO/.venv/bin/uvicorn" ] || { echo "Falta el venv: python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt" >&2; exit 1; }
    mkdir -p "$UNIT_DIR"
    cat > "$UNIT_DIR/$UNIT" <<UNITFILE
[Unit]
Description=Hawkeye (servidor de desarrollo)
After=network.target

[Service]
Type=simple
WorkingDirectory=$REPO
ExecStart=$REPO/run.sh
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
# El agente SSH de la sesión (GNOME Keyring) ofrece todas las claves antes que la del host y los
# servidores cortan con "Too many authentication failures". Se usan las IdentityFile de ~/.ssh/config.
UnsetEnvironment=SSH_AUTH_SOCK
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
UNITFILE
    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT"
    echo "Servicio instalado: http://127.0.0.1:${HAWKEYE_PORT:-8787}"
    ;;
  uninstall)
    systemctl --user disable --now "$UNIT" 2>/dev/null || true
    rm -f "$UNIT_DIR/$UNIT"
    systemctl --user daemon-reload
    echo "Servicio eliminado."
    ;;
  restart) systemctl --user restart "$UNIT" ;;
  status) systemctl --user status "$UNIT" --no-pager ;;
  logs) journalctl --user -u "$UNIT" -f ;;
  *) echo "Uso: $0 {install|uninstall|restart|status|logs}" >&2; exit 2 ;;
esac
