#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PORT="${HAWKEYE_PORT:-8787}"
HOST="${HAWKEYE_HOST:-127.0.0.1}"
echo "Hawkeye escuchando en http://${HOST}:${PORT}"
exec ./.venv/bin/uvicorn backend.main:app --host "$HOST" --port "$PORT"
