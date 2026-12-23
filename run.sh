#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAR_PATH="$SCRIPT_DIR/target/sentinel-log-1.0.0.jar"
if [ ! -f "$JAR_PATH" ]; then
  echo "[ERROR] No se encuentra el JAR. Ejecuta mvn package primero." >&2
  exit 1
fi
exec java -jar "$JAR_PATH" "$@"