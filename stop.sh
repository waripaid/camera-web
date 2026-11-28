#!/usr/bin/env bash
# Arrête le serveur et le tunnel lancés par start.sh.
set -euo pipefail
cd "$(dirname "$0")"

for f in tunnel.pid server.pid; do
  if [ -f "$f" ]; then
    kill "$(cat "$f")" 2>/dev/null || true
    rm -f "$f"
  fi
done

echo "Serveur et tunnel arrêtés."
