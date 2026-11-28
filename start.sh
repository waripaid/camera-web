#!/usr/bin/env bash
# Lance le portail et le tunnel HTTPS en arrière-plan (lab uniquement).
# Aucune capture n'est effectuée par ce script : le navigateur gère les
# autorisations et la page demande un consentement explicite avant tout envoi.
set -euo pipefail

cd "$(dirname "$0")"
export LAB_KEY="${LAB_KEY:?Définissez LAB_KEY dans l'environnement avant de lancer ce script.}"

PY="${PYTHON:-python3}"
CF="${CLOUDFLARED_BIN:-./cloudflared}"
if [ ! -x "$CF" ]; then
  CF="cloudflared"
fi

if ! curl -fsS "http://127.0.0.1:8000/?key=${LAB_KEY}" >/dev/null 2>&1; then
  nohup "$PY" server.py --host 127.0.0.1 --port 8000 > server.log 2>&1 &
  echo $! > server.pid
fi

nohup "$CF" tunnel --url http://127.0.0.1:8000 \
  --no-autoupdate --protocol http2 --edge-ip-version 4 \
  > tunnel.log 2>&1 &
echo $! > tunnel.pid

echo "Serveur et tunnel lancés en arrière-plan."
echo "Attente de l'URL publique..."
for _ in $(seq 1 30); do
  URL="$(grep -o 'https://[^ ]*\.trycloudflare\.com' tunnel.log | head -n 1 || true)"
  if [ -n "$URL" ]; then
    echo "Portail : ${URL}/?key=${LAB_KEY}"
    echo "Admin   : ${URL}/login.html?key=${LAB_KEY}"
    exit 0
  fi
  sleep 1
done

echo "URL pas encore disponible : consulter tunnel.log"
