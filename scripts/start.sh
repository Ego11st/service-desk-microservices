#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/init-env.sh
python3 scripts/pki.py init
if [[ $(cat runtime/db-host) != db ]]; then
  echo 'The database route is switched or pending. The former primary must stay fenced.' >&2
  echo 'Read docs/operations.md for safe resumption or restoration of the original topology.' >&2
  exit 1
fi
docker compose version
docker compose config --quiet
# Initialization scripts run only for a new PostgreSQL volume. Apply the
# repeatable schema to existing volumes before starting the updated API.
docker compose up -d --wait --wait-timeout 120 db
docker compose exec -T db psql -U postgres -d desk -v ON_ERROR_STOP=1 < db/schema.sql
docker compose exec -T db sh /monitor.sh
docker compose exec -T db psql -U postgres -d desk -v ON_ERROR_STOP=1 -c 'SELECT pg_reload_conf()'
docker compose up -d --build --wait --wait-timeout 360
docker compose exec -T db-standby psql -U postgres -d desk -v ON_ERROR_STOP=1 -c 'SELECT pg_reload_conf()'
docker compose exec -T haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg
python3 scripts/pki.py verify-live
docker compose ps
echo 'Allow 65 seconds after HAProxy startup for the WAF cold-start guard. Open https://localhost:8080 (trust pki/public/ca.pem on the local client)'
echo 'Kibana: https://localhost:15601. Run python3 scripts/security_collect.py in a second local terminal.'
