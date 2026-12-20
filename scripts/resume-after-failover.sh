#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f runtime/db-host && $(cat runtime/db-host) = db-standby ]] || {
  echo 'Use scripts/start.sh before the first database failover.' >&2
  exit 1
}
python3 scripts/pki.py init
bash scripts/init-env.sh
echo 'Resuming on the promoted standby; the former primary stays stopped.'
docker compose stop db
docker compose up -d --no-deps --wait --wait-timeout 180 db-standby redis nats1 nats2 nats3
[[ $(docker compose exec -T db-standby psql -XAt -U postgres -d desk -c 'SELECT pg_is_in_recovery()') = f ]] || {
  echo 'Selected standby has not been promoted. Inspect the database before resuming.' >&2
  exit 1
}
docker compose exec -T db-standby psql -U postgres -d desk -v ON_ERROR_STOP=1 < db/schema.sql
docker compose exec -T db-standby sh /monitor.sh
docker compose exec -T db-standby psql -U postgres -d desk -v ON_ERROR_STOP=1 -c 'SELECT pg_reload_conf()'
docker compose stop haproxy frontend api api2 worker firewall-api firewall-api2 firewall-worker
docker compose up -d --no-deps --build --force-recreate --wait --wait-timeout 180 firewall-api firewall-api2 firewall-worker
docker compose up -d --no-deps --build --force-recreate --wait --wait-timeout 180 api api2 worker frontend
docker compose up -d --no-deps --wait --wait-timeout 60 haproxy
docker compose up -d --no-deps --build --wait --wait-timeout 120 metrics-collector prometheus grafana
docker compose up -d --build --wait --wait-timeout 360 security-agent
docker compose exec -T haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg
python3 scripts/pki.py verify-live
docker compose ps --all
echo 'Allow 65 seconds after HAProxy startup for the WAF cold-start guard. Open https://localhost:8080; do not start db.'
