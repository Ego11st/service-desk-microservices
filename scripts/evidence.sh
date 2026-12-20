#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p evidence
docker compose ps --all > evidence/containers.txt
docker compose images > evidence/images.txt
docker compose exec -T haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg > evidence/haproxy-config.txt 2>&1
docker compose exec -T prometheus promtool check config /etc/prometheus/prometheus.yml > evidence/prometheus-config.txt 2>&1
python3 scripts/pki.py verify-live > evidence/tls-live.txt
docker compose exec -T firewall-api iptables -S > evidence/firewall-api.txt
docker compose exec -T firewall-api2 iptables -S > evidence/firewall-api2.txt
docker compose exec -T firewall-worker iptables -S > evidence/firewall-worker.txt
docker compose exec -T db-standby psql -U postgres -d desk -c 'SELECT pg_is_in_recovery(),pg_last_wal_replay_lsn();' > evidence/replica.txt
python3 scripts/schema_smoke.py
python3 scripts/smoke.py --verify-storage | tee evidence/functional.txt
python3 -c 'import json; from pathlib import Path; rows=json.loads(Path("evidence/functional.json").read_text(encoding="utf-8")); print(json.dumps(next(row["result"] for row in rows if row["check"] == "diagnostics"), ensure_ascii=False, indent=2))' > evidence/diagnostics.json
python3 scripts/security_collect.py --once > evidence/events.txt
echo 'Evidence files saved. Make screenshots of terminal output and the browser for your slides.'
