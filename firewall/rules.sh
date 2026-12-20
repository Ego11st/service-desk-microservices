#!/bin/sh
set -eu
# Apply the entire IPv4 filter table atomically in this container's namespace.
# API/worker join this namespace only after the firewall is healthy.
case "${ROLE:-}" in api|worker) ;; *) echo 'Unknown firewall role' >&2; exit 1;; esac
if [ "$ROLE" = api ]; then
  case "${EDGE_IP:-}" in 172.30.10.20|172.30.10.22) ;; *) echo 'Invalid API edge address' >&2; exit 1;; esac
fi
case "$ROLE:${EDGE_IP:-}:${MONITOR_IP:-}" in
  api:172.30.10.20:172.30.60.30|api:172.30.10.22:172.30.60.31|worker::172.30.60.32) ;;
  *) echo 'Invalid monitoring address' >&2; exit 1;;
esac
{
  printf '%s\n' '*filter' ':INPUT DROP [0:0]' ':FORWARD DROP [0:0]' ':OUTPUT DROP [0:0]'
  printf '%s\n' '-A INPUT -i lo -j ACCEPT' '-A OUTPUT -o lo -j ACCEPT'
  printf '%s\n' '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' '-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
  printf '%s\n' "-A INPUT -p tcp -s 172.30.60.20 -d $MONITOR_IP --dport 9100 -j ACCEPT" \
    "-A INPUT -p tcp -s 172.30.60.20 -d $MONITOR_IP --dport 9101 -j ACCEPT"
  for addr in 172.30.20.10 172.30.20.11; do
    printf '%s\n' "-A OUTPUT -p tcp -d $addr --dport 5432 -j ACCEPT"
  done
  for addr in 172.30.40.10 172.30.40.11 172.30.40.12; do
    printf '%s\n' "-A OUTPUT -p tcp -d $addr --dport 4222 -j ACCEPT"
  done
  if [ "$ROLE" = api ]; then
    printf '%s\n' "-A INPUT -p tcp -s 172.30.10.5 -d $EDGE_IP --dport 8000 -j ACCEPT"
    printf '%s\n' '-A OUTPUT -p tcp -d 172.30.30.10 --dport 6379 -j ACCEPT'
  fi
  printf '%s\n' 'COMMIT'
} | iptables-restore
# Compose networks are IPv4-only. Loopback DNS uses Docker's embedded resolver.
metrics_dir=/tmp/firewall-metrics
mkdir -p "$metrics_dir"
snapshot() {
  # Kernel policy counters and explicit rule drop counters, sampled in this namespace.
  iptables -L -n -v -x | awk '
    /^Chain (INPUT|OUTPUT|FORWARD) / {
      chain=$2; drop[chain]=0; chains++;
      packets[chain]=($4=="DROP" ? $5 : 0); bytes[chain]=($4=="DROP" ? $7 : 0);
      policy[chain]=($4=="DROP");
      next
    }
    /^Chain / {chain=""; next}
    chain!="" && $1 ~ /^[0-9]+$/ && ($3=="DROP" || $3=="REJECT") {drop[chain]+=$1}
    END {
      if (chains != 3) exit 1
      print "# TYPE desk_firewall_policy_dropped_packets_total counter"
      for (chain in packets) printf "desk_firewall_policy_dropped_packets_total{chain=\"%s\"} %s\n", chain, packets[chain]
      print "# TYPE desk_firewall_policy_dropped_bytes_total counter"
      for (chain in bytes) printf "desk_firewall_policy_dropped_bytes_total{chain=\"%s\"} %s\n", chain, bytes[chain]
      print "# TYPE desk_firewall_policy_drop gauge"
      for (chain in policy) printf "desk_firewall_policy_drop{chain=\"%s\"} %d\n", chain, policy[chain]
      print "# TYPE desk_firewall_rule_dropped_packets gauge"
      for (chain in drop) printf "desk_firewall_rule_dropped_packets{chain=\"%s\"} %.0f\n", chain, drop[chain]
    }
  ' > "$metrics_dir/metrics.tmp"
  mv "$metrics_dir/metrics.tmp" "$metrics_dir/metrics.txt"
}
snapshot
httpd -f -p "$MONITOR_IP:9101" -h "$metrics_dir" &
metrics_pid=$!
trap 'kill "$metrics_pid" 2>/dev/null || true; exit 0' TERM INT
touch /tmp/ready
echo "Firewall active for $ROLE"
while :; do
  kill -0 "$metrics_pid"
  snapshot
  sleep 5 & wait $!
done
