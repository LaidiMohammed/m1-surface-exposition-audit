#!/usr/bin/env bash
# Orchestrate one collection campaign (T0 or T1) on the isolated Docker lab.
# Usage: ./scripts/run_collection.sh T0   (or T1)
# All scans target ONLY p7-target on the internal network p7lab.
set -euo pipefail
TAG="${1:?usage: run_collection.sh T0|T1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/evidence/$TAG"
mkdir -p "$OUT"
TARGET_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' p7-target)"
ANALYST_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' p7-analyst)"
echo "[collect] $TAG target=$TARGET_IP analyst=$ANALYST_IP"

# 1. Local inventory on target (read-only, sanitized)
docker exec p7-target mkdir -p /tmp/p7_state
docker cp "$ROOT/scripts/collect_state.sh" p7-target:/tmp/collect_state.sh
docker exec p7-target /bin/bash -c "/tmp/collect_state.sh /tmp/p7_state"
docker cp p7-target:/tmp/p7_state/. "$OUT/"

# 2. Nmap from the analyst container (same parameters for T0 and T1)
docker exec p7-analyst nmap -sS -sV --top-ports 10000 -T3 \
  -oA /tmp/nmap_tcp "$TARGET_IP" > "$OUT/nmap_console.txt" 2>&1
docker cp p7-analyst:/tmp/nmap_tcp.nmap "$OUT/"
docker cp p7-analyst:/tmp/nmap_tcp.xml "$OUT/"
docker cp p7-analyst:/tmp/nmap_tcp.gnmap "$OUT/"

# 3. Lynis audit on the target (local)
docker exec p7-target lynis audit system --quick \
  --logfile /tmp/lynis.log --report-file /tmp/lynis-report.dat > "$OUT/lynis_console.txt" 2>&1 || true
docker cp p7-target:/tmp/lynis.log "$OUT/"
docker cp p7-target:/tmp/lynis-report.dat "$OUT/"

# 4. Tool versions and scan parameters
{
  echo "tag=$TAG"
  echo "target_ip=$TARGET_IP"
  echo "analyst_ip=$ANALYST_IP"
  echo "nmap_command=nmap -sS -sV --top-ports 1000 -T3 -oA /tmp/nmap_tcp $TARGET_IP"
  echo "lynis_command=lynis audit system --quick --logfile /tmp/lynis.log --report-file /tmp/lynis-report.dat"
  docker exec p7-analyst nmap --version | head -1
  docker exec p7-target lynis --version
  date -u +%FT%TZ
} > "$OUT/parameters.txt"

echo "[collect] $TAG written to $OUT"
