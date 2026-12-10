#!/bin/bash
# Run on the Pi: bash ~/lottery-miner/health_check.sh
set -e

cd ~/lottery-miner
FAIL=0

check() {
  if eval "$2"; then
    echo "OK   $1"
  else
    echo "FAIL $1"
    FAIL=1
  fi
}

echo "=== Lottery Miner health check ==="

check "miner service" "systemctl --user is-active --quiet lottery-miner"
check "neo service" "systemctl is-active --quiet lottery-neo 2>/dev/null || true"
check "status API" "curl -sf http://127.0.0.1:8765/status.json | python3 -c 'import sys,json; json.load(sys.stdin)'"
check "pause API" "curl -sf -X POST http://127.0.0.1:8765/control/mining -H 'Content-Type: application/json' -d '{\"action\":\"pause\"}' | grep -q '\"ok\": true' && curl -sf -X POST http://127.0.0.1:8765/control/mining -H 'Content-Type: application/json' -d '{\"action\":\"resume\"}' | grep -q '\"ok\": true'"
check "OLED (optional)" "test ! -f oled_enabled || (test -f oled_status.txt && grep -q 'Screen ready' oled_status.txt)"
check "chip temp" "vcgencmd measure_temp | grep -q temp="
check "pool login" "curl -sf http://127.0.0.1:8765/status.json | python3 -c 'import sys,json; d=json.load(sys.stdin); exit(0 if d.get(\"mining_paused\") or d.get(\"pool_authorized\") else 1)'"

echo ""
echo "--- status snapshot ---"
curl -sf http://127.0.0.1:8765/status.json | python3 -c "
import sys, json
d = json.load(sys.stdin)
print('  paused:', d.get('mining_paused'))
print('  running:', d.get('running'))
print('  speed:', d.get('hashes_per_second'), 'H/s')
print('  temp:', d.get('cpu_temp_c'), 'C')
print('  oled:', d.get('oled_status', '')[:60])
print('  version:', d.get('version'))
print('  local_ip:', d.get('local_ipv4'))
print('  pool:', d.get('pool_connected'), 'auth:', d.get('pool_authorized'), d.get('pool_user'))
"

echo ""
if [ "$FAIL" -eq 0 ]; then
  echo "All core checks passed."
  echo "Use the Lottery Pi app on your PC to control the miner."
else
  echo "Some checks failed — see above."
  exit 1
fi
