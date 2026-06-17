#!/bin/bash
# Start pool mining on the Pi.
set -e
rm -f ~/lottery-miner/mining_paused
curl -sf -X POST http://127.0.0.1:8765/control/mining \
  -H 'Content-Type: application/json' \
  -d '{"action":"resume"}' >/dev/null || true
systemctl --user restart lottery-miner
sleep 3
echo "Miner: $(systemctl --user is-active lottery-miner)"
grep -E '"mining_paused"|"running"|"hashes_per_second"|"cpu_temp_c"' ~/lottery-miner/status.json | head -4
echo "Dashboard: http://127.0.0.1:8765/"
