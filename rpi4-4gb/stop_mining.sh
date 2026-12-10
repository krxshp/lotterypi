#!/bin/bash
# Pause mining (dashboard + OLED stay on).
set -e
touch ~/lottery-miner/mining_paused
curl -sf -X POST http://127.0.0.1:8765/control/mining \
  -H 'Content-Type: application/json' \
  -d '{"action":"pause"}' >/dev/null || true
echo "Mining paused. OLED still shows chip temperature."
grep -E '"mining_paused"|"running"|"cpu_temp_c"' ~/lottery-miner/status.json | head -3
