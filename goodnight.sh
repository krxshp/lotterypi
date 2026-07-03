#!/bin/bash
# Full-brightness ring for 10s, LEDs off, then shut down the Pi.
# Run from SSH: bash ~/lottery-miner/goodnight.sh

set -euo pipefail
DIR="/home/lotterypi/lottery-miner"
cd "$DIR"

echo "Stopping RGB service..."
sudo systemctl stop lottery-neo 2>/dev/null || true

echo "Full brightness for 10 seconds..."
sudo python3 -c "from lottery_miner.neopixel_ring import flash_then_off; flash_then_off()"

echo "Shutting down in 3 seconds..."
sleep 3
sudo shutdown -h now
