#!/bin/bash
# NeoPixel WS2812 ring setup for the Pi.
# Run: bash ~/lottery-miner/setup_neopixel.sh

set -euo pipefail

echo "==> Installing build tools + rpi_ws281x"
sudo apt-get update -qq
sudo apt-get install -y -qq python3-dev swig

python3 -m pip install --user --break-system-packages rpi-ws281x
echo "==> Installing rpi-ws281x for root (systemd service uses sudo python3)"
sudo python3 -m pip install --break-system-packages rpi-ws281x

echo ""
echo "==> Allowing NeoPixels from user Python (one-time, needs sudo)"
PY="$(readlink -f "$(python3 -c 'import sys; print(sys.executable)')")"
if sudo setcap 'cap_sys_rawio=ep' "$PY" 2>/dev/null; then
  echo "OK — $PY can drive WS2812 without running the whole miner as root"
else
  echo "setcap failed — test with: sudo python3 ~/lottery-miner/test_hardware.py neo"
fi

echo ""
echo "Wiring (this Pi — Freenove 8 RGB module):"
echo "  S (signal) -> GPIO 18 (physical pin 12)"
echo "  V          -> 5V (pin 2 or 4)"
echo "  G          -> GND (pin 6)"
echo ""
echo "Optional 16-LED ring: DIN -> GPIO 18, set NEOPIXEL_COUNT=16 in config.py"
echo ""
echo "Test: cd ~/lottery-miner && sudo python3 test_hardware.py neo"
echo ""
echo "Enable RGB service:"
echo "  bash ~/lottery-miner/enable_neo.sh"
