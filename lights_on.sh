#!/bin/bash
# Freenove 8 RGB on GPIO 18 — run ON THE PI (no SSH setup needed).
#   sudo bash lights_on.sh
set -euo pipefail
cd "$(dirname "$0")"

PIN=18
COUNT=8

echo "==> Freenove 8 RGB — GPIO $PIN"
sudo apt-get update -qq
sudo apt-get install -y -qq python3-dev swig
sudo python3 -m pip install --break-system-packages rpi-ws281x 2>/dev/null || \
  sudo python3 -m pip install rpi-ws281x

echo "==> Lighting up (Ctrl+C to stop)"
sudo python3 - <<PY
import math, time
from rpi_ws281x import Color, PixelStrip

PIN, N = $PIN, $COUNT
strip = PixelStrip(N, PIN, 800000, 10, False, 90, 0)
strip.begin()

palette = ((247,147,26),(255,204,102),(72,187,255),(155,89,255))
start = time.monotonic()
try:
    while True:
        t = time.monotonic() - start
        for i in range(N):
            pos = i / N
            comet = (t * 0.22) % 1.0
            dist = min(abs(pos - comet), 1.0 - abs(pos - comet))
            glow = 0.25 + max(0.0, 1.0 - dist / 0.12) ** 2
            idx = int((pos + t * 0.06) * (len(palette) - 1)) % len(palette)
            r, g, b = palette[idx]
            strip.setPixelColor(i, Color(int(r*glow), int(g*glow), int(b*glow)))
        strip.show()
        time.sleep(1/30)
except KeyboardInterrupt:
    for i in range(N):
        strip.setPixelColor(i, 0)
    strip.show()
    print("off")
PY
