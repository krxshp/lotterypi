#!/bin/bash
# Run ON THE PI (monitor+keyboard, or after you find it on the router).
# Fixes Wi-Fi/SSH visibility and prints how to connect from your PC.

set -euo pipefail

echo "=== Pi recovery ==="
echo ""

echo "-- Network --"
hostname -I
ip -4 addr show wlan0 2>/dev/null | grep inet || echo "wlan0: no IPv4 (Wi-Fi down?)"
ip -4 addr show eth0 2>/dev/null | grep inet || true

echo ""
echo "-- SSH --"
systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null || echo "ssh service not running"
sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd

echo ""
echo "-- Miner --"
systemctl --user is-active lottery-miner 2>/dev/null || echo "lottery-miner not running"
systemctl --user restart lottery-miner 2>/dev/null || true

echo ""
echo "-- Tailscale --"
if command -v tailscale >/dev/null 2>&1; then
  tailscale status 2>/dev/null || echo "Tailscale installed but not logged in — run: bash ~/lottery-miner/setup_tailscale.sh"
  TSIP="$(tailscale ip -4 2>/dev/null || true)"
  if [ -n "$TSIP" ]; then
    echo "Tailscale IP: $TSIP"
    echo "  ssh lotterypi@$TSIP"
  fi
else
  echo "Tailscale not installed — run: bash ~/lottery-miner/setup_tailscale.sh"
fi

LAN="$(hostname -I | awk '{print $1}')"
echo ""
echo "=== Connect from your PC ==="
echo "  ssh lotterypi@$LAN"
echo "  http://$LAN:8765/"
echo ""
echo "If Wi-Fi is down, run: sudo nmtui  (or re-seat the antenna / reboot)"
