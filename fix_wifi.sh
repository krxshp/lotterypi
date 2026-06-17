#!/bin/bash
# Run on the Pi with a keyboard/monitor (or VS Code if you get in once).
# Reconnects Wi-Fi and prints the IP for SSH from your PC.

set -euo pipefail

echo "=== Wi-Fi recovery for lotterypi ==="
echo ""

echo "-- Current addresses --"
hostname -I || true
ip link show wlan0 2>/dev/null | head -3 || echo "wlan0: not found"

echo ""
echo "-- Wi-Fi status --"
if command -v nmcli >/dev/null 2>&1; then
  nmcli dev status
  echo ""
  echo "Saved networks:"
  nmcli -f NAME,TYPE connection show | grep wifi || true
  echo ""
  echo "Reconnecting Wi-Fi..."
  nmcli radio wifi on 2>/dev/null || true
  nmcli dev connect wlan0 2>/dev/null || nmcli networking on
  sleep 3
elif command -v wpa_cli >/dev/null 2>&1; then
  sudo wpa_cli -i wlan0 reconnect 2>/dev/null || true
  sleep 3
else
  echo "Run: sudo nmtui   (pick your Wi-Fi network)"
fi

echo ""
echo "-- After reconnect --"
hostname -I
ip -4 addr show wlan0 2>/dev/null | grep inet || echo "Still no Wi-Fi — check antenna / password in nmtui"

echo ""
echo "-- SSH --"
sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd

LAN="$(hostname -I | awk '{print $1}')"
if [ -n "$LAN" ]; then
  echo ""
  echo "From your PC:"
  echo "  ssh lotterypi@$LAN"
  echo "  http://$LAN:8765/"
else
  echo ""
  echo "No IP yet. Try:"
  echo "  sudo nmtui          # pick Wi-Fi network"
  echo "  sudo reboot         # after fixing cable/antenna"
  echo "  Plug Ethernet into router, then: hostname -I"
fi
