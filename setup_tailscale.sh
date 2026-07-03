#!/bin/bash
# Private access to your Pi from anywhere — Tailscale.
# Run on the Pi: bash ~/lottery-miner/setup_tailscale.sh
#
# First time: open the login URL it prints (same account as your laptop).
# Then in Tailscale admin → Machines → lotterypi → Disable key expiry.

set -euo pipefail

echo "==> Installing Tailscale"
if ! command -v tailscale >/dev/null 2>&1; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi

sudo systemctl enable --now tailscaled

echo ""
echo "==> Connect this Pi to your tailnet"
sudo tailscale up --accept-routes --ssh

IP="$(tailscale ip -4 2>/dev/null || true)"
echo ""
if [ -n "$IP" ]; then
  echo "Pi Tailscale IP: $IP"
  echo "From anywhere: ssh lotterypi@$IP"
  echo "Or: tailscale ssh lotterypi@lotterypi"
else
  echo "Still waiting for login — open the URL above in your browser."
fi

echo ""
echo "Keep it online forever:"
echo "  https://login.tailscale.com/admin/machines → lotterypi → Disable key expiry"
