#!/bin/bash
# Run on the Pi: bash ~/lottery-miner/setup_oled.sh
set -e

CONFIG="/boot/firmware/config.txt"
if [ ! -f "$CONFIG" ]; then
  CONFIG="/boot/config.txt"
fi

echo "==> Enabling I2C in $CONFIG"
sudo sed -i 's/^#dtparam=i2c_arm=on/dtparam=i2c_arm=on/' "$CONFIG"
if ! grep -q '^dtparam=i2c_arm=on' "$CONFIG"; then
  echo 'dtparam=i2c_arm=on' | sudo tee -a "$CONFIG"
fi

echo "==> Installing I2C tools + OLED library"
sudo apt-get update -qq
sudo apt-get install -y i2c-tools python3-smbus python3-pip python3-pil
python3 -m pip install --user --break-system-packages luma.oled
grep -q i2c-dev /etc/modules 2>/dev/null || echo i2c-dev | sudo tee -a /etc/modules
sudo modprobe i2c-dev 2>/dev/null || true

echo "==> Adding user to i2c group"
sudo usermod -aG i2c "$USER"

echo ""
echo "Done. REBOOT required:"
echo "  sudo reboot"
echo ""
echo "After reboot, test OLED:"
echo "  cd ~/lottery-miner && python3 test_hardware.py oled"
echo "  systemctl --user restart lottery-miner"
