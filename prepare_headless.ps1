# Headless Pi setup — NO monitor, keyboard, or HDMI cable needed.
# Run this script for instructions, or follow the steps below.

Write-Host @"

========================================
  HEADLESS PI SETUP (no monitor needed)
========================================

OPTION A — Raspberry Pi Imager (easiest)
----------------------------------------
1. Download Raspberry Pi Imager (Windows)
2. Insert microSD card
3. Choose OS: Raspberry Pi OS (64-bit) or Raspberry Pi OS Lite
4. Click the GEAR icon (Customize) BEFORE Write:
   - Hostname: lotterypi
   - Username: lotterypi
   - Password: (pick one you'll remember)
   - Configure Wi-Fi: your network name + password
   - Enable SSH: Use password (or paste your public key)
   - Set locale / timezone
5. Write to SD card, eject, put in Pi, power on
6. Wait 2-3 minutes, then from this PC:

     ssh lotterypi@lotterypi.local
     # or check router for IP → ssh lotterypi@192.168.1.x

7. Redeploy miner:

     cd "$PSScriptRoot"
     .\deploy.ps1

8. Optional — remote access without LAN:

     .\setup_pc_tailscale.ps1          (on PC)
     bash ~/lottery-miner/setup_tailscale.sh   (on Pi, after SSH works)


OPTION B — Manual files on boot partition
-----------------------------------------
After imaging, open the boot drive (small FAT partition) and copy:

  headless\ssh                          →  ssh          (empty file, enables SSH)
  headless\wpa_supplicant.conf.example  →  wpa_supplicant.conf  (edit Wi-Fi first!)

Edit wpa_supplicant.conf with your Wi-Fi name and password before copying.


AFTER SSH WORKS — restore your miner
------------------------------------
  .\deploy.ps1
  python pi_tools.py tailscale          (one-time Tailscale login)
  .\install_lottery_pi.ps1            (desktop app shortcut)

Your wallet and settings are in lottery_miner\config.py (already saved here).


OPTION C — Ethernet only (if you have ONE cable, no Wi-Fi config)
-----------------------------------------------------------------
Plug Pi ethernet into router. Many images enable DHCP on eth0.
Check router admin for new device, SSH to that IP.


Don't wipe unless you have to — a headless re-image with Wi-Fi + SSH
in Imager fixes the same problem without ever touching a monitor.

"@ -ForegroundColor Cyan

$open = Read-Host "Open Raspberry Pi Imager download page in browser? (y/n)"
if ($open -eq 'y') {
    Start-Process "https://www.raspberrypi.com/software/"
}

Write-Host ""
Write-Host "Files ready in: $PSScriptRoot\headless\"
