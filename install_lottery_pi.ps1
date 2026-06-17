# Create desktop shortcut and icon for Lottery Pi app
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$AppDir = Join-Path $Root "lottery_pi_app"
$Assets = Join-Path $AppDir "assets"
$Icon = Join-Path $Assets "bitcoin.ico"

New-Item -ItemType Directory -Force -Path $Assets | Out-Null

pip install paramiko Pillow -q

# Generate bitcoin-orange icon
python -c @"
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
p = Path(r'$Icon')
img = Image.new('RGBA', (256, 256), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.ellipse((20, 20, 236, 236), fill=(247, 147, 26, 255))
try:
    f = ImageFont.truetype('arialbd.ttf', 140)
except OSError:
    f = ImageFont.load_default()
d.text((78, 58), 'B', fill=(255, 255, 255, 255), font=f)
img.save(p, format='ICO', sizes=[(256, 256), (64, 64), (32, 32), (16, 16)])
print('Icon:', p)
"@

$Python = (Get-Command python).Source
$Launcher = Join-Path $AppDir "launch_lottery_pi.bat"
@"
@echo off
cd /d "$AppDir"
start "" "$Python" main.py
"@ | Set-Content -Encoding ASCII $Launcher

$Desktop = [Environment]::GetFolderPath('Desktop')
$Shortcut = Join-Path $Desktop "Lottery Pi.lnk"
$Wsh = New-Object -ComObject WScript.Shell
$Lnk = $Wsh.CreateShortcut($Shortcut)
$Lnk.TargetPath = $Launcher
$Lnk.WorkingDirectory = $AppDir
$Lnk.IconLocation = "$Icon,0"
$Lnk.Description = "Control lotterypi miner via Tailscale"
$Lnk.Save()

Write-Host ""
Write-Host "Desktop shortcut created: $Shortcut"
Write-Host "Double-click 'Lottery Pi' to launch."
