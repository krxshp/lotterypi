# Deploy lottery miner to lotterypi (use Lottery Pi app on PC for control)
$Local = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-PiHost {
    if ($env:LOTTERY_PI) { return $env:LOTTERY_PI }
    # LAN first — only use Tailscale when home network is unreachable
    $candidates = @(
        "lotterypi@192.168.1.93",
        "lotterypi@lotterypi.local",
        "lotterypi@100.117.159.99",
        "lotterypi@lotterypi"
    )
    foreach ($target in $candidates) {
        Write-Host "Trying $target ..."
        ssh -o ConnectTimeout=5 -o BatchMode=yes $target "echo ok" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Using $target"
            return $target
        }
    }
    Write-Host "Cannot reach Pi. Run .\find_pi.ps1 or python pi_tools.py tailscale"
    exit 1
}

$Pi = Find-PiHost

Write-Host "Copying files to Pi..."
$Files = @(
    "lottery_miner", "requirements.txt", "health_check.sh", "start_mining.sh", "stop_mining.sh",
    "setup_oled.sh", "setup_neopixel.sh", "setup_tailscale.sh", "pi_tools.py",
    "recover_pi.sh", "fix_wifi.sh", "test_hardware.py"
)
foreach ($f in $Files) {
    scp -r "$Local\$f" "${Pi}:~/lottery-miner/"
}
scp "$Local\systemd\lottery-neo.service" "${Pi}:~/lottery-miner/systemd/"
scp "$Local\systemd\lottery-miner.user.service" "${Pi}:~/.config/systemd/user/lottery-miner.service"

Write-Host "Installing on Pi..."
ssh $Pi @"
pip3 install --user --break-system-packages -r ~/lottery-miner/requirements.txt
sed -i 's/\r$//' ~/lottery-miner/*.sh 2>/dev/null || true
chmod +x ~/lottery-miner/*.sh
systemctl --user daemon-reload
systemctl --user enable lottery-miner
systemctl --user restart lottery-miner
sudo systemctl restart lottery-neo 2>/dev/null || true
"@

Write-Host ""
Write-Host "Done. Use the Lottery Pi desktop app to control the miner."
