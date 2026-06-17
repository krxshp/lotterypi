# Why can't I SSH to the Pi? Run: .\diagnose_ssh.ps1
Write-Host "=== Lottery Pi SSH diagnosis ===" -ForegroundColor Cyan
Write-Host ""

$subnet = "192.168.1"
if ($env:LOTTERY_SUBNET) { $subnet = $env:LOTTERY_SUBNET }

Write-Host "[1] Your PC" -ForegroundColor Yellow
$wifi = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like "$subnet.*" -and $_.PrefixOrigin -ne "WellKnown" } |
    Select-Object -First 1
if ($wifi) {
    Write-Host "  OK   On LAN: $($wifi.IPAddress)"
} else {
    Write-Host "  FAIL Not on ${subnet}.x Wi-Fi - connect to the same network as the Pi"
}

Write-Host ""
Write-Host "[2] SSH targets" -ForegroundColor Yellow
$targets = @(
    @{ Label = "Old LAN IP"; Host = "lotterypi@192.168.1.93" },
    @{ Label = "mDNS"; Host = "lotterypi@lotterypi.local" },
    @{ Label = "Tailscale saved"; Host = "lotterypi@100.94.183.118" }
)
if ($env:LOTTERY_PI) {
    $targets = @(@{ Label = "LOTTERY_PI"; Host = $env:LOTTERY_PI }) + $targets
}

$anyOk = $false
foreach ($t in $targets) {
    Write-Host "  Trying $($t.Label) ($($t.Host)) ..."
    $out = ssh -o ConnectTimeout=4 -o BatchMode=yes $t.Host "echo ok" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  OK   Connected - use: ssh $($t.Host)" -ForegroundColor Green
        $anyOk = $true
        break
    }
    if ($out -match "timed out|unreachable|Could not resolve") {
        Write-Host "  FAIL Unreachable (Pi offline or wrong IP)"
    } elseif ($out -match "Permission denied") {
        Write-Host "  WARN Reachable but key auth failed"
    } else {
        Write-Host "  FAIL $($out.Trim())"
    }
}

Write-Host ""
Write-Host "[3] Tailscale" -ForegroundColor Yellow
$ts = tailscale status 2>&1 | Out-String
if ($ts -match "Logged out|NoState|not logged in") {
    Write-Host "  FAIL Tailscale not logged in on this PC"
    Write-Host "       Fix: run .\setup_pc_tailscale.ps1 and sign in"
} elseif ($ts -match "100\.") {
    Write-Host "  OK   Tailscale running"
    Write-Host $ts
} else {
    Write-Host "  WARN Tailscale state unclear:"
    Write-Host $ts
}

Write-Host ""
Write-Host "[4] Miner dashboard port 8765" -ForegroundColor Yellow
$dashOk = $false
foreach ($ip in @("192.168.1.93", "100.94.183.118")) {
    try {
        $null = Invoke-WebRequest -Uri "http://${ip}:8765/status.json" -TimeoutSec 3 -UseBasicParsing
        Write-Host "  OK   http://${ip}:8765/ is up" -ForegroundColor Green
        $dashOk = $true
        break
    } catch {
        Write-Host "  FAIL http://${ip}:8765/ not responding"
    }
}

Write-Host ""
Write-Host "=== Verdict ===" -ForegroundColor Cyan
if ($anyOk) {
    Write-Host "SSH works. Use the host shown above."
} elseif (-not $dashOk) {
    Write-Host "The Pi is NOT on your network right now."
    Write-Host ""
    Write-Host "This is NOT an SSH key problem. Nothing responds at:"
    Write-Host "  192.168.1.93, lotterypi.local, or Tailscale 100.94.183.118"
    Write-Host ""
    Write-Host "Do this:"
    Write-Host "  1. Check Pi power and OLED"
    Write-Host "  2. Router admin http://192.168.1.254 - find lotterypi"
    Write-Host "  3. Monitor on Pi: hostname -I"
    Write-Host "  4. Fix Tailscale on PC: .\setup_pc_tailscale.ps1"
    Write-Host "  5. Scan LAN: .\find_pi.ps1"
    Write-Host ""
    Write-Host "Once you have the IP: ssh lotterypi@NEW_IP"
}
