# Quick health check — Lottery Pi + Tailscale + miner
$ErrorActionPreference = "Continue"
Write-Host "=== Lottery Pi system check ===" -ForegroundColor Cyan
Write-Host ""

Write-Host "[1] Laptop Tailscale" -ForegroundColor Yellow
$ts = tailscale status 2>&1 | Out-String
Write-Host $ts
$piOnline = $ts -match "lotterypi.*linux\s+-\s" -or ($ts -match "100\.117\.159\.99" -and $ts -notmatch "offline")
if ($ts -match "lotterypi.*offline") {
    Write-Host "  FAIL  lotterypi is OFFLINE on Tailscale (Pi not logged in)" -ForegroundColor Red
    Write-Host "When home:  python pi_tools.py tailscale  then click Connect in browser" -ForegroundColor Yellow
} elseif ($piOnline) {
    Write-Host "  OK    lotterypi online on Tailscale" -ForegroundColor Green
} else {
    Write-Host "  ?     Could not determine Pi Tailscale state" -ForegroundColor DarkYellow
}

Write-Host ""
Write-Host "[2] Reach Pi over Tailscale (worldwide)" -ForegroundColor Yellow
$ping = tailscale ping -c 1 lotterypi 2>&1 | Out-String
if ($LASTEXITCODE -eq 0) {
    Write-Host "  OK    $ping" -ForegroundColor Green
} else {
    Write-Host "  FAIL  $ping" -ForegroundColor Red
}

Write-Host ""
Write-Host "[3] Miner API (via Tailscale)" -ForegroundColor Yellow
try {
    $r = Invoke-WebRequest -Uri "http://100.117.159.99:8765/status.json" -TimeoutSec 5 -UseBasicParsing
    $d = $r.Content | ConvertFrom-Json
    Write-Host "  OK    v$($d.version) | $($d.worker_count) cores | pool=$($d.pool_authorized) | $([math]::Round($d.hashes_per_second)) H/s" -ForegroundColor Green
} catch {
    Write-Host "  FAIL  $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host ""
Write-Host "[4] Reach Pi on home LAN" -ForegroundColor Yellow
$lanOk = $false
foreach ($h in @("lotterypi.local", "192.168.1.93")) {
    ssh -o ConnectTimeout=4 -o BatchMode=yes "lotterypi@$h" "echo ok" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  OK    lotterypi@$h" -ForegroundColor Green
        $lanOk = $true
        break
    }
}
if (-not $lanOk) {
    Write-Host "  FAIL  Pi not on this network (normal if you're away from home)" -ForegroundColor DarkYellow
}

Write-Host ""
Write-Host "[5] Lottery Pi desktop app" -ForegroundColor Yellow
$shortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "Lottery Pi.lnk"
if (Test-Path $shortcut) {
    Write-Host "  OK    Desktop shortcut exists" -ForegroundColor Green
} else {
    Write-Host "  FAIL  Run: .\install_lottery_pi.ps1" -ForegroundColor Red
}

Write-Host ""
Write-Host "=== Summary ===" -ForegroundColor Cyan
if ($ts -match "lotterypi.*offline") {
    Write-Host "Tailscale from anywhere: NO — Pi must complete one-time login first."
    Write-Host "Fix when home: python pi_tools.py tailscale" -ForegroundColor Yellow
    Write-Host "Then: tailscale ping lotterypi should work worldwide." -ForegroundColor Yellow
} elseif ($LASTEXITCODE -eq 0 -or $piOnline) {
    Write-Host "Tailscale from anywhere: YES — use Lottery Pi app or: tailscale ssh lotterypi@lotterypi"
}
