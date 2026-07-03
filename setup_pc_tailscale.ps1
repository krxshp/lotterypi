# Log Tailscale in on your PC so Files tab works from anywhere in the world.
# Run once, sign in when the browser opens, then in the Lottery Pi app:
#   Setup -> Test files
#   Files tab -> upload / download

Write-Host "Starting Tailscale on this PC..."
Write-Host "Sign in with the SAME Tailscale account as the Pi (lotterypi)."
Write-Host ""

$tsGui = "${env:ProgramFiles}\Tailscale\Tailscale.exe"
if (Test-Path $tsGui) { Start-Process $tsGui }

tailscale up --accept-routes

Write-Host ""
Write-Host "Tailscale status:"
tailscale status

$pcIp = tailscale ip -4 2>$null
if ($pcIp) {
    Write-Host ""
    Write-Host "PC Tailscale IP: $pcIp"
    Write-Host "Files tab will use Tailscale when you are away from home."
} else {
    Write-Host ""
    Write-Host "Still waiting for login — complete sign-in in the browser or Tailscale app."
}

Write-Host ""
Write-Host "Test from anywhere:"
Write-Host "  tailscale ping lotterypi"
Write-Host "  Open Lottery Pi app -> Setup -> Test files"
