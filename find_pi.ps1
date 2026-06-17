# Find the Pi on your LAN when SSH by IP or hostname fails.
# Usage: .\find_pi.ps1

$Subnet = "192.168.1"
if ($env:LOTTERY_SUBNET) { $Subnet = $env:LOTTERY_SUBNET }

Write-Host "Looking for lotterypi on ${Subnet}.0/24 ..."
Write-Host ""

$hosts = @(
    "lotterypi@lotterypi.local",
    "lotterypi@lotterypi",
    "lotterypi@${Subnet}.93"
)
if ($env:LOTTERY_PI) { $hosts = @($env:LOTTERY_PI) + $hosts }

foreach ($target in $hosts | Select-Object -Unique) {
    Write-Host "Trying SSH $target ..."
    $out = ssh -o ConnectTimeout=4 -o BatchMode=yes $target "hostname -I && hostname" 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host ""
        Write-Host "Found Pi at: $target"
        Write-Host $out
        Write-Host ""
        Write-Host "Connect with: ssh $target"
        exit 0
    }
}

Write-Host "Scanning ${Subnet}.1-254 for port 22 ..."
foreach ($n in 1..254) {
    $ip = "${Subnet}.$n"
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $tcp.BeginConnect($ip, 22, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(150)) { continue }
        $tcp.EndConnect($iar)
        $hostName = ssh -o ConnectTimeout=3 -o BatchMode=yes -o StrictHostKeyChecking=no "lotterypi@$ip" "hostname" 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host ""
            Write-Host "Found Pi at: lotterypi@$ip ($hostName)"
            Write-Host "Connect with: ssh lotterypi@$ip"
            exit 0
        }
    } catch {
    } finally {
        $tcp.Close()
    }
    if ($n % 50 -eq 0) { Write-Host "  ... scanned up to .$n" }
}

Write-Host ""
Write-Host "Pi not found. Check power, Wi-Fi, and that your PC is on the same network."
Write-Host "Tip: check your router's connected-devices list for 'lotterypi'."
