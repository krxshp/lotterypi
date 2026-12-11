[CmdletBinding()]
param(
    [string]$RepoRoot = 'C:\farm\lotterypi-codex',
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Revision,
    [ValidatePattern('^[a-z_][a-z0-9_-]*$')][string]$SshUser = 'lotterypi',
    [ValidatePattern('^[a-z0-9][a-z0-9.-]*$')][string[]]$HostName = @(
        'lotterypi5.local', 'picrab.local', 'raspberrypi5.local', 'rpi5.local',
        'lotterypi.local', 'raspberrypi.local'
    ),
    [string]$IdentityFile = (Join-Path $env:USERPROFILE '.ssh\id_ed25519'),
    [ValidateRange(1,86400)][int]$PollSeconds = 300,
    [switch]$Once
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $RepoRoot 'RESULT_PI5.md'
$logPath = Join-Path $PSScriptRoot 'pi5-watch.log'
$revisionLine = "Revision ``$Revision``"
$successLine = 'Status: service enabled, pool authorized, and miner hashing.'

function Write-WatchLog {
    param([string]$Message)
    Add-Content -LiteralPath $logPath -Encoding UTF8 -Value "$(Get-Date -Format o) $Message"
}

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $lines = @(& $File @Arguments 2>&1 | ForEach-Object { $_.ToString() })
    [pscustomobject]@{ Code = $LASTEXITCODE; Lines = $lines }
}

function Write-Report {
    param([string]$Target, [string]$Status, [string[]]$Details)
    $temporary = "$resultPath.$PID.tmp"
    $safeDetails = $Details -replace '(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@', '$1[redacted]@'
    $body = @('# LotteryPi Raspberry Pi 5 results', '', $Status, '',
        "Host ``$Target``", $revisionLine, "Updated $(Get-Date -Format o)", '',
        '```text') + $safeDetails + @('```', '')
    [IO.File]::WriteAllLines($temporary, $body)
    if ([IO.File]::Exists($resultPath)) {
        [IO.File]::Replace($temporary, $resultPath, [NullString]::Value)
    } else {
        [IO.File]::Move($temporary, $resultPath)
    }
}

if ((Test-Path -LiteralPath $resultPath) -and !$Once) {
    $previous = Get-Content -LiteralPath $resultPath -TotalCount 6
    if ($previous -contains $revisionLine -and $previous -contains $successLine) {
        Write-WatchLog "Revision $Revision already verified."
        exit 0
    }
}
if (!(Test-Path -LiteralPath $IdentityFile -PathType Leaf)) {
    Write-WatchLog 'SSH identity file is missing.'
    throw 'SSH identity file is missing.'
}

$ssh = (Get-Command ssh.exe).Source
$scp = (Get-Command scp.exe).Source
$git = (Get-Command git.exe).Source
$sshOptions = @('-i', $IdentityFile, '-o', "User=$SshUser", '-o', 'BatchMode=yes',
    '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=accept-new',
    '-o', 'ConnectTimeout=6', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3')
$probeCommand = @'
test -r /proc/device-tree/model && tr -d '\000' < /proc/device-tree/model && printf '\n' && uname -m
'@
$healthCommand = 'systemctl is-enabled lottery-miner-pi5.service && ' +
    'systemctl is-active lottery-miner-pi5.service && ' +
    'python3 "$HOME/lottery-miner-pi5/tools/wait_mining.py"'

Write-WatchLog "Watching for Raspberry Pi 5 with revision $Revision at $PollSeconds-second intervals."
$archivePath = Join-Path ([IO.Path]::GetTempPath()) "lotterypi5-$PID.tar"
$archive = Invoke-Native $git @('-C', $RepoRoot, 'archive', '--format=tar', "--output=$archivePath", $Revision, 'rpi5-8gb')
if ($archive.Code -ne 0) { throw 'Git could not archive the pinned Pi 5 revision.' }

$installedTarget = $null
$deploymentOutput = @()
try {
    do {
        $cycle = [Diagnostics.Stopwatch]::StartNew()
        $target = $null
        foreach ($candidate in $HostName) {
            $ping = Invoke-Native "$env:SystemRoot\System32\ping.exe" @('-4', '-n', '1', '-w', '800', $candidate)
            $probe = Invoke-Native $ssh ($sshOptions + @($candidate, $probeCommand))
            if ($probe.Code -eq 0 -and ($probe.Lines -match '^Raspberry Pi 5 Model B') -and $probe.Lines -contains 'aarch64') {
                $target = $candidate
                Write-WatchLog "Confirmed Pi 5 model over SSH at $target."
                break
            }
            if ($probe.Lines -match '^Raspberry Pi 5 Model B') {
                Write-WatchLog "$candidate reports a Raspberry Pi 5 without a 64-bit kernel."
            } elseif ($ping.Code -eq 0 -and $probe.Code -ne 0) {
                Write-WatchLog "$candidate answered ping. The configured account did not complete the SSH probe."
            }
        }

        if (!$target) {
            Write-WatchLog 'Waiting for a Raspberry Pi 5 with key-based SSH.'
        } else {
            try {
                if ($installedTarget -ne $target) {
                    $deploymentOutput = @()
                    $sudo = Invoke-Native $ssh ($sshOptions + @($target, 'sudo -n true'))
                    if ($sudo.Code -ne 0) { throw 'Passwordless sudo is unavailable for the configured SSH account.' }
                    $stage = Invoke-Native $ssh ($sshOptions + @($target, 'mktemp -d /tmp/lotterypi5.XXXXXXXX'))
                    $remoteDir = @($stage.Lines -cmatch '^/tmp/lotterypi5\.[A-Za-z0-9]{8}$') | Select-Object -First 1
                    if ($stage.Code -ne 0 -or !$remoteDir) { throw 'Could not create the remote staging directory.' }
                    try {
                        $upload = Invoke-Native $scp ($sshOptions + @('-q', $archivePath, "${target}:${remoteDir}/source.tar"))
                        if ($upload.Code -ne 0) { throw 'Could not upload the Pi 5 package.' }
                        $remote = "cd '$remoteDir' && tar -xf source.tar && " +
                            "cd rpi5-8gb && timeout -k 30s 30m sudo -n bash scripts/bootstrap.sh $SshUser && " +
                            'timeout -k 30s 10m sudo -n bash scripts/benchmark.sh'
                        $deployment = Invoke-Native $ssh ($sshOptions + @($target, $remote))
                        $deploymentOutput = $deployment.Lines
                        if ($deployment.Code -ne 0) { throw "Bootstrap or benchmark exited with code $($deployment.Code)." }
                        $installedTarget = $target
                    } finally {
                        $null = Invoke-Native $ssh ($sshOptions + @($target, "rm -rf -- '$remoteDir'"))
                    }
                }

                $health = Invoke-Native $ssh ($sshOptions + @($target, $healthCommand))
                $details = $deploymentOutput + @('', 'Live service check') + $health.Lines
                if ($health.Code -eq 0) {
                    Write-Report $target $successLine $details
                    Write-WatchLog "Mining verified at $target. Wrote $resultPath."
                    exit 0
                }
                Write-Report $target 'Status: bootstrap and benchmark finished. Pool hashing is pending.' $details
                Write-WatchLog "Waiting for pool authorization and active hashing at $target."
            } catch {
                Write-Report $target 'Status: setup will be retried.' ($deploymentOutput + @($_.Exception.Message))
                Write-WatchLog "Setup at $target will be retried. $($_.Exception.Message)"
            }
        }

        if (!$Once) {
            $delay = [Math]::Max(0, [int][Math]::Ceiling($PollSeconds - $cycle.Elapsed.TotalSeconds))
            Start-Sleep -Seconds $delay
        }
    } until ($Once)
    exit 1
} finally {
    [IO.File]::Delete($archivePath)
}
