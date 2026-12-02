<#
.SYNOPSIS
    Aegis SOC One-Click Unified Live Operations Launcher.
.DESCRIPTION
    Manages all 4 live SOC pipelines as detached Windows background processes:
      1. soc_console        -> http://127.0.0.1:8878/
      2. honeypot_edl_sync  -> Azure Honeypot (20.78.202.196) -> SQLite TI -> Highpass nftables EDL
      3. highpass_prod_sre  -> Highpass Prod (20.222.125.133) SRE/Logs/Alerts -> SOC Dashboard
      4. wazuh_tunnel       -> Encrypted SSH Reverse Tunnel (10.77.10.10:1514-1515 <-> prod-highpass-01)
.EXAMPLE
    .\scripts\aegis_ops.ps1 status
    .\scripts\aegis_ops.ps1 start
    .\scripts\aegis_ops.ps1 stop
    .\scripts\aegis_ops.ps1 test-alert
#>
param(
    [Parameter(Mandatory=$true, Position=0)]
    [ValidateSet("start", "stop", "status", "restart", "test-alert")]
    [string]$Action
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$LogDir = Join-Path $Root "runtime\logs"
$PidFile = Join-Path $Root "runtime\aegis_ops_pids.json"
$StopFile = Join-Path $Root "runtime\operations-dashboard-2026-12-01\console-ops.stop"
$ConsoleConfig = Join-Path $Root "runtime\operations-dashboard-2026-12-01\console-20261201.private.json"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$Services = @(
    @{
        Name = "soc_console"
        Args = @("-u", "-X", "utf8", "scripts/run_soc_console.py", "--config", $ConsoleConfig, "--stop-file", $StopFile)
    },
    @{
        Name = "honeypot_edl_sync"
        Args = @("-u", "-X", "utf8", "scripts/pull_cloud_honeypot.py",
                 "--ssh-vps", "aegisadmin@20.78.202.196", "--ssh-port", "22222",
                 "--ssh-key", "runtime/cloud-honeypot/aegis_honeypot_rsa",
                 "--gateway-ssh", "hpadmin@20.222.125.133", "--gateway-ssh-port", "22222",
                 "--gateway-ssh-key", "runtime/highpass-prod/highpass_prod_rsa",
                 "--gateway-apply", "--poll-seconds", "30")
    },
    @{
        Name = "highpass_prod_sre"
        Args = @("-u", "-X", "utf8", "scripts/pull_highpass_prod.py",
                 "--ssh-target", "hpadmin@20.222.125.133", "--ssh-port", "22222",
                 "--ssh-key", "runtime/highpass-prod/highpass_prod_rsa",
                 "--operator-ip", "112.76.111.121", "--poll-seconds", "30")
    },
    @{
        Name = "wazuh_tunnel"
        Args = @("-u", "-X", "utf8", "scripts/run_highpass_wazuh_tunnel.py",
                 "--local-host", "10.77.10.10",
                 "--ssh-target", "hpadmin@20.222.125.133", "--ssh-port", "22222",
                 "--ssh-key", "runtime/highpass-prod/highpass_prod_rsa")
    }
)

function Load-Pids {
    if (Test-Path $PidFile) {
        try { return (Get-Content -Raw $PidFile | ConvertFrom-Json) } catch {}
    }
    return [pscustomobject]@{}
}

function Save-Pids($obj) {
    $obj | ConvertTo-Json -Depth 4 | Set-Content -Path $PidFile -Encoding utf8
}

function Stop-All {
    if (Test-Path $StopFile) { Remove-Item $StopFile -Force -ErrorAction SilentlyContinue }
    Set-Content -Path $StopFile -Value "stop" -Encoding utf8
    Start-Sleep -Seconds 1
    $pids = Load-Pids
    foreach ($svc in $Services) {
        $n = $svc.Name
        $procId = $pids.$n
        if ($procId) {
            $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($p) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                Write-Output "[STOP] $n (PID $procId)"
            }
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    Remove-Item $StopFile -Force -ErrorAction SilentlyContinue
}

function Start-All {
    if (Test-Path $StopFile) { Remove-Item $StopFile -Force -ErrorAction SilentlyContinue }
    $pids = @{}
    foreach ($svc in $Services) {
        $outLog = Join-Path $LogDir "$($svc.Name).out.log"
        $errLog = Join-Path $LogDir "$($svc.Name).err.log"
        $proc = Start-Process -FilePath "python" -ArgumentList $svc.Args -WorkingDirectory $Root `
            -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden -PassThru
        $pids[$svc.Name] = $proc.Id
        Write-Output "[START] $($svc.Name) (PID $($proc.Id))"
    }
    Save-Pids ([pscustomobject]$pids)
}

function Show-Status {
    $pids = Load-Pids
    Write-Output "=== Aegis SOC Live Pipelines ==="
    foreach ($svc in $Services) {
        $n = $svc.Name
        $procId = $pids.$n
        $alive = $false
        if ($procId) {
            $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($p) { $alive = $true }
        }
        $state = if ($alive) { "RUNNING (PID $procId)" } else { "NOT MANAGED BY LAUNCHER" }
        Write-Output ("  {0,-20} : {1}" -f $n, $state)
    }

    Write-Output ""
    Write-Output "=== Live Endpoint Probes ==="
    try {
        $c = Invoke-WebRequest -Uri "http://127.0.0.1:8878/api/console/highpass-prod" -UseBasicParsing -TimeoutSec 4
        Write-Output "  SOC Console (8878)   : UP (HTTP $($c.StatusCode))"
    } catch {
        Write-Output "  SOC Console (8878)   : DOWN"
    }
    try {
        $h = Invoke-WebRequest -Uri "https://aegis-highpass-soc.japaneast.cloudapp.azure.com/api/health" -UseBasicParsing -TimeoutSec 6
        Write-Output "  Highpass Prod HTTPS  : UP (HTTP $($h.StatusCode))"
    } catch {
        Write-Output "  Highpass Prod HTTPS  : DOWN"
    }
}

function Send-TestAlert {
    Push-Location $Root
    try {
        python -X utf8 -c "from pathlib import Path; from datetime import UTC, datetime; from analyzer.live_alerter import LiveAlert, LiveAlertDispatcher; d=LiveAlertDispatcher(config_path=Path('runtime/alert_webhooks.json'), state_path=Path('runtime/alert_state.json'), history_path=Path('runtime/live_alert_history.jsonl')); print(d.dispatch([LiveAlert(dedup_key='ops:test', severity='INFO', title='Aegis SOC Test Alert', message='Webhook test triggered via scripts/aegis_ops.ps1 test-alert', source='aegis-ops', timestamp_utc=datetime.now(UTC).isoformat())], force=True))"
    } finally {
        Pop-Location
    }
}

switch ($Action) {
    "start"      { Start-All }
    "stop"       { Stop-All }
    "restart"    { Stop-All; Start-Sleep -Seconds 1; Start-All }
    "status"     { Show-Status }
    "test-alert" { Send-TestAlert }
}
