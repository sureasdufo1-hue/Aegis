<#
.SYNOPSIS
    Phase 7: Hyper-V Port Mirroring Configuration for SOC Sensor
.DESCRIPTION
    Configures packet mirroring from soc-victim (Source) to soc-sensor nic-monitor (Destination).
    Manual Phase 7 entry point, after Phase 4 connectivity, Phase 5 routing and
    Phase 6 default-deny firewall validation have objective runtime evidence.
    This script does not collect or certify those prerequisites. Do not run it
    before their manual validation. No flag in this script can declare them PASS.
    Host configuration is separate from guest monitor NO L3 and same-flow tcpdump
    evidence; configuration success cannot certify GATE-MIRROR-01 or GATE-NET-01.
.NOTES
    Review and preserve -WhatIf Before adapter metadata with Phase 4-6 evidence
    before applying a change. Rollback restores only these two exact adapter
    mirroring modes to their recorded values; it must not alter switch bindings
    or nic-mgmt. -WhatIf queries preconditions without changing any adapter.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param()

$result = [ordered]@{
    Scope = 'manual_phase7_host_mirror_configuration_only'
    PreflightResult = 'BLOCKED'
    ConfigurationResult = 'BLOCKED'
    OverallResult = 'BLOCKED'
    PrerequisiteVerification = 'NOT VERIFIED'
    SensorNoIPVerification = 'NOT VERIFIED'
    PacketVisibility = 'NOT VERIFIED'
    Before = @()
    After = @()
    Notes = @('Manual prerequisite: retain objective Phase 4 connectivity, Phase 5 routing and Phase 6 default-deny firewall evidence before Phase 7. This script does not verify those gates.')
}

# Missing provider metadata is unknown; a present null SwitchName separately
# represents an observed disconnected adapter and is rejected as FAIL below.
function Test-MirrorAdapterMetadata {
    param([object[]]$Adapters)
    foreach ($adapter in $Adapters) {
        if ($null -eq $adapter -or
            [string]::IsNullOrWhiteSpace([string]$adapter.Name) -or
            $null -eq $adapter.PSObject.Properties['SwitchName'] -or
            [string]::IsNullOrWhiteSpace([string]$adapter.PortMirroringMode)) {
            return $false
        }
    }
    return $true
}

try {
    $victimAdapters = @(Get-VMNetworkAdapter -VMName 'soc-victim' -ErrorAction Stop)
    $sensorAdapters = @(Get-VMNetworkAdapter -VMName 'soc-sensor' -ErrorAction Stop)
    $victimSwitch = @(Get-VMSwitch -Name 'soc-vsw-victim' -ErrorAction Stop)
    $managementSwitch = @(Get-VMSwitch -Name 'soc-vsw-mgmt' -ErrorAction Stop)
} catch {
    $result.Notes += "Preflight query failed; no changes attempted: $($_.Exception.Message)"
    return $result
}

if (-not (Test-MirrorAdapterMetadata (@($victimAdapters) + @($sensorAdapters)))) {
    $result.Notes += 'Required adapter metadata is unavailable; no changes attempted.'
    return $result
}
foreach ($mirrorSwitchInfo in (@($victimSwitch) + @($managementSwitch))) {
    if ($null -eq $mirrorSwitchInfo -or [string]::IsNullOrWhiteSpace([string]$mirrorSwitchInfo.Name) -or
        [string]::IsNullOrWhiteSpace([string]$mirrorSwitchInfo.SwitchType)) {
        $result.Notes += 'Required switch metadata is unavailable; no changes attempted.'
        return $result
    }
}

$victimNICs = @($victimAdapters | Where-Object { $_.Name -eq 'nic-victim' })
$monitorNICs = @($sensorAdapters | Where-Object { $_.Name -eq 'nic-monitor' })
$managementNICs = @($sensorAdapters | Where-Object { $_.Name -eq 'nic-mgmt' })
$result.Before = @(@($victimAdapters) + @($sensorAdapters) | Select-Object VMName, Name, SwitchName, PortMirroringMode)
if ($victimAdapters.Count -ne 1 -or $sensorAdapters.Count -ne 2 -or
    $victimNICs.Count -ne 1 -or $monitorNICs.Count -ne 1 -or $managementNICs.Count -ne 1) {
    $result.PreflightResult = 'FAIL'
    $result.ConfigurationResult = 'FAIL'
    $result.Notes += 'Required exact adapters must occur once with no unexpected adapters; no changes attempted.'
    return $result
}

$victim = $victimNICs[0]
$monitor = $monitorNICs[0]
$management = $managementNICs[0]
if ($victimSwitch.Count -ne 1 -or $victimSwitch[0].Name -ne 'soc-vsw-victim' -or
    [string]$victimSwitch[0].SwitchType -ne 'Private' -or
    $managementSwitch.Count -ne 1 -or $managementSwitch[0].Name -ne 'soc-vsw-mgmt' -or
    [string]$managementSwitch[0].SwitchType -ne 'Internal' -or
    $victim.SwitchName -ne 'soc-vsw-victim' -or $monitor.SwitchName -ne 'soc-vsw-victim' -or
    $management.SwitchName -ne 'soc-vsw-mgmt' -or [string]$management.PortMirroringMode -ne 'None' -or
    [string]$victim.PortMirroringMode -notin @('None', 'Source') -or
    [string]$monitor.PortMirroringMode -notin @('None', 'Destination')) {
    $result.PreflightResult = 'FAIL'
    $result.ConfigurationResult = 'FAIL'
    $result.Notes += 'Observed switches, bindings or mirroring modes conflict with the approved baseline; no changes attempted.'
    return $result
}
$result.PreflightResult = 'PASS'

# One decision covers both exact adapters. Management is never a mutation target.
if (-not $PSCmdlet.ShouldProcess('soc-victim/nic-victim and soc-sensor/nic-monitor', 'Configure Phase 7 mirror Source and Destination')) {
    $result.Notes += 'Preview or declined operation; configuration was not applied or verified.'
    return $result
}

try {
    Set-VMNetworkAdapter -VMName 'soc-victim' -Name 'nic-victim' -PortMirroring Source -ErrorAction Stop
    Set-VMNetworkAdapter -VMName 'soc-sensor' -Name 'nic-monitor' -PortMirroring Destination -ErrorAction Stop
    $afterVictim = @(Get-VMNetworkAdapter -VMName 'soc-victim' -ErrorAction Stop)
    $afterSensor = @(Get-VMNetworkAdapter -VMName 'soc-sensor' -ErrorAction Stop)
} catch {
    $result.Notes += "Apply or verification query failed; configuration NOT VERIFIED and may be partial. Use Before metadata for recovery: $($_.Exception.Message)"
    return $result
}

$result.After = @(@($afterVictim) + @($afterSensor) | Select-Object VMName, Name, SwitchName, PortMirroringMode)
if (-not (Test-MirrorAdapterMetadata (@($afterVictim) + @($afterSensor)))) {
    $result.Notes += 'Required post-apply adapter metadata is unavailable; configuration NOT VERIFIED. Use Before metadata for recovery.'
    return $result
}
$afterSource = @($afterVictim | Where-Object { $_.Name -eq 'nic-victim' -and $_.SwitchName -eq 'soc-vsw-victim' -and [string]$_.PortMirroringMode -eq 'Source' })
$afterMonitor = @($afterSensor | Where-Object { $_.Name -eq 'nic-monitor' -and $_.SwitchName -eq 'soc-vsw-victim' -and [string]$_.PortMirroringMode -eq 'Destination' })
$afterManagement = @($afterSensor | Where-Object { $_.Name -eq 'nic-mgmt' -and $_.SwitchName -eq 'soc-vsw-mgmt' -and [string]$_.PortMirroringMode -eq 'None' })
if ($afterVictim.Count -eq 1 -and $afterSensor.Count -eq 2 -and
    $afterSource.Count -eq 1 -and $afterMonitor.Count -eq 1 -and $afterManagement.Count -eq 1) {
    $result.ConfigurationResult = 'PASS'
    $result.Notes += 'Requeried host mirror configuration matches the baseline. Guest NO L3, same-flow tcpdump and runtime gates remain unverified.'
} else {
    $result.ConfigurationResult = 'FAIL'
    $result.Notes += 'Requeried host configuration does not match the baseline; stop and use Before metadata for recovery.'
}
return $result
