<#
.SYNOPSIS
    Read-only inspection of the approved Hyper-V mirror configuration.
.DESCRIPTION
    Adapter metadata cannot prove guest L3 state or tcpdump packet visibility.
    ConfigurationResult reports only the host-side configuration. OverallResult
    remains BLOCKED until independent guest and packet evidence is supplied.
#>

[CmdletBinding()]
param()

$result = [ordered]@{
    Timestamp = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    Scope = 'hyperv_mirror_configuration_only'
    VictimAdapter = $null
    SensorMonitorAdapter = $null
    SensorMgmtAdapter = $null
    PortMirroringValid = $null
    SwitchIsolationMatch = $null
    ManagementAdapterValid = $null
    SensorNoIPCompliant = $null
    SensorNoIPVerification = 'NOT VERIFIED'
    PacketVisibility = 'NOT VERIFIED'
    ConfigurationResult = 'BLOCKED'
    OverallResult = 'BLOCKED'
    Notes = @('Guest monitor L3 state and same-flow tcpdump evidence are required separately.')
}

if (-not (Get-Command Get-VMNetworkAdapter -ErrorAction SilentlyContinue)) {
    $result.Notes += 'Hyper-V adapter query cmdlet is unavailable; configuration NOT VERIFIED.'
    return $result
}

try {
    $victimAdapters = @(Get-VMNetworkAdapter -VMName 'soc-victim' -ErrorAction Stop)
    $sensorAdapters = @(Get-VMNetworkAdapter -VMName 'soc-sensor' -ErrorAction Stop)
} catch {
    $result.Notes += "Host adapter query failed: $($_.Exception.Message)"
    return $result
}

$victimNICs = @($victimAdapters | Where-Object { $_.Name -eq 'nic-victim' })
$monitorNICs = @($sensorAdapters | Where-Object { $_.Name -eq 'nic-monitor' })
$managementNICs = @($sensorAdapters | Where-Object { $_.Name -eq 'nic-mgmt' })
if ($victimNICs.Count -ne 1 -or $monitorNICs.Count -ne 1 -or $managementNICs.Count -ne 1) {
    $result.ConfigurationResult = 'FAIL'
    $result.Notes += 'Each required exact adapter name must occur once; no switch-based fallback is allowed.'
    return $result
}

$victim = $victimNICs[0]
$monitor = $monitorNICs[0]
$management = $managementNICs[0]
foreach ($entry in @(
    @{ Key = 'VictimAdapter'; Adapter = $victim; VM = 'soc-victim' },
    @{ Key = 'SensorMonitorAdapter'; Adapter = $monitor; VM = 'soc-sensor' },
    @{ Key = 'SensorMgmtAdapter'; Adapter = $management; VM = 'soc-sensor' }
)) {
    $adapter = $entry.Adapter
    $result[$entry.Key] = [ordered]@{
        VMName = $entry.VM
        NICName = $adapter.Name
        SwitchName = $adapter.SwitchName
        PortMirroringMode = [string]$adapter.PortMirroringMode
        MacAddress = $adapter.MacAddress
    }
}

$result.SwitchIsolationMatch = ($victim.SwitchName -eq 'soc-vsw-victim' -and $monitor.SwitchName -eq 'soc-vsw-victim')
$result.PortMirroringValid = ([string]$victim.PortMirroringMode -eq 'Source' -and [string]$monitor.PortMirroringMode -eq 'Destination')
$result.ManagementAdapterValid = ($management.SwitchName -eq 'soc-vsw-mgmt' -and [string]$management.PortMirroringMode -eq 'None')
if ($result.SwitchIsolationMatch -and $result.PortMirroringValid -and $result.ManagementAdapterValid) {
    $result.ConfigurationResult = 'PASS'
    $result.Notes += 'Host mirror metadata matches the approved names, modes and switches. This is not GATE-MIRROR-01 or GATE-NET-01 PASS.'
} else {
    $result.ConfigurationResult = 'FAIL'
    $result.Notes += 'Observed adapter configuration does not match the approved baseline.'
}
# Never infer NO L3 from Hyper-V IPAddresses (guest integration cache) or from
# correct mirror settings. No guest command or packet observation ran here.
return $result
