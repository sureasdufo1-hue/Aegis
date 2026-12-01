<#
.SYNOPSIS
    Collect read-only Hyper-V inventory in a user-approved administrator context.
.DESCRIPTION
    Queries configuration and attached lab disk metadata only. It never enables
    features, starts/stops VMs, mounts disks, or changes adapters/routes/services.
    Detailed output is local-only under this repository's ignored runtime folder.
    Collection success is not a readiness, mirroring, or packet visibility PASS.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$runtimeRoot = [IO.Path]::GetFullPath((Join-Path $repoRoot 'runtime'))
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
$runtimePrefix = $runtimeRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (-not $outputRoot.StartsWith($runtimePrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputDirectory must be inside this repository runtime directory.'
}
# A lexical prefix alone does not confine writes through Windows junctions.
# Reject existing reparse ancestors before creating or writing any output.
$ancestor = $outputRoot
while ($ancestor) {
    if ([IO.Directory]::Exists($ancestor) -or [IO.File]::Exists($ancestor)) {
        if (([IO.File]::GetAttributes($ancestor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'OutputDirectory must not traverse a reparse point.'
        }
    }
    $parent = [IO.Directory]::GetParent($ancestor)
    $ancestor = if ($parent) { $parent.FullName } else { $null }
}
foreach ($reportName in @('started.json', 'inventory.json', 'completed.json')) {
    if ([IO.File]::Exists((Join-Path $outputRoot $reportName)) -or
        [IO.Directory]::Exists((Join-Path $outputRoot $reportName))) {
        throw 'OutputDirectory already contains a report; choose a fresh directory.'
    }
}
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null

function Write-LocalJson {
    param([string]$Name, [object]$Value)
    $destination = Join-Path $outputRoot $Name
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 16))
    $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$administrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$observations = [Collections.Generic.List[object]]::new()
$report = [ordered]@{
    schema_version = 1
    scope = 'readonly_hyperv_inventory'
    started_at = [DateTimeOffset]::Now.ToString('o')
    administrator = $administrator
    process_id = $PID
    collection_status = 'BLOCKED'
    readiness_gate = 'BLOCKED'
    packet_visibility = 'NOT VERIFIED'
    observations = @()
    changes = @()
}
Write-LocalJson 'started.json' $report
if (-not $administrator) {
    $report['reason'] = 'Administrator context is required; no privileged query was attempted.'
    $report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
    Write-LocalJson 'inventory.json' $report
    Write-LocalJson 'completed.json' @{ completed_at = $report.completed_at; collection_status = 'BLOCKED' }
    exit 2
}

function Read-Observation {
    param([string]$Id, [string]$Command, [scriptblock]$Query)
    $row = [ordered]@{
        id = $Id; command = $Command
        observed_at = [DateTimeOffset]::Now.ToString('o')
        query_result = 'BLOCKED'; actual = @(); error = $null
    }
    try {
        $row.actual = @(& $Query)
        $row.query_result = 'PASS'
    } catch {
        $row.error = @{ type = $_.Exception.GetType().FullName; message = $_.Exception.Message }
    }
    $observations.Add($row)
    return $row
}

$null = Read-Observation 'OPTIONAL-FEATURE' 'Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All' {
    Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All |
        Select-Object FeatureName, @{N='State';E={[string]$_.State}}, RestartRequired
}
$vms = Read-Observation 'HYPERV-VMS' 'Get-VM | Select configuration metadata' {
    Get-VM | Select-Object Name, @{N='State';E={[string]$_.State}}, Generation, Path,
        ConfigurationLocation, SnapshotFileLocation, SmartPagingFilePath, MemoryAssigned, ProcessorCount
}
$null = Read-Observation 'HYPERV-HOST-PATHS' 'Get-VMHost | Select default storage paths' {
    Get-VMHost | Select-Object VirtualMachinePath, VirtualHardDiskPath
}
$null = Read-Observation 'HYPERV-SWITCHES' 'Get-VMSwitch | Select switch metadata' {
    Get-VMSwitch | Select-Object Name, Id, @{N='SwitchType';E={[string]$_.SwitchType}},
        NetAdapterInterfaceDescription, AllowManagementOS
}
$null = Read-Observation 'HYPERV-ADAPTERS' 'Get-VMNetworkAdapter -All | Select mirror metadata; cached IPs are not L3 proof' {
    Get-VMNetworkAdapter -All | Select-Object VMName, Name, SwitchName,
        @{N='PortMirroringMode';E={[string]$_.PortMirroringMode}}, MacAddress, IPAddresses
}
$labNames = @('soc-attacker', 'soc-gateway', 'soc-victim', 'soc-sensor')
$disks = Read-Observation 'LAB-DISK-ATTACHMENTS' 'Get-VMHardDiskDrive for observed approved lab VMs only' {
    if ($vms.query_result -ne 'PASS') { throw 'VM inventory was not observed.' }
    foreach ($vm in $vms.actual) {
        if ($vm.Name -in $labNames) {
            Get-VMHardDiskDrive -VMName $vm.Name |
                Select-Object VMName, ControllerType, ControllerNumber, ControllerLocation, Path, DiskNumber
        }
    }
}
$null = Read-Observation 'LAB-VHD-METADATA' 'Get-VHD for attached approved lab VHD/VHDX/AVHDX only; no mount' {
    if ($disks.query_result -ne 'PASS') { throw 'Lab disk attachments were not observed.' }
    foreach ($disk in $disks.actual) {
        if ($disk.Path -and [IO.Path]::GetExtension($disk.Path) -in @('.vhd', '.vhdx', '.avhdx')) {
            Get-VHD -Path $disk.Path | Select-Object Path, FileSize, Size,
                @{N='VhdType';E={[string]$_.VhdType}}, ParentPath, Attached, MinimumSize
        }
    }
}
$null = Read-Observation 'FIXED-DRIVES' 'Get-CimInstance Win32_LogicalDisk -Filter DriveType=3' {
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace
}
$null = Read-Observation 'LAB-HOST-ADAPTERS' 'Get-NetAdapter for VMnet10 and approved soc adapters' {
    Get-NetAdapter | Where-Object { $_.Name -like '*VMnet10*' -or $_.Name -like '*soc-vsw-*' } |
        Select-Object Name, ifIndex, Status, MacAddress, InterfaceDescription
}
$null = Read-Observation 'LAB-HOST-IPV4' 'Get-NetIPAddress for VMnet10 or 10.77 lab addresses' {
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.InterfaceAlias -like '*VMnet10*' -or $_.IPAddress -like '10.77.*' } |
        Select-Object InterfaceAlias, InterfaceIndex, IPAddress, PrefixLength
}
$null = Read-Observation 'LAB-HOST-ROUTES' 'Get-NetRoute for VMnet10 or 10.77 prefixes' {
    Get-NetRoute -AddressFamily IPv4 |
        Where-Object { $_.InterfaceAlias -like '*VMnet10*' -or $_.DestinationPrefix -like '10.77.*' } |
        Select-Object InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric
}

$report.observations = @($observations.ToArray())
$blocked = @($report.observations | Where-Object { $_.query_result -ne 'PASS' })
$report.collection_status = if ($blocked.Count -eq 0) { 'PASS' } else { 'BLOCKED' }
$report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
$report['note'] = 'Raw local-only inventory. Readiness gates require separate baseline, storage, guest L3 and packet evidence review.'
Write-LocalJson 'inventory.json' $report
Write-LocalJson 'completed.json' @{
    completed_at = $report.completed_at; administrator = $administrator
    collection_status = $report.collection_status; query_count = $report.observations.Count
    readiness_gate = 'BLOCKED'; changes = @()
}
if ($report.collection_status -eq 'PASS') { exit 0 } else { exit 2 }
