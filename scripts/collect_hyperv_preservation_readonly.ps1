<#
.SYNOPSIS
    Read-only checkpoint, VHD-chain and preservation inventory for four lab VMs.
.DESCRIPTION
    Never starts/stops/resumes VMs or mounts/repairs/merges/deletes disks.
    Test-VHD checks chain usability, not guest filesystem or boot correctness.
    Detailed output stays in ignored runtime. No automatic elevation.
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

function Assert-NoReparsePath {
    param([string]$Path)
    $ancestor = [IO.Path]::GetFullPath($Path)
    while ($ancestor) {
        if ([IO.Directory]::Exists($ancestor) -or [IO.File]::Exists($ancestor)) {
            if (([IO.File]::GetAttributes($ancestor) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Path must not traverse a reparse point.'
            }
        }
        $parent = [IO.Directory]::GetParent($ancestor)
        $ancestor = if ($parent) { $parent.FullName } else { $null }
    }
}
Assert-NoReparsePath $outputRoot
foreach ($reportName in @('started.json', 'inventory.json', 'completed.json')) {
    $destination = Join-Path $outputRoot $reportName
    if ([IO.File]::Exists($destination) -or [IO.Directory]::Exists($destination)) {
        throw 'OutputDirectory already contains a report; choose a fresh directory.'
    }
}
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null

function Write-LocalJson {
    param([string]$Name, [object]$Value)
    $destination = Join-Path $outputRoot $Name
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 24))
    $stream = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$administrator = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$observations = [Collections.Generic.List[object]]::new()
$chains = [Collections.Generic.List[object]]::new()
$missingAttachments = [Collections.Generic.List[string]]::new()
$report = [ordered]@{
    schema_version = 1; scope = 'readonly_lab_preservation'; data_provenance = 'RUNTIME'
    started_at = [DateTimeOffset]::Now.ToString('o'); administrator = $administrator
    process_id = $PID; collection_status = 'BLOCKED'; readiness_gate = 'BLOCKED'
    observations = @(); chains = @(); changes = @(); guest_boot = 'NOT VERIFIED'
    saved_state_restore = 'NOT VERIFIED'; backup_restore = 'NOT VERIFIED'
}
Write-LocalJson 'started.json' $report
if (-not $administrator) {
    $report['reason'] = 'Administrator context is required; no privileged query was attempted.'
    $report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
    Write-LocalJson 'inventory.json' $report
    Write-LocalJson 'completed.json' @{ collection_status = 'BLOCKED'; completed_at = $report.completed_at }
    exit 2
}

function Read-Observation {
    param([string]$Id, [string]$Command, [scriptblock]$Query)
    $row = [ordered]@{ id = $Id; command = $Command; observed_at = [DateTimeOffset]::Now.ToString('o'); query_result = 'BLOCKED'; actual = @(); error = $null }
    try { $row.actual = @(& $Query); $row.query_result = 'PASS' }
    catch { $row.error = @{ type = $_.Exception.GetType().FullName; message = $_.Exception.Message } }
    $observations.Add($row)
    return $row
}

function Assert-LabPath {
    param([string]$Path, [string]$VmName)
    $full = [IO.Path]::GetFullPath($Path)
    $prefix = 'C:\SOC-Lab\vm\' + $VmName + '\'
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Discovered path is outside the observed approved VM storage root; no traversal performed.'
    }
    Assert-NoReparsePath $full
    return $full
}

function Get-LabFileManifest {
    param([string]$VmName)
    $root = 'C:\SOC-Lab\vm\' + $VmName
    Assert-NoReparsePath $root
    $queue = [Collections.Generic.Queue[object]]::new()
    $queue.Enqueue(@{ path = $root; depth = 0 })
    $visited = 0
    while ($queue.Count -gt 0) {
        $directory = $queue.Dequeue()
        foreach ($entry in (Get-ChildItem -LiteralPath $directory.path -Force)) {
            $visited++
            if ($visited -gt 512) { throw 'Bounded lab file inventory exceeded 512 entries.' }
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse entry in lab file inventory; traversal stopped.' }
            if ($entry.PSIsContainer) {
                if ($directory.depth -ge 5) { throw 'Bounded lab file inventory exceeded depth 5.' }
                $queue.Enqueue(@{ path = $entry.FullName; depth = $directory.depth + 1 })
            } elseif ($entry.Extension -in @('.vmcx', '.vmrs', '.vmgs', '.vhd', '.vhdx', '.avhdx')) {
                $entry | Select-Object FullName, Length, LastWriteTimeUtc, CreationTimeUtc
            }
        }
    }
}

$labNames = @('soc-attacker', 'soc-gateway', 'soc-victim', 'soc-sensor')
foreach ($vmName in $labNames) {
    $before = Read-Observation ($vmName + '-VM-BEFORE') 'Get-VM exact approved VM; state and configuration metadata' {
        Get-VM -Name $vmName | Select-Object Name, Id, @{N='State';E={[string]$_.State}}, Generation, Version,
            Path, ConfigurationLocation, SnapshotFileLocation, SmartPagingFilePath, CheckpointType, AutomaticCheckpointsEnabled
    }
    $snapshots = @()
    $snapshotQuery = Read-Observation ($vmName + '-CHECKPOINTS') 'Get-VMSnapshot for exact VM, all types; no checkpoint creation/deletion' {
        $script:snapshots = @(Get-VMSnapshot -VMName $vmName)
        $script:snapshots | Select-Object VMName, Name, Id, ParentSnapshotId, CreationTime,
            @{N='SnapshotType';E={[string]$_.SnapshotType}}, Path, ConfigurationLocation, SnapshotFileLocation
    }
    $heads = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    $diskQuery = Read-Observation ($vmName + '-ATTACHED-DISKS') 'Get-VMHardDiskDrive for exact VM; read-only attachment metadata' {
        Get-VMHardDiskDrive -VMName $vmName | Select-Object VMName, ControllerType, ControllerNumber, ControllerLocation, Path
    }
    if ($diskQuery.query_result -eq 'PASS') {
        foreach ($disk in $diskQuery.actual) { if ($disk.Path) { $heads[$disk.Path] = 'current_attachment' } }
        if ($heads.Count -eq 0) { $missingAttachments.Add($vmName) }
    }
    if ($snapshotQuery.query_result -eq 'PASS') {
        foreach ($snapshot in $snapshots) {
            $snapshotDisks = Read-Observation ($vmName + '-CHECKPOINT-DISKS-' + $snapshot.Id) 'Get-VMHardDiskDrive -VMSnapshot for observed checkpoint' {
                Get-VMHardDiskDrive -VMSnapshot $snapshot | Select-Object VMName, ControllerType, ControllerNumber, ControllerLocation, Path
            }
            if ($snapshotDisks.query_result -eq 'PASS') {
                foreach ($disk in $snapshotDisks.actual) { if ($disk.Path -and -not $heads.ContainsKey($disk.Path)) { $heads[$disk.Path] = 'checkpoint_attachment' } }
            }
        }
    }
    $headIndex = 0
    foreach ($head in $heads.Keys) {
        $headIndex++
        $chain = [ordered]@{ vm = $vmName; head = $head; origin = $heads[$head]; metadata_result = 'BLOCKED'; test_vhd_result = 'BLOCKED'; result = 'BLOCKED'; nodes = @() }
        $nodes = [Collections.Generic.List[object]]::new()
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $current = $head
        $depth = 0
        while ($current) {
            $depth++
            if ($depth -gt 16) { $chain['reason'] = 'Chain depth exceeds 16; no further traversal.'; break }
            $node = Read-Observation ($vmName + '-CHAIN-' + $headIndex + '-NODE-' + $depth) 'Bounded Get-VHD chain metadata; no mount or repair' {
                $validatedPath = Assert-LabPath $current $vmName
                if (-not $seen.Add($validatedPath)) { throw 'Cycle in discovered VHD parent chain.' }
                Get-VHD -Path $validatedPath | Select-Object Path, FileSize, Size, VhdFormat,
                    @{N='VhdType';E={[string]$_.VhdType}}, ParentPath, DiskIdentifier, LogicalSectorSize, PhysicalSectorSize, Attached
            }
            if ($node.query_result -ne 'PASS' -or $node.actual.Count -ne 1) { break }
            $item = $node.actual[0]
            $nodes.Add($item)
            if ($item.ParentPath) {
                if ($item.VhdType -ne 'Differencing') { $chain['reason'] = 'ParentPath present for non-differencing metadata.'; break }
                $current = $item.ParentPath
            } else {
                if ($item.VhdType -in @('Dynamic', 'Fixed')) { $chain.metadata_result = 'PASS' }
                else { $chain['reason'] = 'Chain did not end at a recognized parentless base disk.' }
                $current = $null
            }
        }
        $chain.nodes = @($nodes.ToArray())
        if ($chain.metadata_result -eq 'PASS') {
            $test = Read-Observation ($vmName + '-CHAIN-' + $headIndex + '-TEST-VHD') 'Test-VHD chain usability Boolean only; not guest filesystem or boot test' {
                Test-VHD -Path (Assert-LabPath $head $vmName)
            }
            if ($test.query_result -eq 'PASS' -and $test.actual.Count -eq 1 -and $test.actual[0] -is [bool]) {
                $chain.test_vhd_result = if ($test.actual[0]) { 'PASS' } else { 'FAIL' }
                $chain.result = $chain.test_vhd_result
            }
        }
        $chains.Add($chain)
    }
    $null = Read-Observation ($vmName + '-PRESERVATION-FILES') 'Bounded metadata-only file inventory, approved VM root, <=512 entries/depth5; no file content reads' { Get-LabFileManifest $vmName }
    $null = Read-Observation ($vmName + '-NICS') 'Get-VMNetworkAdapter for exact VM, no guest-L3 inference' {
        Get-VMNetworkAdapter -VMName $vmName | Select-Object VMName, Name, MacAddress, SwitchName, @{N='PortMirroringMode';E={[string]$_.PortMirroringMode}}
    }
    $null = Read-Observation ($vmName + '-VM-AFTER') 'Get-VM exact approved VM after reads; not restore/boot validation' {
        Get-VM -Name $vmName | Select-Object Name, Id, @{N='State';E={[string]$_.State}}, Generation
    }
}
$null = Read-Observation 'APPROVED-SWITCHES' 'Get-VMSwitch; publish approved names only, retain unrelated count' {
    $all = @(Get-VMSwitch)
    [pscustomobject]@{ total_count = $all.Count; approved = @($all | Where-Object {$_.Name -in @('soc-vsw-mgmt','soc-vsw-attack','soc-vsw-victim')} | Select-Object Name, @{N='SwitchType';E={[string]$_.SwitchType}}) }
}
$null = Read-Observation 'FIXED-DRIVES' 'Get-CimInstance Win32_LogicalDisk DriveType=3; latest capacity snapshot' {
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace
}
$report.observations = @($observations.ToArray())
$report.chains = @($chains.ToArray())
$report['missing_current_disk_attachments'] = @($missingAttachments.ToArray())
$badQueries = @($report.observations | Where-Object {$_.query_result -ne 'PASS'})
$badChains = @($report.chains | Where-Object {$_.result -ne 'PASS'})
if ($badQueries.Count -eq 0 -and $badChains.Count -eq 0 -and $report.chains.Count -ge 4 -and $missingAttachments.Count -eq 0) { $report.collection_status = 'PASS' }
$report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
$report['note'] = 'Collection and Test-VHD results never imply guest filesystem, saved state restore, backup restore or readiness PASS.'
Write-LocalJson 'inventory.json' $report
Write-LocalJson 'completed.json' @{ completed_at = $report.completed_at; administrator = $administrator; collection_status = $report.collection_status; query_count = $report.observations.Count; chain_count = $report.chains.Count; readiness_gate = 'BLOCKED'; changes = @() }
if ($report.collection_status -eq 'PASS') { exit 0 } else { exit 2 }
