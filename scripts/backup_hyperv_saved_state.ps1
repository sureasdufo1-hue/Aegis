<#
.SYNOPSIS
    Preserve the observed Saved lab VM files without changing the original VMs.
.DESCRIPTION
    Copies only the reviewed EV-HOST-004 file set to a new protected I: folder.
    Requires unchanged Saved VMs, attachment/checkpoint/NIC metadata and files.
    Verifies all source/destination hashes before accepting the copy. Never
    imports, starts, stops, mounts, repairs or rewrites VHD parent locators.
    Byte-copy integrity and copied-chain containment are separate from restore.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [Parameter(Mandatory = $true)][string]$BackupDirectory
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
$backupRoot = [IO.Path]::GetFullPath($BackupDirectory)
$runtimePrefix = [IO.Path]::GetFullPath((Join-Path $repoRoot 'runtime')).TrimEnd('\') + '\'
if (-not $outputRoot.StartsWith($runtimePrefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Output must be inside repository runtime.' }
if ($backupRoot -notmatch '^I:\\SOC-Lab-Recovery\\backup-[0-9]{8}T[0-9]{6}-[a-f0-9]{8}$') { throw 'Backup must use a fresh named directory under I:\SOC-Lab-Recovery.' }

function Assert-NoReparsePath {
    param([string]$Path)
    $ancestor = [IO.Path]::GetFullPath($Path)
    while ($ancestor) {
        try {
            $attributes = [IO.File]::GetAttributes($ancestor)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse point is not allowed.' }
        } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }
        $parent = [IO.Directory]::GetParent($ancestor)
        $ancestor = if ($parent) { $parent.FullName } else { $null }
    }
}
Assert-NoReparsePath $outputRoot
Assert-NoReparsePath $backupRoot
if ([IO.Directory]::Exists($backupRoot) -or [IO.File]::Exists($backupRoot)) { throw 'Backup destination already exists; never overwrite a copy.' }
foreach ($name in @('started.json','inventory.json','completed.json')) {
    $path = Join-Path $outputRoot $name
    if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'Output report already exists.' }
}
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null
function Write-LocalJson {
    param([string]$Name, [object]$Value)
    $data = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 30))
    $stream = [IO.File]::Open((Join-Path $outputRoot $Name), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($data,0,$data.Length) } finally { $stream.Dispose() }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$administrator = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$report = [ordered]@{
    schema_version = 1; scope = 'saved_lab_vm_recovery_copy'; data_provenance = 'RUNTIME'
    started_at = [DateTimeOffset]::Now.ToString('o'); administrator = $administrator
    collection_status = 'BLOCKED'; source_validation_result = 'BLOCKED'
    backup_file_copy_result = 'BLOCKED'; copied_chain_containment_result = 'BLOCKED'
    copied_chain_usability_result = 'BLOCKED'; restore_result = 'BLOCKED'
    guest_boot = 'NOT VERIFIED'; readiness_gate = 'BLOCKED'
    backup_directory = $backupRoot; observations = @(); files = @(); copied_chains = @(); changes = @()
}
Write-LocalJson 'started.json' $report
if (-not $administrator) {
    $report['reason'] = 'Administrator required; no privileged query or backup write attempted.'
    $report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
    Write-LocalJson 'inventory.json' $report
    Write-LocalJson 'completed.json' @{ collection_status = 'BLOCKED'; completed_at = $report.completed_at }
    exit 2
}

function Assert-SourcePath {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^C:\\SOC-Lab\\vm\\(soc-attacker|soc-gateway|soc-victim|soc-sensor)\\') { throw 'Source is outside approved VM roots.' }
    if ([IO.Path]::GetExtension($full) -notin @('.vmcx','.vmrs','.vmgs','.vhd','.vhdx','.avhdx')) { throw 'Source extension is not in the preservation set.' }
    Assert-NoReparsePath $full
    return $full
}
function Get-FileDigest {
    param([string]$Path)
    $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $digest = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($digest.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $digest.Dispose(); $stream.Dispose() }
}
function Copy-ExactFile {
    param([string]$Source,[string]$Destination,[long]$ExpectedLength)
    $inputStream = [IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        $outputStream = [IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $buffer = [byte[]]::new(1048576)
            $remaining = $ExpectedLength
            while ($remaining -gt 0) {
                $read = $inputStream.Read($buffer,0,[int][Math]::Min($remaining,$buffer.Length))
                if ($read -eq 0) { throw 'Source became shorter during copy.' }
                $outputStream.Write($buffer,0,$read)
                $remaining -= $read
            }
            if ($inputStream.ReadByte() -ne -1) { throw 'Source grew during copy.' }
            $outputStream.Flush($true)
        } finally { $outputStream.Dispose() }
    } finally { $inputStream.Dispose() }
}
function Get-LabState {
    foreach ($vmName in @('soc-attacker','soc-gateway','soc-victim','soc-sensor')) {
        $vm = Get-VM -Name $vmName
        if ($vm.Name -ne $vmName -or [string]$vm.State -ne 'Saved') { throw 'Each exact approved VM must remain Saved.' }
        $checkpoints = @(Get-VMSnapshot -VMName $vmName)
        $disks = @(Get-VMHardDiskDrive -VMName $vmName)
        $nics = @(Get-VMNetworkAdapter -VMName $vmName)
        [pscustomobject][ordered]@{
            vm = $vmName; id = [string]$vm.Id; state = [string]$vm.State
            checkpoint_ids = @($checkpoints | ForEach-Object {[string]$_.Id} | Sort-Object)
            disk_paths = @($disks | ForEach-Object {$_.Path} | Sort-Object)
            nic_fingerprint = @($nics | ForEach-Object { $_.Name + '|' + $_.MacAddress + '|' + $_.SwitchName + '|' + [string]$_.PortMirroringMode } | Sort-Object)
            automatic_checkpoints_enabled = $vm.AutomaticCheckpointsEnabled
        }
    }
}
function Get-PreservationFiles {
    $result = [Collections.Generic.List[object]]::new()
    foreach ($vmName in @('soc-attacker','soc-gateway','soc-victim','soc-sensor')) {
        $queue = [Collections.Generic.Queue[object]]::new()
        $root = 'C:\SOC-Lab\vm\' + $vmName
        Assert-NoReparsePath $root
        $queue.Enqueue(@{path=$root;depth=0})
        $count = 0
        while ($queue.Count -gt 0) {
            $dir = $queue.Dequeue()
            foreach ($entry in (Get-ChildItem -LiteralPath $dir.path -Force)) {
                $count++
                if ($count -gt 512) { throw 'Source inventory exceeds 512 entries per VM.' }
                if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Source has a reparse entry.' }
                if ($entry.PSIsContainer) {
                    if ($dir.depth -ge 5) { throw 'Source inventory exceeds depth 5.' }
                    $queue.Enqueue(@{path=$entry.FullName;depth=$dir.depth+1})
                } elseif ($entry.Extension -in @('.vmcx','.vmrs','.vmgs','.vhd','.vhdx','.avhdx')) {
                    $result.Add([pscustomobject]@{path=$entry.FullName;length=$entry.Length;last_write_ms=([DateTimeOffset]::new($entry.LastWriteTimeUtc)).ToUnixTimeMilliseconds()})
                }
            }
        }
    }
    return @($result.ToArray() | Sort-Object path)
}

$fileRows = [Collections.Generic.List[object]]::new()
$copyChains = [Collections.Generic.List[object]]::new()
try {
    $baselinePath = Join-Path $repoRoot 'evidence/EV-HOST-004/hyperv-preservation.json'
    Assert-NoReparsePath $baselinePath
    $baseline = Get-Content -LiteralPath $baselinePath -Raw | ConvertFrom-Json
    $report['baseline_sha256'] = Get-FileDigest $baselinePath
    $rawBaseline = Join-Path $repoRoot $baseline.raw_evidence.path
    if ((Get-FileDigest $rawBaseline) -ne $baseline.raw_evidence.sha256) { throw 'Baseline raw-evidence hash mismatch.' }
    $stateBefore = @(Get-LabState)
    $report.observations = @(@{id='VM-STATE-BEFORE';actual=$stateBefore;observed_at=[DateTimeOffset]::Now.ToString('o')})
    foreach ($state in $stateBefore) {
        $expected = @($baseline.vm_summary | Where-Object {$_.vm -eq $state.vm})
        if ($expected.Count -ne 1 -or $state.id -ne $expected[0].id) { throw 'VM ID differs from preservation baseline.' }
        if ($state.automatic_checkpoints_enabled -ne $expected[0].automatic_checkpoints_enabled) { throw 'Automatic checkpoint setting differs from preservation baseline.' }
        $snapshots = @($baseline.observations | Where-Object {$_.id -eq ($state.vm + '-CHECKPOINTS')})[0].actual
        $expectedIds = @($snapshots | ForEach-Object {[string]$_.Id} | Sort-Object)
        if (($expectedIds -join '|') -ne ($state.checkpoint_ids -join '|')) { throw 'Checkpoint set drifted.' }
        $diskPaths = @(@($baseline.observations | Where-Object {$_.id -eq ($state.vm+'-ATTACHED-DISKS')})[0].actual | ForEach-Object {$_.Path} | Sort-Object)
        if (($diskPaths -join '|') -ne ($state.disk_paths -join '|')) { throw 'Disk attachments drifted.' }
        $nics = @(@($baseline.observations | Where-Object {$_.id -eq ($state.vm+'-NICS')})[0].actual | ForEach-Object {$_.Name+'|'+$_.MacAddress+'|'+$_.SwitchName+'|'+[string]$_.PortMirroringMode} | Sort-Object)
        if (($nics -join ';') -ne ($state.nic_fingerprint -join ';')) { throw 'NIC metadata drifted.' }
    }
    $currentFiles = @(Get-PreservationFiles)
    $expectedFiles = @($baseline.observations | Where-Object {$_.id -like '*-PRESERVATION-FILES'} | ForEach-Object {$_.actual})
    if ($currentFiles.Count -ne $expectedFiles.Count -or $currentFiles.Count -ne 32) { throw 'Preservation file set changed; re-inventory before copying.' }
    $total = [long]0
    foreach ($file in $currentFiles) {
        $null = Assert-SourcePath $file.path
        $expected = @($expectedFiles | Where-Object {$_.FullName -eq $file.path})
        if ($expected.Count -ne 1 -or $expected[0].Length -ne $file.length) { throw 'Source path/length differs from reviewed set.' }
        $stamp = $expected[0].LastWriteTimeUtc
        $expectedMs = if ($stamp -is [DateTime]) { ([DateTimeOffset]::new($stamp.ToUniversalTime())).ToUnixTimeMilliseconds() } else { [long]([regex]::Match([string]$stamp,'/Date\((\d+)\)/').Groups[1].Value) }
        if ($file.last_write_ms -ne $expectedMs) { throw 'Source timestamp differs from preservation baseline.' }
        $total += $file.length
    }
    if ($total -gt 1073741824) { throw 'Reviewed copy exceeds the one GiB safety cap; recalculate capacity first.' }
    $reviewedPaths = @($currentFiles | ForEach-Object {$_.path})
    if ($baseline.chains.Count -ne 8) { throw 'Reviewed chain set changed.' }
    foreach ($chain in $baseline.chains) {
        foreach ($node in $chain.nodes) {
            $validatedNode = Assert-SourcePath $node.Path
            if ($reviewedPaths -notcontains $validatedNode) { throw 'A required parent/child disk is absent from the reviewed copy set.' }
        }
    }
    $driveBefore = [IO.DriveInfo]::new('I:\')
    if ($driveBefore.AvailableFreeSpace -lt ($total + 1073741824)) { throw 'Backup volume has insufficient free capacity plus one GiB copy headroom.' }
    $report['capacity_before'] = @{drive='I:';free_bytes=$driveBefore.AvailableFreeSpace;copy_bytes=$total;copy_headroom_bytes=1073741824;observed_at=[DateTimeOffset]::Now.ToString('o')}
    foreach ($file in $currentFiles) {
        $relative = $file.path.Substring('C:\SOC-Lab\vm\'.Length)
        $destination = Join-Path (Join-Path $backupRoot 'payload') $relative
        $acl = Get-Acl -LiteralPath $file.path
        $fileRows.Add([ordered]@{source=$file.path;destination=$destination;length=$file.length;last_write_ms=$file.last_write_ms;source_sha256_before=(Get-FileDigest $file.path);source_sddl=$acl.Sddl;copy_result='BLOCKED'})
    }
    $report.source_validation_result = 'PASS'
    $null = [IO.Directory]::CreateDirectory($backupRoot)
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    foreach ($sid in @($identity.User.Value,'S-1-5-18','S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    $directoryInfo = [IO.DirectoryInfo]::new($backupRoot)
    $directoryInfo.SetAccessControl($security)
    $targetAcl = Get-Acl -LiteralPath $backupRoot
    if (-not $targetAcl.AreAccessRulesProtected) { throw 'Backup folder ACL inheritance was not disabled.' }
    $report['backup_acl'] = @{protected=$true;sddl=$targetAcl.Sddl;scope='New backup folder only; current user, SYSTEM, Administrators full control'}
    $report.changes = @(@{kind='CREATE_RECOVERY_COPY_DIRECTORY';path=$backupRoot;source_vm_changes=@()})
    foreach ($file in $fileRows) {
        Assert-NoReparsePath $file.destination
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file.destination))
        Copy-ExactFile $file.source $file.destination $file.length
        $file['destination_sha256_after_copy'] = Get-FileDigest $file.destination
        if ($file.source_sha256_before -ne $file.destination_sha256_after_copy) { throw 'Copied file digest differs from original.' }
    }
    foreach ($originalChain in $baseline.chains) {
        $head = Join-Path (Join-Path $backupRoot 'payload') $originalChain.head.Substring('C:\SOC-Lab\vm\'.Length)
        $chain = [ordered]@{vm=$originalChain.vm;head=$head;origin=$originalChain.origin;containment_result='BLOCKED';usability_result='BLOCKED';nodes=@()}
        $nodes = [Collections.Generic.List[object]]::new()
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $current = $head
        $contained = $true
        try {
            foreach ($expectedNode in $originalChain.nodes) {
                $expectedCopy = Join-Path (Join-Path $backupRoot 'payload') $expectedNode.Path.Substring('C:\SOC-Lab\vm\'.Length)
                $full = [IO.Path]::GetFullPath($current)
                if ($full -ne $expectedCopy -or -not $full.StartsWith(($backupRoot+'\payload\'),[StringComparison]::OrdinalIgnoreCase) -or -not $seen.Add($full)) { $contained=$false;break }
                Assert-NoReparsePath $full
                $metadata = Get-VHD -Path $full
                $nodes.Add(($metadata | Select-Object Path,ParentPath,@{N='VhdType';E={[string]$_.VhdType}},DiskIdentifier,Size))
                if ([string]$metadata.DiskIdentifier -ne [string]$expectedNode.DiskIdentifier) { $contained=$false;break }
                $current = $metadata.ParentPath
            }
            if ($current) { $contained=$false }
            if ($contained) {
                $chain.containment_result = 'PASS'
                $chain.usability_result = if (Test-VHD -Path $head) { 'PASS' } else { 'FAIL' }
            } else { $chain.containment_result='FAIL';$chain['reason']='Copied parent resolution differs from the preserved payload chain; no parent rewriting attempted.' }
        } catch { $chain['error']=$_.Exception.Message }
        $chain.nodes = @($nodes.ToArray())
        $copyChains.Add($chain)
    }
    foreach ($file in $fileRows) {
        $file['source_sha256_after'] = Get-FileDigest $file.source
        $file['destination_sha256_final'] = Get-FileDigest $file.destination
        if ($file.source_sha256_after -ne $file.source_sha256_before -or $file.destination_sha256_final -ne $file.source_sha256_before) { throw 'Source or copied file changed during preservation.' }
        $file.copy_result='PASS'
    }
    $filesAfter = @(Get-PreservationFiles)
    if (($currentFiles | ConvertTo-Json -Compress) -ne ($filesAfter | ConvertTo-Json -Compress)) { throw 'Source file set, length or timestamp changed.' }
    $stateAfter = @(Get-LabState)
    if (($stateBefore | ConvertTo-Json -Depth 8 -Compress) -ne ($stateAfter | ConvertTo-Json -Depth 8 -Compress)) { throw 'VM metadata changed during copy.' }
    $report.observations += @{id='VM-STATE-AFTER';actual=$stateAfter;observed_at=[DateTimeOffset]::Now.ToString('o')}
    $report.backup_file_copy_result = 'PASS'
    $badContainment = @($copyChains | Where-Object {$_.containment_result -ne 'PASS'})
    $badUsability = @($copyChains | Where-Object {$_.usability_result -ne 'PASS'})
    $report.copied_chain_containment_result = if ($badContainment.Count -eq 0 -and $copyChains.Count -eq 8) { 'PASS' } else { 'BLOCKED' }
    $report.copied_chain_usability_result = if ($badUsability.Count -eq 0 -and $copyChains.Count -eq 8) { 'PASS' } else { 'BLOCKED' }
    $report.collection_status = 'PASS'
    $report['capacity_after'] = @{drive='I:';free_bytes=([IO.DriveInfo]::new('I:\')).AvailableFreeSpace;observed_at=[DateTimeOffset]::Now.ToString('o')}
    $report['consistency_method'] = 'Saved VM metadata and all source file lengths/timestamps/hash digests matched before/after. Read/write sharing allowed; this is not a filesystem snapshot or restore/boot test.'
} catch {
    $report['error'] = @{type=$_.Exception.GetType().FullName;message=$_.Exception.Message}
    $report.collection_status = 'BLOCKED'
    $report['partial_copy_policy'] = 'Retain any partial target without overwrite/deletion. Do not use it for recovery unless final verification succeeds.'
}
$report.files = @($fileRows.ToArray())
$report.copied_chains = @($copyChains.ToArray())
$report['completed_at'] = [DateTimeOffset]::Now.ToString('o')
$report['limits'] = 'Source VM/network/disk configuration unchanged. Same physical disk copy is not independent disaster recovery. Import, Saved-state restore, guest boot and filesystem correctness remain untested.'
Write-LocalJson 'inventory.json' $report
if ([IO.Directory]::Exists($backupRoot)) {
    $manifest = Join-Path $backupRoot 'recovery-manifest.json'
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 30))
    $stream = [IO.File]::Open($manifest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
}
Write-LocalJson 'completed.json' @{completed_at=$report.completed_at;collection_status=$report.collection_status;backup_file_copy_result=$report.backup_file_copy_result;copied_chain_containment_result=$report.copied_chain_containment_result;copied_chain_usability_result=$report.copied_chain_usability_result;restore_result='BLOCKED';readiness_gate='BLOCKED';file_count=$report.files.Count;backup_directory=$backupRoot}
if ($report.backup_file_copy_result -eq 'PASS') {exit 0} else {exit 2}
