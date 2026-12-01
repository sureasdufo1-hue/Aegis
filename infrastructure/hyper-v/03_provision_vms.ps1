<#
.SYNOPSIS
    Phase 3 provisioning with exact configuration inspection and preservation.
.DESCRIPTION
    Existing VMs are inspected, never repaired/recreated/resumed. Only absent
    approved VMs may be created after every preflight succeeds and ShouldProcess
    permits it. Preview/WhatIf returns design data without provider or file I/O.
    Configuration PASS is not guest OS, boot, mirror, packet or runtime gate PASS.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [string]$VmRootPath = 'C:\SOC-Lab\vm',
    [string]$IsoRootPath = 'C:\SOC-Lab\iso',
    [string]$UbuntuIsoName = 'ubuntu-22.04.5-live-server-amd64.iso',
    [string]$KaliIsoName = 'kali-linux-2026.2-installer-amd64.iso',
    [switch]$Preview,
    [string]$MacMapPath
)
$ErrorActionPreference='Stop'
$baseline=[ordered]@{
    'soc-gateway'=@{CPU=1; RAM=1GB; Disk=16GB; ISO='Ubuntu'; NICs=[ordered]@{'nic-mgmt'='soc-vsw-mgmt';'nic-attack'='soc-vsw-attack';'nic-victim'='soc-vsw-victim'}}
    'soc-victim'=@{CPU=2; RAM=4GB; Disk=30GB; ISO='Ubuntu'; NICs=[ordered]@{'nic-victim'='soc-vsw-victim'}}
    'soc-sensor'=@{CPU=4; RAM=8GB; Disk=80GB; ISO='Ubuntu'; NICs=[ordered]@{'nic-mgmt'='soc-vsw-mgmt';'nic-monitor'='soc-vsw-victim'}}
    'soc-attacker'=@{CPU=2; RAM=4GB; Disk=40GB; ISO='Kali'; NICs=[ordered]@{'nic-attack'='soc-vsw-attack'}}
}
$switchTypes=@{'soc-vsw-mgmt'='Internal';'soc-vsw-attack'='Private';'soc-vsw-victim'='Private'}
# Reviewed release digests are pinned trust anchors; filenames are not identity.
# No network lookup, version upgrade, download or replacement occurs here.
$approvedMedia=@{
    Ubuntu=@{Version='Ubuntu Server 22.04.5 LTS';SHA256='9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0';SourceURL='https://releases.ubuntu.com/22.04.5/SHA256SUMS'}
    Kali=@{Version='Kali Linux 2026.2 installer amd64';SHA256='6dbefacc95e3b556c19c48e8bae39b8b505e2d3a1aba0bfb7ab62b036c3d2ba3';SourceURL='https://cdimage.kali.org/kali-2026.2/SHA256SUMS'}
}
$queries=[Collections.Generic.List[object]]::new()
$changes=[Collections.Generic.List[object]]::new()
$mediaChecks=[Collections.Generic.List[object]]::new()
$report=[ordered]@{
    Timestamp=[DateTimeOffset]::Now.ToString('o'); Scope='phase3_vm_configuration_only'; DataProvenance='RUNTIME'
    ConfigurationResult='BLOCKED'; OverallResult='BLOCKED'; Pass=$false; PreflightResult='BLOCKED'
    GuestOSInstallation='NOT VERIFIED'; GuestBoot='NOT VERIFIED'; SensorNoIPVerification='NOT VERIFIED'; PacketVisibility='NOT VERIFIED'
    ExpectedVMCount=4; ExpectedNICCount=7; ExistingVMs=@(); MissingVMs=@(); Checks=@(); Queries=@(); Changes=@()
    Preview=[bool]($Preview -or $WhatIfPreference); Design=$baseline; MacMapPath=$null; MacMapResult='BLOCKED'; Error=$null
    MediaVerification=@(); MediaVerificationScope='Preflight bytes of existing images selected for NEW VM attachment only; not existing DVD, installed guest OS, boot or runtime gate verification.'
    Notes=@('Existing VM IDs, Saved state, disks and adapters are never changed by this script.',
        'Phase 3 checks exact approved VM hardware and NIC names/switch bindings; phase 7 mirror modes are not required here.',
        'No ISO existence, VM count, assigned RAM, or configuration-only PASS proves installed OS, boot, packet visibility or release readiness.',
        'Selected existing ISO bytes must match the pinned official release digest before any New-* write. Missing media remains unverified and is not attached.',
        'No default MAC export: the legacy docs CSV is never overwritten. Optional export must be a new CSV in an existing repository runtime directory.')
}
if ($report.Preview) {$report.DataProvenance='DESIGN_PREVIEW'; return $report}

function Assert-NoReparsePath {
    param([string]$Path)
    $current=[IO.Path]::GetFullPath($Path)
    while ($current) {
        if ([IO.File]::Exists($current) -or [IO.Directory]::Exists($current)) {
            if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'Reparse paths are not permitted.'}
        }
        $parent=[IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) {break}; $current=$parent
    }
}
function Read-Inventory {
    param([string]$Id,[scriptblock]$Query)
    $row=[ordered]@{Id=$Id;Result='BLOCKED';Actual=@();Error=$null}
    try {
        $row.Actual=@(& $Query)
        if (@($row.Actual | Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Name)}).Count -gt 0) {throw 'Inventory contains unnamed objects; completeness NOT VERIFIED.'}
        $row.Result='PASS'
    } catch {$row.Error=@{Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message}}
    $queries.Add($row); return $row
}
function Add-Check {
    param($List,[string]$Id,[string]$Result,$Expected,$Actual)
    $List.Add([pscustomobject]@{Id=$Id;Result=$Result;Expected=$Expected;Actual=$Actual})
}
function Inspect-Layout {
    param([switch]$AllowAbsent)
    $checks=[Collections.Generic.List[object]]::new(); $existing=[Collections.Generic.List[object]]::new(); $missing=[Collections.Generic.List[string]]::new(); $macs=[Collections.Generic.List[object]]::new()
    $vms=Read-Inventory 'VMS' {Get-VM -ErrorAction Stop}
    $switches=Read-Inventory 'SWITCHES' {Get-VMSwitch -ErrorAction Stop}
    foreach ($switchName in $switchTypes.Keys) {
        $matches=@($switches.Actual | Where-Object Name -eq $switchName)
        $status=if($switches.Result -ne 'PASS'){'BLOCKED'}elseif($matches.Count -ne 1){'FAIL'}elseif($null -eq $matches[0].SwitchType){'BLOCKED'}elseif([string]$matches[0].SwitchType -eq $switchTypes[$switchName]){'PASS'}else{'FAIL'}
        Add-Check $checks ('SWITCH:'+ $switchName) $status $switchTypes[$switchName] @($matches | Select-Object Name,SwitchType)
    }
    foreach ($name in $baseline.Keys) {
        $expected=$baseline[$name]; $matches=@($vms.Actual | Where-Object Name -eq $name)
        if ($vms.Result -ne 'PASS') {Add-Check $checks ('VM:'+ $name) 'BLOCKED' 'One approved VM' $null; continue}
        if ($matches.Count -eq 0) {
            $missing.Add($name)
            if (-not $AllowAbsent) {Add-Check $checks ('VM:'+ $name) 'FAIL' 'One approved VM' 0}
            continue
        }
        if ($matches.Count -ne 1) {Add-Check $checks ('VM:'+ $name) 'FAIL' 'One approved VM' $matches.Count; continue}
        $vm=$matches[0]; $existing.Add(($vm | Select-Object Name,Id,State,Generation,ProcessorCount,MemoryStartup))
        foreach ($pair in @(@('Generation',2),@('ProcessorCount',$expected.CPU),@('MemoryStartup',$expected.RAM))) {
            $property=$vm.PSObject.Properties[$pair[0]]
            $status=if($null -eq $property -or $null -eq $property.Value){'BLOCKED'}elseif($property.Value -eq $pair[1]){'PASS'}else{'FAIL'}
            Add-Check $checks ('VM:'+ $name+':'+$pair[0]) $status $pair[1] $(if($property){$property.Value}else{$null})
        }
        if ([string]::IsNullOrWhiteSpace([string]$vm.Id) -or [string]::IsNullOrWhiteSpace([string]$vm.State)) {Add-Check $checks ('VM:'+ $name+':IDENTITY') 'BLOCKED' 'Observed ID and state' $null}
        $nics=Read-Inventory ('NICS:'+ $name) {Get-VMNetworkAdapter -VMName $name -ErrorAction Stop}
        if ($nics.Result -ne 'PASS') {Add-Check $checks ('NICS:'+ $name) 'BLOCKED' @($expected.NICs.Keys) $null; continue}
        $namesMatch=($nics.Actual.Count -eq $expected.NICs.Count)
        foreach ($nicName in $expected.NICs.Keys) {
            $found=@($nics.Actual | Where-Object Name -eq $nicName)
            if ($found.Count -ne 1) {$namesMatch=$false; Add-Check $checks ('NIC:'+ $name+'/'+$nicName) 'FAIL' $expected.NICs[$nicName] $found.Count; continue}
            $property=$found[0].PSObject.Properties['SwitchName']
            # An explicitly null binding is observed disconnected, not missing metadata.
            $status=if($null -eq $property){'BLOCKED'}elseif($property.Value -eq $expected.NICs[$nicName]){'PASS'}else{'FAIL'}
            Add-Check $checks ('NIC:'+ $name+'/'+$nicName) $status $expected.NICs[$nicName] $(if($property){$property.Value}else{$null})
            $macs.Add([pscustomobject]@{VMName=$name;Name=$nicName;SwitchName=$found[0].SwitchName;MacAddress=$found[0].MacAddress})
        }
        Add-Check $checks ('NIC-NAMES:'+ $name) $(if($namesMatch){'PASS'}else{'FAIL'}) @($expected.NICs.Keys) @($nics.Actual | ForEach-Object {$_.Name})
    }
    $status=if(@($checks | Where-Object Result -eq 'BLOCKED').Count -gt 0){'BLOCKED'}elseif(@($checks | Where-Object Result -eq 'FAIL').Count -gt 0){'FAIL'}else{'PASS'}
    return @{Result=$status;Checks=@($checks.ToArray());Existing=@($existing.ToArray());Missing=@($missing.ToArray());MACs=@($macs.ToArray())}
}

try {
    # No provider, filesystem artifact or elevation request precedes this guard.
    $isAdmin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {throw 'Administrator context is unavailable; no provider query or write performed.'}
    if ($MacMapPath) {
        $runtime=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\runtime')).TrimEnd('\')+'\'
        $macPath=[IO.Path]::GetFullPath($MacMapPath)
        if (-not $macPath.StartsWith($runtime,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($macPath) -ne '.csv' -or $macPath.Substring(2).Contains(':')) {throw 'MAC export must be a new CSV inside repository runtime.'}
        Assert-NoReparsePath $macPath
        if ([IO.File]::Exists($macPath) -or [IO.Directory]::Exists($macPath) -or -not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($macPath))) {throw 'MAC target already exists or parent directory is unavailable; nothing overwritten.'}
        $report.MacMapPath=$macPath
    }
    $initial=Inspect-Layout -AllowAbsent
    $report.ExistingVMs=$initial.Existing; $report.MissingVMs=$initial.Missing; $report.Checks=$initial.Checks; $report.PreflightResult=$initial.Result
    if ($initial.Result -ne 'PASS') {$report.ConfigurationResult=$initial.Result; return $report}
    $report.PreflightResult='BLOCKED'
    $targets=@{}
    # Validate every future path and required command before the first write.
    foreach ($name in $initial.Missing) {
        $dir=[IO.Path]::GetFullPath((Join-Path $VmRootPath $name)); Assert-NoReparsePath $dir
        if ([IO.File]::Exists($dir) -or [IO.Directory]::Exists($dir)) {throw 'A missing VM has an existing target directory; preserve orphaned disks/configuration for review.'}
        $targets[$name]=@{Directory=$dir;Disk=(Join-Path $dir ($name+'.vhdx'))}
    }
    if ($initial.Missing.Count -gt 0) {
        foreach ($command in @('New-Item','New-VM','Set-VMProcessor','Set-VMMemory','Rename-VMNetworkAdapter','Connect-VMNetworkAdapter','Add-VMNetworkAdapter','Add-VMDvdDrive','Set-VMFirmware')) {Get-Command $command -ErrorAction Stop | Out-Null}
        $isoPaths=@{Ubuntu=$null;Kali=$null}
        foreach ($role in @($initial.Missing | ForEach-Object {$baseline[$_].ISO} | Select-Object -Unique)) {
            $anchor=$approvedMedia[$role]
            $filename=if($role -eq 'Ubuntu'){$UbuntuIsoName}else{$KaliIsoName}
            $path=[IO.Path]::GetFullPath((Join-Path $IsoRootPath $filename))
            $entry=[ordered]@{Role=$role;ApprovedVersion=$anchor.Version;Path=$path;ExpectedSHA256=$anchor.SHA256;SourceURL=$anchor.SourceURL
                SelectedForNewVMs=@($initial.Missing | Where-Object {$baseline[$_].ISO -eq $role});Exists=$null
                PresenceQueryResult='BLOCKED';HashQueryResult='BLOCKED';ActualSHA256=$null;Result='BLOCKED';SelectedForAttachment=$false;Error=$null}
            $mediaChecks.Add($entry)
            try {
                $presence=@(Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop)
                if ($presence.Count -ne 1 -or $presence[0] -isnot [bool]) {throw 'Selected media presence metadata is incomplete.'}
                $entry.Exists=$presence[0];$entry.PresenceQueryResult='PASS'
                if (-not $entry.Exists) {continue}
                Assert-NoReparsePath $path
                $digests=@(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop)
                if ($digests.Count -ne 1 -or $digests[0].Algorithm -ne 'SHA256' -or [string]$digests[0].Hash -notmatch '^[a-fA-F0-9]{64}$' -or [string]::IsNullOrWhiteSpace([string]$digests[0].Path) -or [IO.Path]::GetFullPath($digests[0].Path) -ne $path) {throw 'Selected media SHA-256/algorithm/path metadata is unavailable or incomplete.'}
                $entry.ActualSHA256=([string]$digests[0].Hash).ToLowerInvariant();$entry.HashQueryResult='PASS'
                if ($entry.ActualSHA256 -ne $anchor.SHA256) {
                    $entry.Result='FAIL';$report.PreflightResult='FAIL';$report.ConfigurationResult='FAIL'
                    $report.Error=@{Type='MediaHashMismatch';Message='Selected media bytes do not match the approved release; no new VM/directory/media attachment was created.'}
                    return $report
                }
                $entry.Result='PASS';$entry.SelectedForAttachment=$true;$isoPaths[$role]=$path
            } catch {$entry.Error=@{Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message};throw}
        }
    }
    $report.PreflightResult='PASS'
    foreach ($name in $initial.Missing) {
        $spec=$baseline[$name]; $target=$targets[$name]
        if (-not $PSCmdlet.ShouldProcess($name,'Create only this absent approved VM; preserve all existing VMs')) {continue}
        try {
            New-Item -ItemType Directory -Path $target.Directory -ErrorAction Stop | Out-Null
            New-VM -Name $name -Generation 2 -MemoryStartupBytes $spec.RAM -NewVHDPath $target.Disk -NewVHDSizeBytes $spec.Disk -Path $target.Directory -ErrorAction Stop | Out-Null
            $changes.Add([pscustomobject]@{VMName=$name;Operation='Created new VM';ExistingVM=$false})
            Set-VMProcessor -VMName $name -Count $spec.CPU -ErrorAction Stop | Out-Null
            Set-VMMemory -VMName $name -DynamicMemoryEnabled $false -ErrorAction Stop | Out-Null
            $default=@(Get-VMNetworkAdapter -VMName $name -ErrorAction Stop)
            if ($default.Count -ne 1) {throw 'New VM default NIC is ambiguous; stop without cleanup or retry.'}
            $first=$true
            foreach ($nic in $spec.NICs.Keys) {
                if ($first) {
                    $default[0] | Rename-VMNetworkAdapter -NewName $nic -ErrorAction Stop | Out-Null
                    Connect-VMNetworkAdapter -VMName $name -Name $nic -SwitchName $spec.NICs[$nic] -ErrorAction Stop | Out-Null; $first=$false
                } else {Add-VMNetworkAdapter -VMName $name -Name $nic -SwitchName $spec.NICs[$nic] -ErrorAction Stop | Out-Null}
            }
            # New-VM Gen2 has no DVD drive. This branch only touches the new VM.
            if ($isoPaths[$spec.ISO]) {Add-VMDvdDrive -VMName $name -Path $isoPaths[$spec.ISO] -ErrorAction Stop | Out-Null}
            if ($spec.ISO -eq 'Ubuntu') {Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -ErrorAction Stop | Out-Null}
            else {Set-VMFirmware -VMName $name -EnableSecureBoot Off -ErrorAction Stop | Out-Null}
        } catch {
            $changes.Add([pscustomobject]@{VMName=$name;Operation='Partial creation stopped; preserve files and inspect manually';Result='FAIL';Error=$_.Exception.Message})
            throw
        }
    }
    $final=if($initial.Missing.Count -eq 0){$initial}else{Inspect-Layout}
    $report.ConfigurationResult=$final.Result; $report.Checks=$final.Checks; $report.ExistingVMs=$final.Existing; $report.MissingVMs=$final.Missing
    if ($MacMapPath -and $final.Result -eq 'PASS') {
        if (@($final.MACs | Where-Object {$_.MacAddress -notmatch '^[0-9A-Fa-f]{12}$'}).Count -gt 0 -or $final.MACs.Count -ne 7) {throw 'Exact seven MAC observations are required before export.'}
        if ($PSCmdlet.ShouldProcess($macPath,'Create a new MAC observation CSV; never overwrite')) {
            Assert-NoReparsePath $macPath
            $bytes=[Text.UTF8Encoding]::new($false).GetBytes((($final.MACs | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine)+[Environment]::NewLine)
            $stream=[IO.File]::Open($macPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
            $report.MacMapResult='PASS'
        }
    }
} catch {
    $report.Error=@{Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message}
    $report.ConfigurationResult='BLOCKED'
} finally {
    $report.Queries=@($queries.ToArray()); $report.Changes=@($changes.ToArray());$report.MediaVerification=@($mediaChecks.ToArray())
}
return $report
