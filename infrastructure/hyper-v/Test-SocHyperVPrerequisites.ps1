<#
.SYNOPSIS
    Read-only host metadata inspection; never a provisioning or runtime gate PASS.
.DESCRIPTION
    Separates query collection and limited configuration checks from readiness.
    Resources, ISO existence, and existing VM/switch lists are observations only.
    No selected session budget, guest OS, packet visibility, or IDS/SIEM is tested.
#>
[CmdletBinding()]
param(
    [string]$VmRootPath = 'C:\SOC-Lab\vm',
    [string]$IsoRootPath = 'C:\SOC-Lab\iso',
    [string]$UbuntuIsoName = 'ubuntu-22.04.5-live-server-amd64.iso',
    [string]$KaliIsoName = 'kali-linux-2026.2-installer-amd64.iso'
)
$ErrorActionPreference = 'Stop'
$observations = [Collections.Generic.List[object]]::new()
$checks = [Collections.Generic.List[object]]::new()
$report = [ordered]@{
    SchemaVersion = 2; Timestamp = [DateTimeOffset]::Now.ToString('o')
    Scope = 'Read-only host metadata and limited configuration only'
    DataProvenance = 'RUNTIME'; HostName = $env:COMPUTERNAME
    OSName = $null; OSVersion = $null; IsAdmin = $null
    HyperVService = $null; HyperVServiceState = $null; HyperVFeatureState = $null
    TotalCores = $null; LogicalProcessors = $null
    TotalRAM_GB = $null; FreeRAM_GB = $null; MemoryUnit = 'GiB (legacy *_GB names)'
    TargetDriveFree_GB = $null; TargetDriveFreeBytes = $null; TargetDrivePath = $VmRootPath
    UbuntuIsoExists = $null; KaliIsoExists = $null
    SubnetConflicts = @(); LabRouteCandidates = @(); LabHostAddresses = @()
    ExistingVMSwitches = @(); ExistingSOCVMs = @()
    Observations = @(); ConfigurationChecks = @()
    CollectionResult = 'BLOCKED'; ConfigurationResult = 'BLOCKED'
    ResourceObservationResult = 'BLOCKED'; NetworkObservationResult = 'BLOCKED'
    ExistingInventoryResult = 'BLOCKED'; ResourceBudgetResult = 'BLOCKED'
    NetworkReadiness = 'BLOCKED'; ProvisioningResult = 'BLOCKED'
    GuestOSInstallation = 'NOT VERIFIED'; GuestBoot = 'NOT VERIFIED'
    SensorNoL3 = 'NOT VERIFIED'; PacketVisibility = 'NOT VERIFIED'
    OverallResult = 'BLOCKED'; PassAssessment = $false; BlockerReasons = @()
    ConfigurationScope = 'Observed Windows host, Hyper-V feature, vmms state and incompatible host lab IP claims; not topology/routing/firewall verification'
    RouteCoverage = 'Narrow 10.77.10/20/30 prefix candidates only; broader overlapping prefixes and effective routing are NOT VERIFIED'
    ResourceBudgetReference = 'docs/04-deployment/BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md; no proposed thresholds applied by this inspector'
    ApprovedVersions = @{Suricata='8.0.6';Snort='3.12.2.0';libDAQ='3.0.27';Wazuh='4.14.7';ATTACK='19.2'}
    InstalledVersions = 'NOT VERIFIED'
    Notes = @(
        'Query PASS is retrieval success, not host readiness or permission to change configuration.',
        'Resource values are snapshots. No arbitrary RAM/disk minimum or full virtual-disk allocation requirement is enforced.',
        'ISO existence does not prove image identity, guest installation, attached media or boot readiness. Missing ISO does not disprove an existing guest OS.',
        'Existing VM/switch lists are inventory only; absence is not proof of provider failure or a request to provision.',
        'No known incompatible host IP in the selected subset is not an exhaustive no-conflict or packet-visibility verdict.'
    )
}
function Read-Observation {
    param([string]$Id, [string]$Command, [scriptblock]$Query)
    $row = [ordered]@{Id=$Id;Command=$Command;ObservedAt=[DateTimeOffset]::Now.ToString('o');Result='BLOCKED';Actual=@();Error=$null}
    try { $row.Actual=@(& $Query); $row.Result='PASS' }
    catch { $row.Error=@{Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message} }
    $observations.Add($row)
    return $row
}
function Merge-QueryResults {
    param([object[]]$Rows)
    if (@($Rows | Where-Object {$_.Result -ne 'PASS'}).Count -gt 0) { return 'BLOCKED' }
    return 'PASS'
}
$admin = Read-Observation 'ADMIN-TOKEN' 'Current Windows process token only; no elevation request' {
    ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if ($admin.Result -eq 'PASS' -and $admin.Actual.Count -eq 1) { $report.IsAdmin=$admin.Actual[0] }
$os = Read-Observation 'HOST-OS' 'Get-CimInstance Win32_OperatingSystem caption/version' {
    $rows=@(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop)
    if ($rows.Count -ne 1 -or -not $rows[0].Caption -or -not $rows[0].Version) { throw 'OS metadata was not returned completely.' }
    $rows[0] | Select-Object Caption,Version
}
if ($os.Result -eq 'PASS') {
    $report.OSName=$os.Actual[0].Caption; $report.OSVersion=$os.Actual[0].Version
    $checks.Add(@{Id='WINDOWS-HOST';Result=$(if($report.OSName -match 'Windows'){'PASS'}else{'FAIL'});Actual=$report.OSName})
}
$cpu = Read-Observation 'HOST-CPU' 'Get-CimInstance Win32_Processor core metadata; no capacity threshold' {
    $rows=@(Get-CimInstance Win32_Processor -ErrorAction Stop)
    if ($rows.Count -eq 0) { throw 'Processor metadata was not returned.' }
    foreach ($row in $rows) {
        if ($null -eq $row.NumberOfCores -or $null -eq $row.NumberOfLogicalProcessors -or [long]$row.NumberOfCores -le 0 -or [long]$row.NumberOfLogicalProcessors -le 0) { throw 'Processor metadata is missing or invalid.' }
    }
    [pscustomobject]@{Cores=($rows|Measure-Object NumberOfCores -Sum).Sum;LogicalProcessors=($rows|Measure-Object NumberOfLogicalProcessors -Sum).Sum}
}
if ($cpu.Result -eq 'PASS') { $report.TotalCores=$cpu.Actual[0].Cores; $report.LogicalProcessors=$cpu.Actual[0].LogicalProcessors }
$memory = Read-Observation 'HOST-MEMORY' 'Get-CimInstance Win32_OperatingSystem RAM in KiB; snapshot only' {
    $rows=@(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $null -eq $rows[0].TotalVisibleMemorySize -or $null -eq $rows[0].FreePhysicalMemory) { throw 'RAM metadata was not returned completely.' }
    if ([long]$rows[0].TotalVisibleMemorySize -le 0 -or [long]$rows[0].FreePhysicalMemory -lt 0 -or [long]$rows[0].FreePhysicalMemory -gt [long]$rows[0].TotalVisibleMemorySize) { throw 'RAM metadata is invalid.' }
    $rows[0] | Select-Object TotalVisibleMemorySize,FreePhysicalMemory
}
if ($memory.Result -eq 'PASS') {
    $report.TotalRAM_GB=[Math]::Round(([double]$memory.Actual[0].TotalVisibleMemorySize/1MB),4)
    $report.FreeRAM_GB=[Math]::Round(([double]$memory.Actual[0].FreePhysicalMemory/1MB),4)
}
$service = Read-Observation 'HYPERV-SERVICE' 'Get-Service vmms; command failure is not invented NotFound state' {
    $rows=@(Get-Service -Name vmms -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $rows[0].Name -ne 'vmms' -or -not $rows[0].Status) { throw 'Exact vmms state was not returned.' }
    $rows[0] | Select-Object Name,@{N='Status';E={[string]$_.Status}}
}
if ($service.Result -eq 'PASS') {
    $report.HyperVService='Installed'; $report.HyperVServiceState=$service.Actual[0].Status
    $checks.Add(@{Id='VMMS-RUNNING';Result=$(if($report.HyperVServiceState -eq 'Running'){'PASS'}else{'FAIL'});Actual=$report.HyperVServiceState})
}
$feature = Read-Observation 'HYPERV-FEATURE' 'Get-WindowsOptionalFeature Microsoft-Hyper-V-All; observed state only' {
    $rows=@(Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $rows[0].FeatureName -ne 'Microsoft-Hyper-V-All' -or [string]::IsNullOrWhiteSpace([string]$rows[0].State)) { throw 'Exact Hyper-V feature state was not returned.' }
    $rows[0] | Select-Object FeatureName,@{N='State';E={[string]$_.State}}
}
if ($feature.Result -eq 'PASS') {
    $report.HyperVFeatureState=$feature.Actual[0].State
    $featureResult=if($report.HyperVFeatureState -eq 'Enabled'){'PASS'}elseif($report.HyperVFeatureState -in @('Disabled','DisabledWithPayloadRemoved')){'FAIL'}else{'BLOCKED'}
    $checks.Add(@{Id='HYPERV-ENABLED';Result=$featureResult;Actual=$report.HyperVFeatureState})
}
$disk = Read-Observation 'TARGET-DRIVE' 'Get-PSDrive free bytes for selected local drive; no hardcoded readiness minimum' {
    $qualifier=Split-Path -Qualifier $VmRootPath -ErrorAction Stop
    if ($qualifier -notmatch '^[A-Za-z]:$') { throw 'Selected path must identify a local drive letter for this metadata query.' }
    $rows=@(Get-PSDrive -Name $qualifier.TrimEnd(':') -PSProvider FileSystem -ErrorAction Stop)
    if ($rows.Count -ne 1 -or $null -eq $rows[0].Free -or [long]$rows[0].Free -lt 0) { throw 'Target-drive free-space metadata was not returned completely.' }
    [pscustomobject]@{Drive=$qualifier;FreeBytes=[long]$rows[0].Free}
}
if ($disk.Result -eq 'PASS') { $report.TargetDriveFreeBytes=$disk.Actual[0].FreeBytes; $report.TargetDriveFree_GB=[Math]::Round(($report.TargetDriveFreeBytes/1GB),4) }
$ubuntu = Read-Observation 'UBUNTU-ISO-EXISTS' 'Test-Path of named ISO file only; not guest OS/boot validation' {
    Test-Path -LiteralPath (Join-Path $IsoRootPath $UbuntuIsoName) -PathType Leaf -ErrorAction Stop
}
$kali = Read-Observation 'KALI-ISO-EXISTS' 'Test-Path of named ISO file only; not guest OS/boot validation' {
    Test-Path -LiteralPath (Join-Path $IsoRootPath $KaliIsoName) -PathType Leaf -ErrorAction Stop
}
if ($ubuntu.Result -eq 'PASS' -and $ubuntu.Actual.Count -eq 1) { $report.UbuntuIsoExists=[bool]$ubuntu.Actual[0] }
if ($kali.Result -eq 'PASS' -and $kali.Actual.Count -eq 1) { $report.KaliIsoExists=[bool]$kali.Actual[0] }
$addresses = Read-Observation 'LAB-HOST-IPV4' 'Get-NetIPAddress selected lab prefixes only; no guest L3 inference' {
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object {$_.IPAddress -match '^10\.77\.(10|20|30)\.'} |
        Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength
}
$routes = Read-Observation 'LAB-ROUTE-CANDIDATES' 'Get-NetRoute narrow lab prefix candidates; not exhaustive overlap/effective-route validation' {
    Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object {$_.DestinationPrefix -match '^10\.77\.(10|20|30)\.'} |
        Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop
}
if ($addresses.Result -eq 'PASS') {
    $report.LabHostAddresses=@($addresses.Actual)
    $conflicts=@($addresses.Actual | Where-Object {$_.IPAddress -ne '10.77.10.10' -or $_.PrefixLength -ne 24})
    $report.SubnetConflicts=@($conflicts | ForEach-Object {'Unexpected host lab IPv4 claim: '+$_.IPAddress+'/'+$_.PrefixLength+' on '+$_.InterfaceAlias})
    $checks.Add(@{Id='OBSERVED-HOST-LAB-ADDRESSES';Result=$(if($conflicts.Count -gt 0){'FAIL'}else{'PASS'});Scope='Selected host IP values only; no assertion of management binding, no conflict, routing, firewall or packet visibility'})
}
if ($routes.Result -eq 'PASS') { $report.LabRouteCandidates=@($routes.Actual) }
$expectedSwitches=@('soc-vsw-mgmt','soc-vsw-attack','soc-vsw-victim')
$switches = Read-Observation 'EXISTING-SOC-SWITCHES' 'Get-VMSwitch and select exact approved names; list only' {
    Get-VMSwitch -ErrorAction Stop | Where-Object {$_.Name -in $expectedSwitches} | Select-Object Name,@{N='SwitchType';E={[string]$_.SwitchType}}
}
$expectedVMs=@('soc-attacker','soc-gateway','soc-victim','soc-sensor')
$vms = Read-Observation 'EXISTING-SOC-VMS' 'Get-VM and select exact approved names; list only, no provisioning/guest state claim' {
    Get-VM -ErrorAction Stop | Where-Object {$_.Name -in $expectedVMs} | Select-Object Name,Id,@{N='State';E={[string]$_.State}},Generation
}
if ($switches.Result -eq 'PASS') { $report.ExistingVMSwitches=@($switches.Actual | ForEach-Object {$_.Name}) }
if ($vms.Result -eq 'PASS') { $report.ExistingSOCVMs=@($vms.Actual | ForEach-Object {$_.Name}) }
$report.Observations=@($observations.ToArray())
$report.ConfigurationChecks=@($checks.ToArray())
$report.CollectionResult=Merge-QueryResults $report.Observations
$report.ResourceObservationResult=Merge-QueryResults @($cpu,$memory,$disk)
$report.NetworkObservationResult=Merge-QueryResults @($addresses,$routes)
$report.ExistingInventoryResult=Merge-QueryResults @($switches,$vms)
if (@($checks | Where-Object {$_.Result -eq 'FAIL'}).Count -gt 0) { $report.ConfigurationResult='FAIL' }
elseif ($report.CollectionResult -ne 'PASS' -or @($checks | Where-Object {$_.Result -eq 'BLOCKED'}).Count -gt 0) { $report.ConfigurationResult='BLOCKED' }
else { $report.ConfigurationResult='PASS' }
$report.BlockerReasons=@($observations | Where-Object {$_.Result -ne 'PASS'} | ForEach-Object {$_.Id+': query unavailable/incomplete; see Error'})
$report.BlockerReasons+=@($checks | Where-Object {$_.Result -ne 'PASS'} | ForEach-Object {$_.Id+': '+$_.Result})
$report.BlockerReasons+=@(
    'No selected and approved bounded-session/operating resource budget is evaluated.',
    'Guest OS/boot, topology/routing/firewall, monitor NO L3 and same-flow tcpdump are not verified.',
    'Host/provisioning readiness cannot be inferred from metadata collection or ISO existence.'
)
# Compatibility field must never promote partial host metadata to readiness.
$report.PassAssessment=$false
$report.OverallResult='BLOCKED'
return $report
