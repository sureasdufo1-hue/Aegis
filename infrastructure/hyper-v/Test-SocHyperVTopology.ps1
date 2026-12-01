<#
.SYNOPSIS
    Read-only inspection of the approved Hyper-V host configuration.
.DESCRIPTION
    Checks the three approved switches, four Gen2 VM hardware profiles, seven
    exact NIC names/bindings/mirror modes, host management address and return
    route. CPU/startup-memory expectations retain 03_provision_vms.ps1 values.
    ConfigurationResult is not a guest, firewall, packet, or completion gate.
#>
[CmdletBinding()]
param()

$checks = [Collections.Generic.List[object]]::new()
$queries = [Collections.Generic.List[object]]::new()
$nicReports = @{}
$adapterInventories = [Collections.Generic.List[object]]::new()

function Record-Check {
    param([string]$Id, [string]$Target, [string]$Result, [object]$Expected,
          [object]$Actual, [string]$Reason, [switch]$Missing)
    $checks.Add([pscustomobject]@{
        Id=$Id; Target=$Target; Result=$Result; Expected=$Expected
        Actual=$Actual; Reason=$Reason; Missing=[bool]$Missing
    })
}
function Read-Configuration {
    param([string]$Id, [string]$Command, [scriptblock]$Query, [string]$Target='inventory')
    $row = [ordered]@{Result='BLOCKED'; Actual=@(); Error=$null}
    if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
        $row.Error = @{Kind='CMDLET_UNAVAILABLE'; Command=$Command}
    } else {
        try {
            $row.Actual=@(& $Query)
            # A nameless inventory row could be the requested resource. Do not
            # filter it out and then manufacture an observed missing result.
            if ($Command -in @('Get-VMSwitch','Get-VM','Get-VMNetworkAdapter') -and
                @($row.Actual | Where-Object {@(Missing-Fields $_ @('Name')).Count -gt 0}).Count -gt 0) {
                $row.Error=@{Kind='UNVERIFIED_INVENTORY_SCHEMA'; Field='Name'}
            } else {$row.Result='PASS'}
        }
        catch {
            $row.Error = @{Kind='QUERY_ERROR'; Type=$_.Exception.GetType().FullName
                Id=$_.FullyQualifiedErrorId; Message=$_.Exception.Message}
        }
    }
    $queries.Add([pscustomobject]@{Id=$Id; Command=$Command; Result=$row.Result
        ObservedCount=$(if ($row.Result -eq 'PASS') {$row.Actual.Count} else {$null}); Error=$row.Error})
    if ($row.Result -eq 'BLOCKED') {
        Record-Check ('QUERY:'+$Id) $Target 'BLOCKED' 'Successful read-only query' $row.Error 'Configuration NOT VERIFIED; not an observed missing resource.'
    }
    return $row
}
function Missing-Fields {
    param([object]$Object, [string[]]$Names, [string[]]$Nullable=@())
    foreach ($name in $Names) {
        $property=if ($null -ne $Object) {$Object.PSObject.Properties[$name]} else {$null}
        if ($null -eq $property -or ($null -eq $property.Value -and $name -notin $Nullable) -or
            ($name -eq 'Name' -and [string]::IsNullOrWhiteSpace([string]$property.Value))) {$name}
    }
}
function Configuration-Result {
    param([object[]]$Entries)
    if ($Entries.Count -eq 0 -or @($Entries | Where-Object Result -eq 'BLOCKED').Count -gt 0) {return 'BLOCKED'}
    if (@($Entries | Where-Object Result -eq 'FAIL').Count -gt 0) {return 'FAIL'}
    return 'PASS'
}
function Known-Boolean {
    param([object[]]$Entries, [string]$Property)
    if (@($Entries | Where-Object {$null -eq $_.$Property}).Count -gt 0) {return $null}
    return (@($Entries | Where-Object {$_.$Property -ne $true}).Count -eq 0)
}

$expectedSwitches = [ordered]@{'soc-vsw-mgmt'='Internal'; 'soc-vsw-attack'='Private'; 'soc-vsw-victim'='Private'}
$expectedVMs = [ordered]@{
    'soc-gateway'=@{vCPU=1; MemoryStartupBytes=1GB; NICs=[ordered]@{
        'nic-mgmt'=@{Switch='soc-vsw-mgmt'; Mode='None'}
        'nic-attack'=@{Switch='soc-vsw-attack'; Mode='None'}
        'nic-victim'=@{Switch='soc-vsw-victim'; Mode='None'}}}
    'soc-victim'=@{vCPU=2; MemoryStartupBytes=4GB; NICs=[ordered]@{
        'nic-victim'=@{Switch='soc-vsw-victim'; Mode='Source'}}}
    'soc-sensor'=@{vCPU=4; MemoryStartupBytes=8GB; NICs=[ordered]@{
        'nic-mgmt'=@{Switch='soc-vsw-mgmt'; Mode='None'}
        'nic-monitor'=@{Switch='soc-vsw-victim'; Mode='Destination'}}}
    'soc-attacker'=@{vCPU=2; MemoryStartupBytes=4GB; NICs=[ordered]@{
        'nic-attack'=@{Switch='soc-vsw-attack'; Mode='None'}}}
}
$result = [ordered]@{
    Timestamp=(Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    Scope='approved_hyperv_host_configuration_only'
    ExpectedLabSwitchCount=3; ExpectedLabVMCount=4; ExpectedLabNICCount=7
    VirtualSwitches=@{}; HostManagementIP=@{}; HostVictimRoute=@{}; VMs=@{}; PortMirroring=@{}
    ConfigurationResult='BLOCKED'; OverallResult='BLOCKED'; Pass=$false
    SensorNoIPCompliant=$null; SensorNoIPVerification='NOT VERIFIED'; PacketVisibility='NOT VERIFIED'
    MissingComponents=@(); FailedChecks=@(); BlockedChecks=@(); Checks=@(); Queries=@()
    Notes=@('Unrelated host VMs/switches are outside the approved-name scope.',
        'No VM running state, installed guest OS, disk allocation or host capacity is required or proven here.',
        'Guest monitor L3, routing/firewall and same-flow sensor tcpdump require independent evidence.',
        'Legacy Pass remains false because this report cannot satisfy the overall gate.')
}

# Complete successful inventories distinguish absent names from denied queries.
$switches=Read-Configuration 'SWITCHES' 'Get-VMSwitch' {Get-VMSwitch -ErrorAction Stop}
foreach ($name in $expectedSwitches.Keys) {
    $entry=[ordered]@{Found=$null; SwitchType=$null; Expected=$expectedSwitches[$name]; TypeMatch=$null; Result='BLOCKED'}
    if ($switches.Result -eq 'PASS') {
        $matches=@($switches.Actual | Where-Object Name -eq $name)
        $entry.Found=($matches.Count -gt 0)
        if ($matches.Count -ne 1) {
            $entry.Result='FAIL'
            Record-Check ('SWITCH:'+$name) $name 'FAIL' $expectedSwitches[$name] $matches.Count 'Each approved switch must occur exactly once.' -Missing:($matches.Count -eq 0)
        } elseif (@(Missing-Fields $matches[0] @('SwitchType')).Count -gt 0) {
            Record-Check ('SWITCH:'+$name) $name 'BLOCKED' $expectedSwitches[$name] $null 'Switch type metadata NOT VERIFIED.'
        } else {
            $entry.SwitchType=[string]$matches[0].SwitchType
            $entry.TypeMatch=($entry.SwitchType -eq $expectedSwitches[$name])
            $entry.Result=if ($entry.TypeMatch) {'PASS'} else {'FAIL'}
            Record-Check ('SWITCH:'+$name) $name $entry.Result $expectedSwitches[$name] $entry.SwitchType 'Approved switch type comparison.'
        }
    }
    $result.VirtualSwitches[$name]=$entry
}

$mgmtAlias='vEthernet (soc-vsw-mgmt)'
$ipQuery=Read-Configuration 'HOST-IPV4' 'Get-NetIPAddress' {Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop}
$result.HostManagementIP=[ordered]@{Found=$null; Expected=@{Interface=$mgmtAlias; IPAddress='10.77.10.10'; PrefixLength=24}; Actual=@(); Result='BLOCKED'}
if ($ipQuery.Result -eq 'PASS') {
    $onInterface=@($ipQuery.Actual | Where-Object InterfaceAlias -eq $mgmtAlias)
    $related=@($ipQuery.Actual | Where-Object {$_.InterfaceAlias -eq $mgmtAlias -or $_.IPAddress -eq '10.77.10.10'})
    $result.HostManagementIP.Actual=@($related | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    $result.HostManagementIP.Found=(@($onInterface | Where-Object IPAddress -eq '10.77.10.10').Count -gt 0)
    $unknown=@($related | Where-Object {@(Missing-Fields $_ @('InterfaceAlias','InterfaceIndex','IPAddress','PrefixLength')).Count -gt 0})
    if ($unknown.Count -gt 0) {
        Record-Check 'HOST:MGMT-IP' 'host' 'BLOCKED' $result.HostManagementIP.Expected $result.HostManagementIP.Actual 'Host address metadata NOT VERIFIED.'
    } else {
        $valid=($onInterface.Count -eq 1 -and $onInterface[0].IPAddress -eq '10.77.10.10' -and $onInterface[0].PrefixLength -eq 24)
        $result.HostManagementIP.Result=if ($valid) {'PASS'} else {'FAIL'}
        Record-Check 'HOST:MGMT-IP' 'host' $result.HostManagementIP.Result $result.HostManagementIP.Expected $result.HostManagementIP.Actual 'Require the exact management interface/address/prefix, without extra IPv4 assignments.' -Missing:($onInterface.Count -eq 0)
    }
}
$routeQuery=Read-Configuration 'HOST-ROUTES' 'Get-NetRoute' {Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop}
$result.HostVictimRoute=[ordered]@{Found=$null; Expected=@{Interface=$mgmtAlias; DestinationPrefix='10.77.30.0/24'; NextHop='10.77.10.1'}; Actual=@(); Result='BLOCKED'}
if ($routeQuery.Result -eq 'PASS') {
    $routes=@($routeQuery.Actual | Where-Object DestinationPrefix -eq '10.77.30.0/24')
    $result.HostVictimRoute.Found=($routes.Count -gt 0)
    $result.HostVictimRoute.Actual=@($routes | Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop)
    $unknown=@($routes | Where-Object {@(Missing-Fields $_ @('InterfaceAlias','InterfaceIndex','DestinationPrefix','NextHop')).Count -gt 0})
    if ($unknown.Count -gt 0) {
        Record-Check 'HOST:VICTIM-ROUTE' 'host' 'BLOCKED' $result.HostVictimRoute.Expected $result.HostVictimRoute.Actual 'Host route metadata NOT VERIFIED.'
    } else {
        $valid=($routes.Count -eq 1 -and $routes[0].InterfaceAlias -eq $mgmtAlias -and $routes[0].NextHop -eq '10.77.10.1')
        $result.HostVictimRoute.Result=if ($valid) {'PASS'} else {'FAIL'}
        Record-Check 'HOST:VICTIM-ROUTE' 'host' $result.HostVictimRoute.Result $result.HostVictimRoute.Expected $result.HostVictimRoute.Actual 'Require the exact victim prefix, management interface and next hop; competing prefix routes do not pass.' -Missing:($routes.Count -eq 0)
    }
}

$vms=Read-Configuration 'VMS' 'Get-VM' {Get-VM -ErrorAction Stop}
foreach ($vmName in $expectedVMs.Keys) {
    $expected=$expectedVMs[$vmName]
    $vmEntry=[ordered]@{Found=$null; State=$null; Generation=$null; vCPU=$null; MemoryStartupBytes=$null; RAM_MB=$null
        Expected=@{Generation=2; vCPU=$expected.vCPU; MemoryStartupBytes=$expected.MemoryStartupBytes}
        NICs=@(); Adapters=@(); ConfigurationResult='BLOCKED'}
    $matches=@()
    if ($vms.Result -eq 'PASS') {$matches=@($vms.Actual | Where-Object Name -eq $vmName)}
    $available=($vms.Result -eq 'PASS' -and $matches.Count -eq 1)
    if (-not $available) {
        $unavailable=if ($vms.Result -eq 'PASS') {'FAIL'} else {'BLOCKED'}
        $vmEntry.Found=if ($vms.Result -eq 'PASS') {$matches.Count -gt 0} else {$null}
        Record-Check ('VM:'+$vmName) $vmName $unavailable 'One exact approved VM' $(if ($vms.Result -eq 'PASS') {$matches.Count} else {$null}) 'VM absent/ambiguous after successful inventory, or inventory NOT VERIFIED.' -Missing:($vms.Result -eq 'PASS' -and $matches.Count -eq 0)
        Record-Check ('NICS:'+$vmName+':AVAILABLE') $vmName $unavailable 'NIC metadata of the exact approved VM' $null 'No adapter query is inferred for an absent or unverified VM.'
        $adapterInventories.Add([pscustomobject]@{Result=$unavailable; Count=$null})
    } else {
        $vm=$matches[0]; $vmEntry.Found=$true; $vmEntry.State=[string]$vm.State
        $vmEntry.Generation=$vm.Generation; $vmEntry.vCPU=$vm.ProcessorCount; $vmEntry.MemoryStartupBytes=$vm.MemoryStartup
        if ($null -ne $vm.MemoryStartup) {$vmEntry.RAM_MB=$vm.MemoryStartup / 1MB}
        $unknown=@(Missing-Fields $vm @('Generation','ProcessorCount','MemoryStartup'))
        if ($unknown.Count -gt 0) {
            Record-Check ('VM:'+$vmName+':HARDWARE') $vmName 'BLOCKED' $vmEntry.Expected $unknown 'Required VM hardware metadata NOT VERIFIED.'
        } else {
            foreach ($property in @(@{Name='Generation';Actual=$vm.Generation;Expected=2},@{Name='vCPU';Actual=$vm.ProcessorCount;Expected=$expected.vCPU},@{Name='MemoryStartupBytes';Actual=$vm.MemoryStartup;Expected=$expected.MemoryStartupBytes})) {
                $status=if ($property.Actual -eq $property.Expected) {'PASS'} else {'FAIL'}
                Record-Check ('VM:'+$vmName+':'+$property.Name) $vmName $status $property.Expected $property.Actual 'Exact approved VM hardware comparison; startup bytes are not rounded for validation.'
            }
        }
        $adapters=Read-Configuration ('NICS:'+ $vmName) 'Get-VMNetworkAdapter' {Get-VMNetworkAdapter -VMName $vmName -ErrorAction Stop} $vmName
        $adapterInventories.Add([pscustomobject]@{Result=$adapters.Result; Count=$(if ($adapters.Result -eq 'PASS') {$adapters.Actual.Count} else {$null})})
        if ($adapters.Result -eq 'PASS') {
            $vmEntry.NICs=@($adapters.Actual | ForEach-Object {$_.Name})
            $vmEntry.Adapters=@($adapters.Actual | Select-Object Name,SwitchName,@{N='PortMirroringMode';E={[string]$_.PortMirroringMode}},MacAddress)
            $unknownNames=@($adapters.Actual | Where-Object {@(Missing-Fields $_ @('Name')).Count -gt 0})
            $namesValid=($adapters.Actual.Count -eq $expected.NICs.Count)
            foreach ($nicName in $expected.NICs.Keys) {if (@($adapters.Actual | Where-Object Name -eq $nicName).Count -ne 1) {$namesValid=$false}}
            $nameStatus=if ($unknownNames.Count -gt 0) {'BLOCKED'} elseif ($namesValid) {'PASS'} else {'FAIL'}
            Record-Check ('NICS:'+$vmName+':NAMES') $vmName $nameStatus @($expected.NICs.Keys) $vmEntry.NICs 'Exact NIC count and unique names; no switch-based name fallback.'
        }
    }
    foreach ($nicName in $expected.NICs.Keys) {
        $binding=$expected.NICs[$nicName]
        $nicEntry=[ordered]@{VMName=$vmName; Name=$nicName; Found=$null; ExpectedSwitch=$binding.Switch; ExpectedMode=$binding.Mode; Actual=@(); SwitchMatch=$null; ModeMatch=$null; Result='BLOCKED'}
        if (-not $available) {$nicEntry.Found=if ($vmEntry.Found -eq $false) {$false} else {$null}; $nicEntry.Result=$unavailable}
        elseif ($adapters.Result -eq 'PASS') {
            $nics=@($adapters.Actual | Where-Object Name -eq $nicName)
            $nicEntry.Found=($nics.Count -gt 0)
            $nicEntry.Actual=@($nics | Select-Object Name,SwitchName,@{N='PortMirroringMode';E={[string]$_.PortMirroringMode}},MacAddress)
            if ($nics.Count -ne 1) {
                $nicEntry.Result='FAIL'
                Record-Check ('NIC:'+$vmName+'/'+$nicName) $vmName 'FAIL' $binding $nics.Count 'Required exact NIC must occur once.' -Missing:($nics.Count -eq 0)
            } elseif (@(Missing-Fields $nics[0] @('SwitchName','PortMirroringMode') @('SwitchName')).Count -gt 0) {
                Record-Check ('NIC:'+$vmName+'/'+$nicName) $vmName 'BLOCKED' $binding $nicEntry.Actual 'NIC switch/mirror metadata NOT VERIFIED.'
            } else {
                $nicEntry.SwitchMatch=($nics[0].SwitchName -eq $binding.Switch)
                $nicEntry.ModeMatch=([string]$nics[0].PortMirroringMode -eq $binding.Mode)
                $nicEntry.Result=if ($nicEntry.SwitchMatch -and $nicEntry.ModeMatch) {'PASS'} else {'FAIL'}
                Record-Check ('NIC:'+$vmName+'/'+$nicName) $vmName $nicEntry.Result $binding $nicEntry.Actual 'Compare exact switch and Source/Destination/None mode, including all management/non-mirror NICs.'
            }
        }
        $nicReports[$vmName+'/'+$nicName]=$nicEntry
    }
    $vmEntry.ConfigurationResult=Configuration-Result @($checks.ToArray() | Where-Object Target -eq $vmName)
    $result.VMs[$vmName]=$vmEntry
}
$nicInventoryStatus=Configuration-Result @($adapterInventories.ToArray())
$observedCount=($adapterInventories.ToArray() | Measure-Object -Property Count -Sum).Sum
$countKnown=(@($adapterInventories.ToArray() | Where-Object {$_.Result -ne 'PASS' -or $null -eq $_.Count}).Count -eq 0)
$verifiedCount=if ($countKnown) {$observedCount} else {$null}
$nicCountResult=if ($nicInventoryStatus -eq 'BLOCKED') {'BLOCKED'} elseif ($nicInventoryStatus -eq 'FAIL' -or $observedCount -ne 7) {'FAIL'} else {'PASS'}
Record-Check 'NICS:TOTAL' 'inventory' $nicCountResult 7 $verifiedCount 'Seven NICs across the four approved VMs; incomplete inventories have an unknown total, not a partial/zero count.'
$result.ObservedLabNICCount=$verifiedCount
$mirrorChecks=@($checks.ToArray() | Where-Object {$_.Id -like 'NIC:*' -or $_.Id -like 'NICS:*' -or $_.Id -like 'SWITCH:*' -or $_.Id -eq 'QUERY:SWITCHES'})
$mirrorStatus=Configuration-Result $mirrorChecks
$victim=$nicReports['soc-victim/nic-victim']; $monitor=$nicReports['soc-sensor/nic-monitor']
$result.PortMirroring=[ordered]@{
    ConfigurationResult=$mirrorStatus
    Valid=$(if ($mirrorStatus -eq 'PASS') {$true} elseif ($mirrorStatus -eq 'FAIL') {$false} else {$null})
    VictimNIC_Mode=$(if ($victim.Actual.Count -eq 1) {$victim.Actual[0].PortMirroringMode} else {$null})
    SensorMonNIC_Mode=$(if ($monitor.Actual.Count -eq 1) {$monitor.Actual[0].PortMirroringMode} else {$null})
    SourceAndDestinationModesMatch=(Known-Boolean @($victim,$monitor) 'ModeMatch')
    AllOtherModesNone=(Known-Boolean @($nicReports.Values | Where-Object ExpectedMode -eq 'None') 'ModeMatch')
    ExactSwitchBindingsMatch=(Known-Boolean @($nicReports.Values) 'SwitchMatch')
}
$result.Checks=@($checks.ToArray()); $result.Queries=@($queries.ToArray())
$result.FailedChecks=@($checks.ToArray() | Where-Object Result -eq 'FAIL')
$result.BlockedChecks=@($checks.ToArray() | Where-Object Result -eq 'BLOCKED')
$result.MissingComponents=@($checks.ToArray() | Where-Object Missing | ForEach-Object {$_.Id})
$result.ConfigurationResult=Configuration-Result $result.Checks
# Hyper-V IPAddresses is a cache, not proof of NO L3. No guest/packet test ran;
# OverallResult remains BLOCKED and legacy Pass remains false.
return $result
