<#
.SYNOPSIS
    Add only the missing approved victim return route after safe preconditions.
.DESCRIPTION
    -Preview and -WhatIf perform reads without route writes. Conflicting routes,
    interfaces and addresses are never replaced. No Attack-zone route is added.
    A configuration result is not connectivity or packet-visibility evidence.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param([switch]$Preview)
$ErrorActionPreference='Stop'
$alias='vEthernet (soc-vsw-mgmt)'
$prefix='10.77.30.0/24'
$gateway='10.77.10.1'

function Read-RouteState {
    $step='Get-VMSwitch'
    try {
        $switches=@(Get-VMSwitch -ErrorAction Stop)
        if (@($switches|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Name)}).Count) {throw 'Switch Name metadata unavailable.'}
        $step='Get-NetAdapter';$adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        if (@($adapters|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Name)}).Count) {throw 'Adapter Name metadata unavailable.'}
        $step='Get-NetIPAddress';$ips=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)
        if (@($ips|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.InterfaceAlias) -or [string]::IsNullOrWhiteSpace([string]$_.IPAddress) -or $null -eq $_.PrefixLength -or $null -eq $_.InterfaceIndex}).Count) {throw 'IPv4 ownership metadata unavailable.'}
        $step='Get-NetRoute';$routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)
        if (@($routes|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.InterfaceAlias) -or [string]::IsNullOrWhiteSpace([string]$_.DestinationPrefix) -or [string]::IsNullOrWhiteSpace([string]$_.NextHop) -or $null -eq $_.InterfaceIndex}).Count) {throw 'Route identity metadata unavailable.'}
        return [pscustomobject]@{Result='PASS';Switches=$switches;Adapters=$adapters;IPs=$ips;Routes=$routes;Error=$null}
    } catch {return [pscustomobject]@{Result='BLOCKED';Error=@{Query=$step;Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message};Switches=@();Adapters=@();IPs=@();Routes=@()}}
}
function Review-RouteState {
    param($State)
    $issues=[Collections.Generic.List[object]]::new()
    $seen=[ordered]@{ManagementSwitch=@();ManagementAdapter=$null;ManagementIPv4=@();GatewayOwners=@();VictimRoutes=@()}
    if ($State.Result -ne 'PASS') {return [pscustomobject]@{Result='BLOCKED';Complete=$false;Observed=$seen;Issues=@(@{Result='BLOCKED';Reason='Required read failed; absence is NOT VERIFIED.';Actual=$State.Error});Plan=@()}}
    $switch=@($State.Switches|Where-Object Name -eq 'soc-vsw-mgmt')
    $seen.ManagementSwitch=@($switch|Select-Object Name,SwitchType,Id)
    if ($switch.Count -ne 1) {$issues.Add(@{Result='FAIL';Reason='Exactly one approved management switch is required.'})}
    elseif ($null -eq $switch[0].SwitchType) {$issues.Add(@{Result='BLOCKED';Reason='Management switch type NOT VERIFIED.'})}
    elseif ([string]$switch[0].SwitchType -ne 'Internal') {$issues.Add(@{Result='FAIL';Reason='Existing management switch is not Internal; no replacement is performed.'})}
    $adapter=@($State.Adapters|Where-Object Name -eq $alias)
    if ($adapter.Count -ne 1) {$issues.Add(@{Result='FAIL';Reason='Exactly one current management host adapter is required.'})}
    else {
        $seen.ManagementAdapter=$adapter[0]|Select-Object Name,ifIndex,InterfaceGuid,MacAddress
        if ($null -eq $adapter[0].ifIndex -or $adapter[0].ifIndex -le 0) {$issues.Add(@{Result='BLOCKED';Reason='Management interface index NOT VERIFIED.'})}
    }
    $seen.GatewayOwners=@($State.IPs|Where-Object IPAddress -eq $gateway|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    if ($seen.GatewayOwners.Count) {$issues.Add(@{Result='FAIL';Reason='Next hop 10.77.10.1 is a local Windows host address, not an observed external gateway; route creation is refused.';Actual=$seen.GatewayOwners})}
    $hostIPs=@($State.IPs|Where-Object InterfaceAlias -eq $alias)
    $seen.ManagementIPv4=@($hostIPs|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    if (-not ($adapter.Count -eq 1 -and $hostIPs.Count -eq 1 -and $hostIPs[0].IPAddress -eq '10.77.10.10' -and $hostIPs[0].PrefixLength -eq 24 -and $hostIPs[0].InterfaceIndex -eq $adapter[0].ifIndex)) {
        $issues.Add(@{Result='FAIL';Reason='Exact host management 10.77.10.10/24 binding is absent or differs; this script never repairs addresses.';Actual=$seen.ManagementIPv4})
    }
    $routes=@($State.Routes|Where-Object DestinationPrefix -eq $prefix)
    $seen.VictimRoutes=@($routes|Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
    $exact=($routes.Count -eq 1 -and $adapter.Count -eq 1 -and $routes[0].InterfaceAlias -eq $alias -and $routes[0].InterfaceIndex -eq $adapter[0].ifIndex -and $routes[0].NextHop -eq $gateway)
    if ($routes.Count -gt 0 -and -not $exact) {$issues.Add(@{Result='FAIL';Reason='Existing victim-prefix route has a different interface/next hop or competing entries; replacement is refused.';Actual=$seen.VictimRoutes})}
    $status=if(@($issues|Where-Object Result -eq 'BLOCKED').Count){'BLOCKED'}elseif($issues.Count){'FAIL'}else{'PASS'}
    $plan=@()
    if ($routes.Count -eq 0) {$plan=@([pscustomobject]@{Action='New-NetRoute';DestinationPrefix=$prefix;NextHop=$gateway;InterfaceAlias=$alias;RouteMetric=50})}
    [pscustomobject]@{Result=$status;Complete=($status -eq 'PASS' -and $exact);Observed=$seen;Issues=@($issues.ToArray());Plan=@($plan)}
}
$report=[ordered]@{
    Scope='approved_victim_return_route_configuration_only';Timestamp=(Get-Date).ToString('o')
    Preview=[bool]$Preview;WhatIf=[bool]$WhatIfPreference
    PreflightResult='BLOCKED';ConfigurationResult='BLOCKED';OverallResult='BLOCKED';Pass=$false
    PacketVisibility='NOT VERIFIED';Observed=$null;After=$null;PlannedChanges=@();AppliedChanges=@();Issues=@()
    Notes=@('No existing route/address/adapter is removed or replaced; no Attack route is added.',
        'No automatic rollback. Record the exact newly created route for a separate reviewed undo.',
        'Route configuration does not prove gateway forwarding, firewall policy, guest reachability or sensor tcpdump.')
}
$review=Review-RouteState (Read-RouteState)
$report.PreflightResult=$review.Result;$report.Observed=$review.Observed;$report.PlannedChanges=$review.Plan;$report.Issues=$review.Issues
if ($review.Result -ne 'PASS') {$report.ConfigurationResult=$review.Result;return $report}
if ($review.Complete) {$report.ConfigurationResult='PASS';return $report}
if ($Preview) {return $report}
if ($WhatIfPreference) {$null=$PSCmdlet.ShouldProcess(($prefix+' via '+$gateway+' on '+$alias),'New-NetRoute');return $report}
try {
    # Re-read immediately before the write; never rely on a stale adapter index.
    $ready=Review-RouteState (Read-RouteState)
    $report.After=$ready.Observed
    if ($ready.Result -ne 'PASS') {$report.ConfigurationResult=$ready.Result;$report.Issues+=@($ready.Issues);return $report}
    if ($ready.Complete) {$report.ConfigurationResult='PASS';return $report}
    $current=$ready.Observed.ManagementAdapter
    if (-not $PSCmdlet.ShouldProcess(($prefix+' via '+$gateway+' on '+$alias),'Create missing approved victim return route')) {return $report}
    $null=New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $current.ifIndex -NextHop $gateway -RouteMetric 50 -ErrorAction Stop
    $report.AppliedChanges+=@([pscustomobject]@{Action='New-NetRoute';DestinationPrefix=$prefix;InterfaceAlias=$alias;InterfaceIndex=$current.ifIndex;NextHop=$gateway;RouteMetric=50})
    $after=Review-RouteState (Read-RouteState)
    $report.After=$after.Observed;$report.Issues+=@($after.Issues)
    $report.ConfigurationResult=if($after.Result -ne 'PASS'){$after.Result}elseif($after.Complete){'PASS'}else{'FAIL'}
    if ($after.Result -eq 'PASS' -and -not $after.Complete) {$report.Issues+=@(@{Result='FAIL';Reason='Creation returned, but the exact approved route was not confirmed by a fresh read.'})}
} catch {
    $report.ConfigurationResult='BLOCKED'
    $report.Issues+=@(@{Result='BLOCKED';Reason='Route creation failed; no automatic repair/rollback runs.';Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message})
}
return $report
