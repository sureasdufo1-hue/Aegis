<#
.SYNOPSIS
    Create only missing approved switches and the exact host management address.
.DESCRIPTION
    -Preview is read-only. -WhatIf observes real preconditions without writes.
    Conflicting existing configuration is never deleted/replaced. All preflight
    reads must succeed before any creation. Configuration PASS is not packet PASS.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param([switch]$Preview)
$ErrorActionPreference='Stop'
$expected=[ordered]@{'soc-vsw-mgmt'='Internal';'soc-vsw-attack'='Private';'soc-vsw-victim'='Private'}
$alias='vEthernet (soc-vsw-mgmt)'

function Read-NetworkState {
    $step='Get-VMSwitch'
    try {
        $switches=@(Get-VMSwitch -ErrorAction Stop)
        if (@($switches|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Name)}).Count) {throw 'Switch Name metadata unavailable.'}
        $step='Get-NetAdapter'
        $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        if (@($adapters|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.Name)}).Count) {throw 'Adapter Name metadata unavailable.'}
        $step='Get-NetIPAddress'
        $ips=@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)
        if (@($ips|Where-Object {[string]::IsNullOrWhiteSpace([string]$_.InterfaceAlias) -or [string]::IsNullOrWhiteSpace([string]$_.IPAddress) -or $null -eq $_.PrefixLength -or $null -eq $_.InterfaceIndex}).Count) {throw 'IPv4 ownership metadata unavailable.'}
        return [pscustomobject]@{Result='PASS';Switches=$switches;Adapters=$adapters;IPs=$ips;Error=$null}
    } catch {return [pscustomobject]@{Result='BLOCKED';Error=@{Query=$step;Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message};Switches=@();Adapters=@();IPs=@()}}
}
function Review-NetworkState {
    param($State)
    $issues=[Collections.Generic.List[object]]::new()
    $missing=[Collections.Generic.List[string]]::new()
    $seen=[ordered]@{Switches=@();ManagementAdapter=$null;ManagementIPv4=@();GatewayOwners=@();OtherHostAddressOwners=@()}
    if ($State.Result -ne 'PASS') {
        return [pscustomobject]@{Result='BLOCKED';Complete=$false;Issues=@(@{Result='BLOCKED';Reason='Required read failed; no missing resource is inferred.';Actual=$State.Error});MissingSwitches=@();NeedsHostIP=$false;Observed=$seen;Plan=@()}
    }
    foreach($name in $expected.Keys) {
        $found=@($State.Switches|Where-Object Name -eq $name)
        $seen.Switches+=@($found|Select-Object Name,SwitchType,Id)
        if ($found.Count -eq 0) {$missing.Add($name)}
        elseif ($found.Count -ne 1) {$issues.Add(@{Result='FAIL';Reason='Ambiguous approved switch name.';Target=$name})}
        elseif ($null -eq $found[0].SwitchType) {$issues.Add(@{Result='BLOCKED';Reason='Switch type NOT VERIFIED.';Target=$name})}
        elseif ([string]$found[0].SwitchType -ne $expected[$name]) {$issues.Add(@{Result='FAIL';Reason='Existing switch type differs; replacement is refused.';Target=$name;Expected=$expected[$name];Actual=[string]$found[0].SwitchType})}
    }
    $mgmtSwitch=@($State.Switches|Where-Object Name -eq 'soc-vsw-mgmt')
    $mgmt=@($State.Adapters|Where-Object Name -eq $alias)
    $seen.GatewayOwners=@($State.IPs|Where-Object IPAddress -eq '10.77.10.1'|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    $seen.OtherHostAddressOwners=@($State.IPs|Where-Object {$_.IPAddress -eq '10.77.10.10' -and $_.InterfaceAlias -ne $alias}|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    $hostIPs=@($State.IPs|Where-Object InterfaceAlias -eq $alias)
    $seen.ManagementIPv4=@($hostIPs|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength,PrefixOrigin)
    if ($seen.GatewayOwners.Count) {$issues.Add(@{Result='FAIL';Reason='Approved gateway 10.77.10.1 is owned by the Windows host; no switch/IP mutation is permitted.';Actual=$seen.GatewayOwners})}
    if ($seen.OtherHostAddressOwners.Count) {$issues.Add(@{Result='FAIL';Reason='Host management address belongs to another interface; relocation is refused.';Actual=$seen.OtherHostAddressOwners})}
    if ($mgmt.Count -gt 1) {$issues.Add(@{Result='FAIL';Reason='Management adapter name is ambiguous.'})}
    elseif ($mgmt.Count -eq 1) {
        $seen.ManagementAdapter=$mgmt[0]|Select-Object Name,ifIndex,InterfaceGuid,MacAddress
        if ($null -eq $mgmt[0].ifIndex -or $mgmt[0].ifIndex -le 0) {$issues.Add(@{Result='BLOCKED';Reason='Current management interface index NOT VERIFIED.'})}
        if ($mgmtSwitch.Count -eq 0) {$issues.Add(@{Result='FAIL';Reason='Reserved management adapter already exists without its approved switch; reuse/replacement is refused.'})}
    } elseif ($mgmtSwitch.Count -gt 0 -or $hostIPs.Count -gt 0) {
        $issues.Add(@{Result='FAIL';Reason='Existing management configuration has no uniquely observed host adapter.'})
    }
    $hostComplete=($hostIPs.Count -eq 1 -and $hostIPs[0].IPAddress -eq '10.77.10.10' -and $hostIPs[0].PrefixLength -eq 24 -and $mgmt.Count -eq 1 -and $hostIPs[0].InterfaceIndex -eq $mgmt[0].ifIndex)
    if ($hostIPs.Count -gt 0 -and -not $hostComplete) {$issues.Add(@{Result='FAIL';Reason='Existing management IPv4 differs or includes extra addresses; automatic removal/replacement is refused.';Actual=$seen.ManagementIPv4})}
    $plan=@(foreach($name in $missing){[pscustomobject]@{Action='New-VMSwitch';Target=$name;SwitchType=$expected[$name]}})
    if (-not $hostComplete) {$plan+=@([pscustomobject]@{Action='New-NetIPAddress';Target=$alias;IPAddress='10.77.10.10';PrefixLength=24;InterfaceIndex='DISCOVER AGAIN BEFORE WRITE'})}
    $status=if(@($issues|Where-Object Result -eq 'BLOCKED').Count){'BLOCKED'}elseif($issues.Count){'FAIL'}else{'PASS'}
    [pscustomobject]@{Result=$status;Complete=($status -eq 'PASS' -and $missing.Count -eq 0 -and $hostComplete);Issues=@($issues.ToArray());MissingSwitches=@($missing.ToArray());NeedsHostIP=(-not $hostComplete);Observed=$seen;Plan=$plan}
}
$report=[ordered]@{
    Scope='approved_switch_and_host_address_configuration_only';Timestamp=(Get-Date).ToString('o')
    Preview=[bool]$Preview;WhatIf=[bool]$WhatIfPreference
    PreflightResult='BLOCKED';ConfigurationResult='BLOCKED';OverallResult='BLOCKED';Pass=$false
    PacketVisibility='NOT VERIFIED';Observed=$null;After=$null;PlannedChanges=@();AppliedChanges=@();Issues=@()
    Notes=@('No automatic rollback or removal. Existing configurations are preserved.',
        'Only recorded newly created objects belong in a separately reviewed rollback; the destructive role-wide 00 rollback is not called.',
        'A new adapter with automatic/APIPA or other non-baseline IPv4 stops this script with partial changes recorded; those addresses are not deleted.',
        'A new static address can disable DHCP on that same interface. No blanket DHCP/IP reset is performed.',
        'Configuration PASS does not validate guest routing/firewall, mirror packets or sensor tcpdump.')
}
$review=Review-NetworkState (Read-NetworkState)
$report.PreflightResult=$review.Result;$report.Observed=$review.Observed;$report.PlannedChanges=$review.Plan;$report.Issues=$review.Issues
if ($review.Result -ne 'PASS') {$report.ConfigurationResult=$review.Result;return $report}
if ($review.Complete) {$report.ConfigurationResult='PASS';return $report}
if ($Preview) {return $report}
if ($WhatIfPreference) {
    foreach($change in $review.Plan){$null=$PSCmdlet.ShouldProcess($change.Target,$change.Action)}
    return $report
}
try {
    foreach($name in $review.MissingSwitches) {
        if (-not $PSCmdlet.ShouldProcess($name,'Create missing approved virtual switch')) {return $report}
        $created=New-VMSwitch -Name $name -SwitchType $expected[$name] -Notes ('SOC Lab approved '+$name) -ErrorAction Stop
        $report.AppliedChanges+=@([pscustomobject]@{Action='New-VMSwitch';Name=$name;Id=$created.Id;SwitchType=$expected[$name]})
    }
    # Observe the newly created adapter and any intervening conflict. Never use a
    # guessed interface index or delete automatic/existing IPv4 addresses.
    $ready=Review-NetworkState (Read-NetworkState)
    $report.After=$ready.Observed
    if ($ready.Result -ne 'PASS') {$report.ConfigurationResult=$ready.Result;$report.Issues+=@($ready.Issues);return $report}
    if ($ready.MissingSwitches.Count -gt 0) {$report.ConfigurationResult='FAIL';$report.Issues+=@(@{Result='FAIL';Reason='Created switches were not confirmed by a fresh read.'});return $report}
    if ($ready.NeedsHostIP) {
        $current=$ready.Observed.ManagementAdapter
        if ($null -eq $current) {$report.ConfigurationResult='BLOCKED';$report.Issues+=@(@{Result='BLOCKED';Reason='No current exact management adapter is available for the address write.'});return $report}
        if (-not $PSCmdlet.ShouldProcess($alias,'Create 10.77.10.10/24 on the freshly observed interface')) {return $report}
        $null=New-NetIPAddress -InterfaceIndex $current.ifIndex -IPAddress '10.77.10.10' -PrefixLength 24 -ErrorAction Stop
        $report.AppliedChanges+=@([pscustomobject]@{Action='New-NetIPAddress';InterfaceAlias=$alias;InterfaceIndex=$current.ifIndex;IPAddress='10.77.10.10';PrefixLength=24})
    }
    $after=Review-NetworkState (Read-NetworkState)
    $report.After=$after.Observed;$report.Issues+=@($after.Issues)
    $report.ConfigurationResult=if($after.Result -ne 'PASS'){$after.Result}elseif($after.Complete){'PASS'}else{'FAIL'}
    if ($after.Result -eq 'PASS' -and -not $after.Complete) {$report.Issues+=@(@{Result='FAIL';Reason='Creation returned, but fresh reads did not confirm the complete approved switch/address configuration.'})}
} catch {
    $report.ConfigurationResult='BLOCKED'
    $report.Issues+=@(@{Result='BLOCKED';Reason='Creation failed; partial changes are recorded and no automatic deletion/rollback runs.';Type=$_.Exception.GetType().FullName;Message=$_.Exception.Message})
}
return $report
