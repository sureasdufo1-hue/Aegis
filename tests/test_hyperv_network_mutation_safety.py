"""Exercise provisioning safety with synthetic cmdlets, never real host writes."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHELL = shutil.which('pwsh') or shutil.which('powershell')
SCRIPTS = {
    'switches': ROOT / 'infrastructure/hyper-v/01_create_vswitches.ps1',
    'route': ROOT / 'infrastructure/hyper-v/04_configure_host_route.ps1',
}
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell mock runner required')

FIXTURE = r'''
$mode=$env:SOC_NETWORK_TEST_MODE
$global:fixtureCalls=[Collections.Generic.List[object]]::new()
$global:fixtureSwitches=@(
    [pscustomobject]@{Name='soc-vsw-mgmt';SwitchType='Internal';Id='EXISTING-MGMT'},
    [pscustomobject]@{Name='soc-vsw-attack';SwitchType='Private';Id='EXISTING-ATTACK'},
    [pscustomobject]@{Name='soc-vsw-victim';SwitchType='Private';Id='EXISTING-VICTIM'})
$global:fixtureAdapters=@([pscustomobject]@{Name='vEthernet (soc-vsw-mgmt)';ifIndex=42;InterfaceGuid='SYNTHETIC';MacAddress='SYNTHETIC'})
$global:fixtureIPs=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=42;IPAddress='10.77.10.10';PrefixLength=24;PrefixOrigin='Manual'})
$global:fixtureRoutes=@()
if($mode -in @('empty','empty-self-gateway','partial-switch-failure','new-adapter-apipa')) {$global:fixtureSwitches=@();$global:fixtureAdapters=@();$global:fixtureIPs=@()}
if($mode -eq 'some-missing') {$global:fixtureSwitches=@($global:fixtureSwitches|Where-Object Name -eq 'soc-vsw-mgmt')}
if($mode -eq 'ip-write-not-observed') {$global:fixtureIPs=@()}
if($mode -eq 'wrong-switch-type') {$global:fixtureSwitches[0].SwitchType='External'}
if($mode -eq 'unknown-switch-name') {$global:fixtureSwitches[0].PSObject.Properties.Remove('Name')}
if($mode -eq 'wrong-ip') {$global:fixtureIPs[0].IPAddress='10.77.10.99'}
if($mode -eq 'wrong-ip-prefix') {$global:fixtureIPs[0].PrefixLength=16}
if($mode -eq 'unknown-ip-prefix') {$global:fixtureIPs[0].PSObject.Properties.Remove('PrefixLength')}
if($mode -eq 'extra-ip') {$global:fixtureIPs+=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=42;IPAddress='10.77.20.10';PrefixLength=24})}
if($mode -eq 'address-owned-elsewhere') {$global:fixtureIPs[0].InterfaceAlias='other-adapter';$global:fixtureIPs[0].InterfaceIndex=99}
if($mode -eq 'missing-adapter') {$global:fixtureAdapters=@()}
if($mode -in @('self-gateway','empty-self-gateway')) {$global:fixtureIPs+=@([pscustomobject]@{InterfaceAlias='existing-owner';InterfaceIndex=99;IPAddress='10.77.10.1';PrefixLength=24})}
if($mode -in @('route-correct','route-wrong-hop','route-wrong-interface','route-wrong-index','competing-route')) {
    $global:fixtureRoutes=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=42;DestinationPrefix='10.77.30.0/24';NextHop='10.77.10.1';RouteMetric=99})
    if($mode -eq 'route-wrong-hop') {$global:fixtureRoutes[0].NextHop='10.77.10.254'}
    if($mode -eq 'route-wrong-interface') {$global:fixtureRoutes[0].InterfaceAlias='other-adapter'}
    if($mode -eq 'route-wrong-index') {$global:fixtureRoutes[0].InterfaceIndex=99}
    if($mode -eq 'competing-route') {$global:fixtureRoutes+=@([pscustomobject]@{InterfaceAlias='other-adapter';InterfaceIndex=99;DestinationPrefix='10.77.30.0/24';NextHop='10.77.10.254';RouteMetric=1})}
}
# An unrelated host switch must never be removed or changed.
$global:fixtureSwitches+=@([pscustomobject]@{Name='unrelated-switch';SwitchType='External';Id='UNRELATED'})
function Get-VMSwitch {[CmdletBinding()]param();if($mode -eq 'denied-switches'){throw 'read denied fixture'};$global:fixtureSwitches}
function Get-NetAdapter {[CmdletBinding()]param([switch]$IncludeHidden);if($mode -eq 'denied-adapters'){throw 'read denied fixture'};$global:fixtureAdapters}
function Get-NetIPAddress {[CmdletBinding()]param([string]$AddressFamily,[string]$PolicyStore);if($mode -eq 'denied-ip'){throw 'read denied fixture'};$global:fixtureIPs}
function Get-NetRoute {[CmdletBinding()]param([string]$AddressFamily,[string]$PolicyStore);if($mode -eq 'denied-routes'){throw 'read denied fixture'};$global:fixtureRoutes}
function New-VMSwitch {
    [CmdletBinding()]param([string]$Name,[string]$SwitchType,[string]$Notes)
    $global:fixtureCalls.Add([pscustomobject]@{Action='New-VMSwitch';Name=$Name})
    if($mode -eq 'partial-switch-failure' -and $Name -eq 'soc-vsw-attack'){throw 'write denied fixture'}
    $created=[pscustomobject]@{Name=$Name;SwitchType=$SwitchType;Id=('CREATED-'+$Name)}
    $global:fixtureSwitches+=@($created)
    if($Name -eq 'soc-vsw-mgmt') {$global:fixtureAdapters+=@([pscustomobject]@{Name='vEthernet (soc-vsw-mgmt)';ifIndex=42;InterfaceGuid='CREATED-MGMT';MacAddress='SYNTHETIC'})}
    if($Name -eq 'soc-vsw-mgmt' -and $mode -eq 'new-adapter-apipa') {$global:fixtureIPs+=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=42;IPAddress='169.254.1.2';PrefixLength=16;PrefixOrigin='WellKnown'})}
    $created
}
function New-NetIPAddress {
    [CmdletBinding()]param([int]$InterfaceIndex,[string]$IPAddress,[int]$PrefixLength)
    $global:fixtureCalls.Add([pscustomobject]@{Action='New-NetIPAddress';InterfaceIndex=$InterfaceIndex;IPAddress=$IPAddress;PrefixLength=$PrefixLength})
    if($mode -eq 'ip-write-not-observed'){return}
    $global:fixtureIPs+=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=$InterfaceIndex;IPAddress=$IPAddress;PrefixLength=$PrefixLength;PrefixOrigin='Manual'})
}
function New-NetRoute {
    [CmdletBinding()]param([string]$DestinationPrefix,[int]$InterfaceIndex,[string]$NextHop,[int]$RouteMetric)
    $global:fixtureCalls.Add([pscustomobject]@{Action='New-NetRoute';DestinationPrefix=$DestinationPrefix;InterfaceIndex=$InterfaceIndex;NextHop=$NextHop;RouteMetric=$RouteMetric})
    if($mode -eq 'route-write-denied'){throw 'write denied fixture'}
    if($mode -eq 'route-write-not-observed'){return}
    $global:fixtureRoutes+=@([pscustomobject]@{InterfaceAlias='vEthernet (soc-vsw-mgmt)';InterfaceIndex=$InterfaceIndex;DestinationPrefix=$DestinationPrefix;NextHop=$NextHop;RouteMetric=$RouteMetric})
}
# Safety net: even a regression must never resolve these names to real cmdlets.
function Remove-NetIPAddress {throw 'forbidden fixture mutator'}
function Remove-NetRoute {throw 'forbidden fixture mutator'}
function Remove-VMSwitch {throw 'forbidden fixture mutator'}
function Set-NetIPInterface {throw 'forbidden fixture mutator'}
function Set-NetIPAddress {throw 'forbidden fixture mutator'}
function Set-NetRoute {throw 'forbidden fixture mutator'}
$options=@{}
if($env:SOC_NETWORK_TEST_PREVIEW -eq 'preview') {$options.Preview=$true}
if($env:SOC_NETWORK_TEST_PREVIEW -eq 'whatif') {$options.WhatIf=$true}
$report=& $env:SOC_NETWORK_TEST_SCRIPT @options
@{report=$report;calls=@($global:fixtureCalls.ToArray());switches=$global:fixtureSwitches;ips=$global:fixtureIPs;routes=$global:fixtureRoutes}|ConvertTo-Json -Depth 16 -Compress
'''


def run_report(script, mode='correct', preview=''):
    env = {**os.environ, 'SOC_NETWORK_TEST_SCRIPT': str(SCRIPTS[script]),
           'SOC_NETWORK_TEST_MODE': mode, 'SOC_NETWORK_TEST_PREVIEW': preview}
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', FIXTURE],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert not proc.stderr, proc.stderr
    # ShouldProcess may emit informational WhatIf text before the JSON record.
    return json.loads(proc.stdout.strip().splitlines()[-1].lstrip('\ufeff'))


@pytest.mark.parametrize('script,mode', [('switches', 'empty'), ('route', 'correct')])
@pytest.mark.parametrize('preview', ['preview', 'whatif'])
def test_preview_and_whatif_never_write(script, mode, preview):
    result = run_report(script, mode, preview)
    assert result['calls'] == []
    assert result['report']['PreflightResult'] == 'PASS'
    assert result['report']['ConfigurationResult'] == 'BLOCKED'
    assert result['report']['PlannedChanges']
    assert result['report']['OverallResult'] == 'BLOCKED'


@pytest.mark.parametrize('script', ['switches', 'route'])
@pytest.mark.parametrize('mode', ['wrong-switch-type', 'wrong-ip', 'wrong-ip-prefix',
                                  'extra-ip', 'address-owned-elsewhere', 'self-gateway', 'missing-adapter'])
def test_existing_conflicts_fail_without_any_write(script, mode):
    result = run_report(script, mode)
    assert result['report']['PreflightResult'] == result['report']['ConfigurationResult'] == 'FAIL'
    assert result['calls'] == []
    assert result['report']['AppliedChanges'] == []


def test_current_missing_switches_plus_local_gateway_blocks_all_creation():
    result = run_report('switches', 'empty-self-gateway')
    assert result['report']['ConfigurationResult'] == 'FAIL'
    assert result['calls'] == []
    assert result['report']['Observed']['GatewayOwners'][0]['IPAddress'] == '10.77.10.1'


@pytest.mark.parametrize('script', ['switches', 'route'])
@pytest.mark.parametrize('mode', ['denied-switches', 'denied-adapters', 'denied-ip',
                                  'unknown-switch-name', 'unknown-ip-prefix'])
def test_failed_or_unverifiable_reads_block_not_create(script, mode):
    result = run_report(script, mode)
    assert result['report']['PreflightResult'] == result['report']['ConfigurationResult'] == 'BLOCKED'
    assert result['calls'] == []


@pytest.mark.parametrize('mode', ['route-wrong-hop', 'route-wrong-interface', 'route-wrong-index', 'competing-route'])
def test_existing_wrong_route_is_not_an_already_exists_success(mode):
    result = run_report('route', mode)
    assert result['report']['ConfigurationResult'] == 'FAIL'
    assert result['calls'] == []


def test_route_query_denied_is_blocked_not_route_missing():
    result = run_report('route', 'denied-routes')
    assert result['report']['ConfigurationResult'] == 'BLOCKED'
    assert result['calls'] == []


@pytest.mark.parametrize('script,mode', [('switches', 'correct'), ('route', 'route-correct')])
def test_exact_existing_configuration_is_idempotent_and_not_packet_pass(script, mode):
    result = run_report(script, mode)
    assert result['calls'] == []
    assert result['report']['ConfigurationResult'] == 'PASS'
    assert result['report']['OverallResult'] == 'BLOCKED'
    assert result['report']['PacketVisibility'] == 'NOT VERIFIED'
    assert result['report']['Pass'] is False
    assert result['report']['PlannedChanges'] == []


def test_only_missing_switches_and_exact_host_address_are_created_in_mock():
    result = run_report('switches', 'empty')
    assert result['report']['ConfigurationResult'] == 'PASS'
    assert [x['Action'] for x in result['calls']] == ['New-VMSwitch'] * 3 + ['New-NetIPAddress']
    assert result['calls'][-1]['IPAddress'] == '10.77.10.10'
    assert result['calls'][-1]['PrefixLength'] == 24
    assert next(x for x in result['switches'] if x['Name'] == 'unrelated-switch')['Id'] == 'UNRELATED'


def test_existing_management_switch_is_not_recreated_or_changed():
    result = run_report('switches', 'some-missing')
    assert result['report']['ConfigurationResult'] == 'PASS'
    assert [x['Name'] for x in result['calls']] == ['soc-vsw-attack', 'soc-vsw-victim']
    assert next(x for x in result['switches'] if x['Name'] == 'soc-vsw-mgmt')['Id'] == 'EXISTING-MGMT'


def test_partial_creation_failure_records_only_owned_changes_without_rollback():
    result = run_report('switches', 'partial-switch-failure')
    assert result['report']['ConfigurationResult'] == 'BLOCKED'
    assert [x['Name'] for x in result['report']['AppliedChanges']] == ['soc-vsw-mgmt']
    assert [x['Action'] for x in result['calls']] == ['New-VMSwitch', 'New-VMSwitch']


def test_new_adapter_apipa_is_preserved_and_static_assignment_is_refused():
    result = run_report('switches', 'new-adapter-apipa')
    assert result['report']['ConfigurationResult'] == 'FAIL'
    assert [x['Action'] for x in result['calls']] == ['New-VMSwitch'] * 3
    assert len(result['report']['AppliedChanges']) == 3
    assert [x['IPAddress'] for x in result['ips']] == ['169.254.1.2']


def test_only_exact_victim_route_is_created_in_mock():
    result = run_report('route')
    assert result['report']['ConfigurationResult'] == 'PASS'
    assert result['calls'] == [{'Action': 'New-NetRoute', 'DestinationPrefix': '10.77.30.0/24',
                                'InterfaceIndex': 42, 'NextHop': '10.77.10.1', 'RouteMetric': 50}]


def test_route_write_denied_does_not_claim_configuration_or_packet_success():
    result = run_report('route', 'route-write-denied')
    assert result['report']['ConfigurationResult'] == result['report']['OverallResult'] == 'BLOCKED'
    assert result['report']['AppliedChanges'] == []


@pytest.mark.parametrize('script,mode', [('switches', 'ip-write-not-observed'),
                                       ('route', 'route-write-not-observed')])
def test_successful_write_return_without_confirmed_state_is_not_pass(script, mode):
    result = run_report(script, mode)
    assert result['report']['ConfigurationResult'] == 'FAIL'
    assert result['report']['Issues']
    assert result['report']['OverallResult'] == 'BLOCKED'


@pytest.mark.parametrize('script', SCRIPTS)
def test_source_ast_limits_writes_and_supports_shouldprocess(script):
    command = r'''
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_NETWORK_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$names=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()}|Where-Object{$_}|Sort-Object -Unique)
@{errors=@($errors).Count;commands=$names}|ConvertTo-Json -Compress
'''
    proc = subprocess.run([SHELL, '-NoProfile', '-NonInteractive', '-Command', command],
                          env={**os.environ, 'SOC_NETWORK_TEST_SCRIPT': str(SCRIPTS[script])},
                          capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout.lstrip('\ufeff'))
    assert parsed['errors'] == 0
    allowed = {'Get-Date', 'Get-VMSwitch', 'Get-NetAdapter', 'Get-NetIPAddress', 'Get-NetRoute',
               'Where-Object', 'Select-Object', 'Read-NetworkState', 'Review-NetworkState',
               'Read-RouteState', 'Review-RouteState', 'New-VMSwitch', 'New-NetIPAddress', 'New-NetRoute'}
    assert set(parsed['commands']) <= allowed
    source = SCRIPTS[script].read_text(encoding='utf-8')
    assert 'SupportsShouldProcess=$true' in source
    assert '$PSCmdlet.ShouldProcess' in source
    assert 'SilentlyContinue' not in source
