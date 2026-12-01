"""Host-only topology report regressions using synthetic PowerShell cmdlets."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'infrastructure/hyper-v/Test-SocHyperVTopology.ps1'
SHELL = shutil.which('pwsh') or shutil.which('powershell')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell is required for mocked report tests')

FIXTURE = r'''
function Get-VMSwitch {
    [CmdletBinding()] param()
    if ($env:SOC_TOPOLOGY_TEST_MODE -in @('denied-switches','all-denied')) { throw 'access denied fixture' }
    foreach ($pair in @(@('soc-vsw-mgmt','Internal'),@('soc-vsw-attack','Private'),@('soc-vsw-victim','Private'))) {
        if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-switch' -and $pair[0] -eq 'soc-vsw-attack') { continue }
        $type = if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-switch-type' -and $pair[0] -eq 'soc-vsw-victim') {'External'} else {$pair[1]}
        $switch=[pscustomobject]@{Name=$pair[0]; SwitchType=$type}
        if ($pair[0] -eq 'soc-vsw-mgmt') {
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-switch-name') {$switch.PSObject.Properties.Remove('Name')}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'blank-switch-name') {$switch.Name=' '}
        }
        $switch
    }
    [pscustomobject]@{Name='unrelated-switch'; SwitchType='External'}
}
function Get-VM {
    [CmdletBinding()] param()
    if ($env:SOC_TOPOLOGY_TEST_MODE -in @('denied-vms','all-denied')) { throw 'access denied fixture' }
    foreach ($pair in @(@('soc-gateway',1,1GB),@('soc-victim',2,4GB),@('soc-sensor',4,8GB),@('soc-attacker',2,4GB))) {
        if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-vm' -and $pair[0] -eq 'soc-sensor') { continue }
        $vm=[pscustomobject]@{Name=$pair[0];State='Saved';Generation=2;ProcessorCount=$pair[1];MemoryStartup=$pair[2];MemoryAssigned=0}
        if ($pair[0] -eq 'soc-victim') {
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-vm-name') {$vm.PSObject.Properties.Remove('Name')}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'blank-vm-name') {$vm.Name=' '}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-generation') {$vm.Generation=1}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-cpu') {$vm.ProcessorCount=3}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-ram') {$vm.MemoryStartup=3GB}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'ram-one-byte') {$vm.MemoryStartup=4GB+1}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-vm-metadata') {$vm.PSObject.Properties.Remove('MemoryStartup')}
        }
        $vm
        if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'duplicate-vm' -and $pair[0] -eq 'soc-victim') {$vm}
    }
    [pscustomobject]@{Name='unrelated-vm';State='Running'}
}
function Get-VMNetworkAdapter {
    [CmdletBinding()] param([string]$VMName)
    if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'all-denied' -or ($env:SOC_TOPOLOGY_TEST_MODE -eq 'denied-nics' -and $VMName -eq 'soc-sensor')) {throw 'access denied fixture'}
    $specs = switch ($VMName) {
        'soc-gateway' {@(@('nic-mgmt','soc-vsw-mgmt','None'),@('nic-attack','soc-vsw-attack','None'),@('nic-victim','soc-vsw-victim','None'))}
        'soc-victim' {@(@('nic-victim','soc-vsw-victim','Source'))}
        'soc-sensor' {@(@('nic-mgmt','soc-vsw-mgmt','None'),@('nic-monitor','soc-vsw-victim','Destination'))}
        'soc-attacker' {@(@('nic-attack','soc-vsw-attack','None'))}
        default {throw 'Unexpected VM query: fixture never queries unrelated guests'}
    }
    # One-element nested arrays need to remain NIC tuples, not three strings.
    if ($VMName -eq 'soc-victim') {$specs=@(,@('nic-victim','soc-vsw-victim','Source'))}
    if ($VMName -eq 'soc-attacker') {$specs=@(,@('nic-attack','soc-vsw-attack','None'))}
    foreach ($spec in $specs) {
        $nic=[pscustomobject]@{Name=$spec[0];SwitchName=$spec[1];PortMirroringMode=$spec[2];MacAddress='SYNTHETIC';IPAddresses=@('203.0.113.9')}
        if ($VMName -eq 'soc-sensor' -and $spec[0] -eq 'nic-monitor') {
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-nic-name') {$nic.Name='wrong-nic'}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-binding') {$nic.SwitchName='soc-vsw-mgmt'}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'disconnected') {$nic.SwitchName=$null}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-destination-mode') {$nic.PortMirroringMode='None'}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-nic-metadata') {$nic.PSObject.Properties.Remove('PortMirroringMode')}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-nic-name') {$nic.PSObject.Properties.Remove('Name')}
            if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'duplicate-nic') {$nic}
        }
        if ($VMName -eq 'soc-sensor' -and $spec[0] -eq 'nic-mgmt' -and $env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-mgmt-mode') {$nic.PortMirroringMode='Destination'}
        if ($VMName -eq 'soc-gateway' -and $spec[0] -eq 'nic-victim' -and $env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-gateway-mode') {$nic.PortMirroringMode='Source'}
        if ($VMName -eq 'soc-attacker' -and $env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-attacker-mode') {$nic.PortMirroringMode='Source'}
        if ($VMName -eq 'soc-victim' -and $env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-source-mode') {$nic.PortMirroringMode='None'}
        $nic
    }
    if ($VMName -eq 'soc-sensor' -and $env:SOC_TOPOLOGY_TEST_MODE -eq 'extra-nic') {[pscustomobject]@{Name='unexpected';SwitchName='soc-vsw-mgmt';PortMirroringMode='None'}}
}
function Get-NetIPAddress {
    [CmdletBinding()] param([string]$AddressFamily)
    if ($env:SOC_TOPOLOGY_TEST_MODE -in @('denied-ip','all-denied')) {throw 'access denied fixture'}
    if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-ip') {return}
    $prefix=if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-prefix') {16} else {24}
    $alias=if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-ip-interface') {'wrong-interface'} else {'vEthernet (soc-vsw-mgmt)'}
    [pscustomobject]@{InterfaceAlias=$alias;InterfaceIndex=42;IPAddress='10.77.10.10';PrefixLength=$prefix}
    if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'extra-mgmt-ip') {[pscustomobject]@{InterfaceAlias=$alias;InterfaceIndex=42;IPAddress='10.77.20.10';PrefixLength=24}}
}
function Get-NetRoute {
    [CmdletBinding()] param([string]$AddressFamily)
    if ($env:SOC_TOPOLOGY_TEST_MODE -in @('denied-routes','all-denied')) {throw 'access denied fixture'}
    if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'missing-route') {return}
    $hop=if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-next-hop') {'10.77.10.254'} else {'10.77.10.1'}
    $alias=if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-route-interface') {'wrong-interface'} else {'vEthernet (soc-vsw-mgmt)'}
    $prefix=if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'wrong-route-prefix') {'10.77.31.0/24'} else {'10.77.30.0/24'}
    [pscustomobject]@{InterfaceAlias=$alias;InterfaceIndex=42;DestinationPrefix=$prefix;NextHop=$hop}
    if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'competing-route') {[pscustomobject]@{InterfaceAlias='other';InterfaceIndex=99;DestinationPrefix=$prefix;NextHop='10.77.10.2'}}
}
if ($env:SOC_TOPOLOGY_TEST_MODE -eq 'unavailable-vm-cmdlet') {
    function Get-Command {
        [CmdletBinding()] param([string]$Name)
        if ($Name -eq 'Get-VM') {return}
        Microsoft.PowerShell.Core\Get-Command -Name $Name -ErrorAction SilentlyContinue
    }
}
$report=& $env:SOC_TOPOLOGY_TEST_SCRIPT
$report|ConvertTo-Json -Depth 16 -Compress
'''


def run_report(mode):
    env = {**os.environ, 'SOC_TOPOLOGY_TEST_MODE': mode, 'SOC_TOPOLOGY_TEST_SCRIPT': str(SCRIPT)}
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', FIXTURE],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert not proc.stderr, proc.stderr
    return json.loads(proc.stdout.lstrip('\ufeff'))


def test_exact_configuration_is_not_an_overall_runtime_gate_pass():
    report = run_report('correct')
    assert report['ConfigurationResult'] == 'PASS'
    assert report['OverallResult'] == 'BLOCKED'
    assert report['Pass'] is False
    assert report['ObservedLabNICCount'] == 7
    assert report['PortMirroring']['Valid'] is True
    assert report['PortMirroring']['AllOtherModesNone'] is True
    assert report['SensorNoIPCompliant'] is None
    assert report['SensorNoIPVerification'] == report['PacketVisibility'] == 'NOT VERIFIED'
    assert report['VMs']['soc-victim']['State'] == 'Saved'
    assert report['VMs']['soc-victim']['MemoryStartupBytes'] == 4 * 1024**3
    assert set(report['VirtualSwitches']) == {'soc-vsw-mgmt', 'soc-vsw-attack', 'soc-vsw-victim'}
    assert 'unrelated-vm' not in report['VMs']


@pytest.mark.parametrize('mode', [
    'wrong-switch-type', 'wrong-generation', 'wrong-cpu', 'wrong-ram', 'ram-one-byte',
    'wrong-nic-name', 'duplicate-nic', 'extra-nic', 'wrong-binding', 'disconnected',
    'wrong-source-mode', 'wrong-destination-mode', 'wrong-mgmt-mode',
    'wrong-gateway-mode', 'wrong-attacker-mode', 'wrong-prefix', 'extra-mgmt-ip',
    'wrong-ip-interface', 'wrong-next-hop', 'wrong-route-interface',
    'wrong-route-prefix', 'competing-route', 'duplicate-vm',
])
def test_observed_mismatch_cannot_be_configuration_pass(mode):
    report = run_report(mode)
    assert report['ConfigurationResult'] == 'FAIL'
    assert report['FailedChecks']
    assert report['OverallResult'] == 'BLOCKED'
    assert report['Pass'] is False


@pytest.mark.parametrize('mode', ['missing-switch', 'missing-vm', 'missing-ip', 'missing-route'])
def test_normal_inventory_absence_is_an_observed_failure(mode):
    report = run_report(mode)
    assert report['ConfigurationResult'] == 'FAIL'
    assert report['MissingComponents']
    assert not report['BlockedChecks']
    if mode == 'missing-vm':
        assert report['ObservedLabNICCount'] is None


@pytest.mark.parametrize('mode', [
    'denied-switches', 'denied-vms', 'denied-nics', 'denied-ip', 'denied-routes',
    'all-denied', 'unavailable-vm-cmdlet', 'missing-vm-metadata', 'missing-nic-metadata',
    'missing-switch-name', 'blank-switch-name', 'missing-vm-name', 'blank-vm-name',
    'missing-nic-name',
])
def test_query_or_metadata_unavailability_is_blocked_not_missing(mode):
    report = run_report(mode)
    assert report['ConfigurationResult'] == report['OverallResult'] == 'BLOCKED'
    assert report['BlockedChecks']
    assert report['MissingComponents'] == []
    assert report['Pass'] is False
    if mode == 'denied-vms':
        assert report['VMs']['soc-victim']['Found'] is None
    if mode == 'denied-nics':
        assert report['PortMirroring']['Valid'] is None
    if mode in {'denied-vms', 'denied-nics', 'all-denied', 'unavailable-vm-cmdlet',
                'missing-vm-name', 'blank-vm-name', 'missing-nic-name'}:
        assert report['ObservedLabNICCount'] is None
