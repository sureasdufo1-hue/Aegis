"""Mocked prerequisite observations never become a real host-readiness PASS."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'infrastructure/hyper-v/Test-SocHyperVPrerequisites.ps1'
SHELL = shutil.which('powershell') or shutil.which('pwsh')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell runtime unavailable')


HARNESS = r'''
$ErrorActionPreference='Stop'
enum SyntheticFeatureState {
    Disabled = 0
    Enabled = 1
    EnablePending = 2
}
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName)
    if($ClassName -eq 'Win32_OperatingSystem') {
        if($env:SOC_PREREQ_MODE -eq 'os-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC OS query denied')}
        if($env:SOC_PREREQ_MODE -eq 'os-empty'){return}
        $caption=if($env:SOC_PREREQ_MODE -eq 'non-windows'){'Synthetic non-Windows OS'}else{'Microsoft Windows 11 Education'}
        if($env:SOC_PREREQ_MODE -eq 'non-windows'){$caption='Synthetic Linux'}
        $free=if($env:SOC_PREREQ_MODE -eq 'memory-missing'){$null}elseif($env:SOC_PREREQ_MODE -eq 'memory-zero'){0}else{33554432}
        [pscustomobject]@{Caption=$caption;Version='10.0.26100';TotalVisibleMemorySize=67108864;FreePhysicalMemory=$free}
    } elseif($ClassName -eq 'Win32_Processor') {
        if($env:SOC_PREREQ_MODE -eq 'cpu-denied'){throw 'SYNTHETIC CPU provider unavailable'}
        if($env:SOC_PREREQ_MODE -eq 'cpu-empty'){return}
        [pscustomobject]@{NumberOfCores=4;NumberOfLogicalProcessors=8}
    } else {throw 'Unexpected live CIM class requested by synthetic fixture'}
}
function Get-Service {
    [CmdletBinding()] param([string]$Name)
    if($Name -ne 'vmms'){throw 'Unexpected service requested by synthetic fixture'}
    if($env:SOC_PREREQ_MODE -eq 'service-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC service denied')}
    $status=if($env:SOC_PREREQ_MODE -eq 'service-stopped'){'Stopped'}else{'Running'}
    [pscustomobject]@{Name='vmms';Status=$status}
}
function Get-WindowsOptionalFeature {
    [CmdletBinding()] param([switch]$Online,[string]$FeatureName)
    if($FeatureName -ne 'Microsoft-Hyper-V-All'){throw 'Unexpected feature requested by synthetic fixture'}
    if($env:SOC_PREREQ_MODE -eq 'feature-provider-missing'){throw [System.Management.Automation.CommandNotFoundException]::new('SYNTHETIC feature provider missing')}
    $state=if($env:SOC_PREREQ_MODE -eq 'feature-disabled'){[SyntheticFeatureState]::Disabled}elseif($env:SOC_PREREQ_MODE -eq 'feature-pending'){[SyntheticFeatureState]::EnablePending}else{[SyntheticFeatureState]::Enabled}
    [pscustomobject]@{FeatureName='Microsoft-Hyper-V-All';State=$state}
}
function Get-PSDrive {
    [CmdletBinding()] param([string]$Name,[string]$PSProvider)
    if($env:SOC_PREREQ_MODE -eq 'drive-denied'){throw 'SYNTHETIC drive query denied'}
    if($env:SOC_PREREQ_MODE -eq 'drive-empty'){return}
    $free=if($env:SOC_PREREQ_MODE -eq 'drive-free-missing'){$null}elseif($env:SOC_PREREQ_MODE -eq 'drive-zero'){0}else{1073741824}
    [pscustomobject]@{Name=$Name;Free=$free}
}
function Test-Path {
    [CmdletBinding()] param([string]$LiteralPath,[string]$PathType)
    if($env:SOC_PREREQ_MODE -eq 'iso-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC ISO metadata denied')}
    return ($env:SOC_PREREQ_MODE -eq 'iso-present')
}
function Get-NetIPAddress {
    [CmdletBinding()] param([string]$AddressFamily)
    if($env:SOC_PREREQ_MODE -eq 'ip-denied'){throw 'SYNTHETIC IP query denied'}
    if($env:SOC_PREREQ_MODE -eq 'inventory-empty'){return}
    $address=if($env:SOC_PREREQ_MODE -eq 'reserved-host-ip'){'10.77.10.1'}else{'10.77.10.10'}
    [pscustomobject]@{InterfaceAlias='SYNTHETIC-MGMT';InterfaceIndex=123;IPAddress=$address;PrefixLength=24}
}
function Get-NetRoute {
    [CmdletBinding()] param([string]$AddressFamily)
    if($env:SOC_PREREQ_MODE -eq 'route-denied'){throw 'SYNTHETIC route query denied'}
    if($env:SOC_PREREQ_MODE -eq 'route-empty'){return}
    $prefix=if($env:SOC_PREREQ_MODE -eq 'broad-route'){'10.0.0.0/8'}else{'10.77.30.0/24'}
    [pscustomobject]@{InterfaceAlias='SYNTHETIC-MGMT';InterfaceIndex=123;DestinationPrefix=$prefix;NextHop='10.77.10.1'}
}
function Get-VMSwitch {
    [CmdletBinding()] param()
    if($env:SOC_PREREQ_MODE -eq 'switch-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC switch query denied')}
    if($env:SOC_PREREQ_MODE -eq 'inventory-empty'){return}
    [pscustomobject]@{Name='soc-vsw-mgmt';SwitchType='Internal'}
    [pscustomobject]@{Name='soc-vsw-attack';SwitchType='Private'}
    [pscustomobject]@{Name='soc-vsw-victim';SwitchType='Private'}
}
function Get-VM {
    [CmdletBinding()] param()
    if($env:SOC_PREREQ_MODE -eq 'vm-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC VM query denied')}
    if($env:SOC_PREREQ_MODE -eq 'inventory-empty'){return}
    foreach($name in @('soc-attacker','soc-gateway','soc-victim','soc-sensor')){
        [pscustomobject]@{Name=$name;Id=('SYNTHETIC-'+$name);State='Saved';Generation=2}
    }
    [pscustomobject]@{Name='soc-unapproved-legacy';Id='SYNTHETIC-UNAPPROVED';State='Saved';Generation=2}
}
$report=& $env:SOC_PREREQ_TEST_SCRIPT
$report.DataProvenance='SYNTHETIC_PROVIDER_FIXTURE'
$report | ConvertTo-Json -Depth 12 -Compress
'''


def run_report(mode):
    env = {**os.environ, 'SOC_PREREQ_MODE': mode, 'SOC_PREREQ_TEST_SCRIPT': str(SCRIPT)}
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', HARNESS],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['DataProvenance'] == 'SYNTHETIC_PROVIDER_FIXTURE'
    assert data['PassAssessment'] is False
    assert data['OverallResult'] == data['ProvisioningResult'] == data['ResourceBudgetResult'] == 'BLOCKED'
    assert data['GuestOSInstallation'] == data['GuestBoot'] == data['PacketVisibility'] == 'NOT VERIFIED'
    return data


def observations(report):
    return {row['Id']: row for row in report['Observations']}


def test_ready_metadata_and_missing_isos_never_prove_host_readiness():
    report = run_report('metadata-ready')
    assert report['CollectionResult'] == report['ConfigurationResult'] == 'PASS'
    assert report['ResourceObservationResult'] == report['NetworkObservationResult'] == 'PASS'
    assert report['UbuntuIsoExists'] is report['KaliIsoExists'] is False
    assert report['TargetDriveFree_GB'] == 1
    assert report['TotalRAM_GB'] == 64 and report['FreeRAM_GB'] == 32
    assert 'soc-unapproved-legacy' not in report['ExistingSOCVMs']
    assert not any('ISO missing' in reason or '50GB' in reason for reason in report['BlockerReasons'])


@pytest.mark.parametrize('mode,query,unknown_field', [
    ('os-denied','HOST-OS','OSName'), ('os-empty','HOST-OS','OSName'),
    ('cpu-denied','HOST-CPU','TotalCores'), ('cpu-empty','HOST-CPU','TotalCores'),
    ('memory-missing','HOST-MEMORY','FreeRAM_GB'),
    ('drive-denied','TARGET-DRIVE','TargetDriveFree_GB'),
    ('drive-empty','TARGET-DRIVE','TargetDriveFree_GB'),
    ('drive-free-missing','TARGET-DRIVE','TargetDriveFree_GB'),
    ('service-denied','HYPERV-SERVICE','HyperVServiceState'),
    ('feature-provider-missing','HYPERV-FEATURE','HyperVFeatureState'),
])
def test_failed_or_incomplete_provider_queries_are_blocked_and_values_unknown(mode, query, unknown_field):
    report = run_report(mode)
    row = observations(report)[query]
    assert row['Result'] == 'BLOCKED' and row['Error']
    assert report['CollectionResult'] == report['ConfigurationResult'] == 'BLOCKED'
    assert report[unknown_field] is None


@pytest.mark.parametrize('mode,query', [
    ('route-denied','LAB-ROUTE-CANDIDATES'), ('ip-denied','LAB-HOST-IPV4'),
    ('switch-denied','EXISTING-SOC-SWITCHES'), ('vm-denied','EXISTING-SOC-VMS'),
    ('iso-denied','UBUNTU-ISO-EXISTS'),
])
def test_other_query_failures_cannot_disappear_into_empty_success(mode, query):
    report = run_report(mode)
    assert observations(report)[query]['Result'] == 'BLOCKED'
    assert report['CollectionResult'] == report['ConfigurationResult'] == 'BLOCKED'
    if mode == 'iso-denied':
        assert report['UbuntuIsoExists'] is report['KaliIsoExists'] is None


@pytest.mark.parametrize('mode,check', [
    ('feature-disabled','HYPERV-ENABLED'), ('service-stopped','VMMS-RUNNING'),
    ('non-windows','WINDOWS-HOST'), ('reserved-host-ip','OBSERVED-HOST-LAB-ADDRESSES'),
])
def test_observed_baseline_mismatches_fail_limited_configuration_only(mode, check):
    report = run_report(mode)
    assert report['CollectionResult'] == 'PASS'
    assert report['ConfigurationResult'] == 'FAIL'
    assert next(row for row in report['ConfigurationChecks'] if row['Id'] == check)['Result'] == 'FAIL'


def test_pending_feature_is_an_observation_not_readiness_or_reboot_claim():
    report = run_report('feature-pending')
    assert report['CollectionResult'] == 'PASS'
    assert report['HyperVFeatureState'] == 'EnablePending'
    assert report['ConfigurationResult'] == 'BLOCKED'


@pytest.mark.parametrize('mode', ['memory-zero','drive-zero','inventory-empty','route-empty','broad-route','iso-present'])
def test_resource_iso_and_empty_inventory_observations_have_no_provisioning_verdict(mode):
    report = run_report(mode)
    assert report['CollectionResult'] == 'PASS'
    assert report['NetworkReadiness'] == 'BLOCKED'
    if mode == 'memory-zero': assert report['FreeRAM_GB'] == 0
    if mode == 'drive-zero': assert report['TargetDriveFreeBytes'] == 0
    if mode == 'inventory-empty': assert report['ExistingSOCVMs'] == report['ExistingVMSwitches'] == []
    if mode == 'broad-route': assert 'NOT VERIFIED' in report['RouteCoverage']
    if mode == 'iso-present': assert report['UbuntuIsoExists'] is report['KaliIsoExists'] is True


def test_prerequisite_source_has_only_reviewed_read_commands():
    env = {**os.environ, 'SOC_PREREQ_TEST_SCRIPT': str(SCRIPT)}
    code = r'''
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_PREREQ_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$names=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()}|Where-Object{$_}|Sort-Object -Unique)
@{errors=@($errors).Count;commands=$names}|ConvertTo-Json -Compress
'''
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', code],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['errors'] == 0
    assert set(data['commands']) <= {
        'Read-Observation','Merge-QueryResults','Get-CimInstance','Get-Service',
        'Get-WindowsOptionalFeature','Get-PSDrive','Get-NetIPAddress','Get-NetRoute',
        'Get-VMSwitch','Get-VM','Test-Path','Join-Path','Split-Path','Select-Object',
        'Where-Object','Measure-Object','ForEach-Object',
    }
