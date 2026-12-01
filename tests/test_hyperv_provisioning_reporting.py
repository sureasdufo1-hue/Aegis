"""Synthetic provider regression only: never invokes live Hyper-V or VM writes."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'infrastructure/hyper-v/03_provision_vms.ps1'
SHELL = shutil.which('powershell') or shutil.which('pwsh')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell unavailable')
TOKEN = '([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'

HARNESS = r'''
$ErrorActionPreference='Stop'
$global:SocProvisionMutations=[Collections.Generic.List[object]]::new()
$global:SocProvisionMediaCalls=[Collections.Generic.List[object]]::new()
$global:SocProvisionReadCalls=0
$global:SocProvisionRows=@{}
$global:SocProvisionAdapters=@{}
foreach($spec in @(@('soc-gateway',1,1GB),@('soc-victim',2,4GB),@('soc-sensor',4,8GB),@('soc-attacker',2,4GB))){
    $name=$spec[0]
    $global:SocProvisionRows[$name]=[pscustomobject]@{Name=$name;Id=('SYNTHETIC-'+$name);State='Saved';Generation=2;ProcessorCount=$spec[1];MemoryStartup=$spec[2];MemoryAssigned=0}
}
foreach($spec in @(@('soc-gateway','nic-mgmt','soc-vsw-mgmt'),@('soc-gateway','nic-attack','soc-vsw-attack'),@('soc-gateway','nic-victim','soc-vsw-victim'),@('soc-victim','nic-victim','soc-vsw-victim'),@('soc-sensor','nic-mgmt','soc-vsw-mgmt'),@('soc-sensor','nic-monitor','soc-vsw-victim'),@('soc-attacker','nic-attack','soc-vsw-attack'))){
    $global:SocProvisionAdapters[$spec[0]]+=@([pscustomobject]@{VMName=$spec[0];Name=$spec[1];SwitchName=$spec[2];MacAddress='00155D000001';PortMirroringMode='None'})
}
switch($env:SOC_PROVISION_MODE){
    'disconnected' {foreach($items in $global:SocProvisionAdapters.Values){foreach($nic in $items){$nic.SwitchName=$null}}}
    'wrong-generation' {$global:SocProvisionRows['soc-sensor'].Generation=1}
    'wrong-cpu' {$global:SocProvisionRows['soc-sensor'].ProcessorCount=1}
    'wrong-ram' {$global:SocProvisionRows['soc-sensor'].MemoryStartup=8GB+1}
    'missing-hardware' {$global:SocProvisionRows['soc-sensor'].PSObject.Properties.Remove('MemoryStartup')}
    'missing-id' {$global:SocProvisionRows['soc-sensor'].Id=''}
    'nameless-vm' {$global:SocProvisionRows['soc-sensor'].Name=$null}
    'wrong-nic-name' {$global:SocProvisionAdapters['soc-sensor'][1].Name='wrong-monitor'}
    'extra-nic' {$global:SocProvisionAdapters['soc-sensor']+=@([pscustomobject]@{Name='extra';SwitchName='soc-vsw-victim'})}
    'duplicate-nic' {$global:SocProvisionAdapters['soc-sensor'][1].Name='nic-mgmt'}
    'wrong-binding' {$global:SocProvisionAdapters['soc-sensor'][1].SwitchName='soc-vsw-mgmt'}
    'missing-binding-metadata' {$global:SocProvisionAdapters['soc-sensor'][1].PSObject.Properties.Remove('SwitchName')}
    'nameless-nic' {$global:SocProvisionAdapters['soc-sensor'][1].Name=$null}
}
if($env:SOC_PROVISION_MODE -in @('missing-sensor','missing-sensor-iso','wrong-ubuntu-iso','hash-denied','hash-empty','hash-null','hash-malformed','hash-wrong-algorithm','hash-wrong-path','iso-preflight-denied','orphan-directory','creation-error')){
    $global:SocProvisionRows.Remove('soc-sensor');$global:SocProvisionAdapters.Remove('soc-sensor')
}
if($env:SOC_PROVISION_MODE -eq 'missing-attacker-iso'){
    $global:SocProvisionRows.Remove('soc-attacker');$global:SocProvisionAdapters.Remove('soc-attacker')
}
if($env:SOC_PROVISION_MODE -eq 'missing-with-existing-drift'){
    $global:SocProvisionRows.Remove('soc-sensor');$global:SocProvisionAdapters.Remove('soc-sensor');$global:SocProvisionRows['soc-victim'].Generation=1
}
$global:SocProvisionBefore=@{VMs=@($global:SocProvisionRows.Values);NICs=$global:SocProvisionAdapters}|ConvertTo-Json -Depth 8 -Compress
function Get-VM {
    [CmdletBinding()]param()
    $global:SocProvisionReadCalls++
    if($env:SOC_PROVISION_MODE -eq 'vm-denied'){throw 'SYNTHETIC VM query denied'}
    if($env:SOC_PROVISION_MODE -eq 'vm-provider-missing'){throw [Management.Automation.CommandNotFoundException]::new('SYNTHETIC VM provider missing')}
    @($global:SocProvisionRows.Values)
}
function Get-VMSwitch {
    [CmdletBinding()]param()
    $global:SocProvisionReadCalls++
    if($env:SOC_PROVISION_MODE -eq 'switch-denied'){throw 'SYNTHETIC switch query denied'}
    if($env:SOC_PROVISION_MODE -eq 'missing-switch'){return}
    [pscustomobject]@{Name='soc-vsw-mgmt';SwitchType='Internal'}
    [pscustomobject]@{Name='soc-vsw-attack';SwitchType='Private'}
    [pscustomobject]@{Name='soc-vsw-victim';SwitchType=$(if($env:SOC_PROVISION_MODE -eq 'wrong-switch-type'){'Internal'}else{'Private'})}
}
function Get-VMNetworkAdapter {
    [CmdletBinding()]param([string]$VMName)
    $global:SocProvisionReadCalls++
    if($env:SOC_PROVISION_MODE -eq 'nic-denied'){throw 'SYNTHETIC NIC query denied'}
    @($global:SocProvisionAdapters[$VMName])
}
function Record-Mutation {
    param([string]$Command,[string]$VMName)
    $allowed=if($env:SOC_PROVISION_MODE -eq 'missing-attacker-iso'){'soc-attacker'}else{'soc-sensor'}
    if($VMName -ne $allowed -or $env:SOC_PROVISION_MODE -notin @('missing-sensor','missing-sensor-iso','missing-attacker-iso','creation-error')){throw 'Fixture refuses mutation of any preexisting VM'}
    $global:SocProvisionMutations.Add([pscustomobject]@{Command=$Command;VMName=$VMName;ReadsBeforeMutation=$global:SocProvisionReadCalls})
}
function New-Item {
    [CmdletBinding()]param([string]$ItemType,[string]$Path)
    Record-Mutation 'New-Item' ([IO.Path]::GetFileName($Path))
}
function New-VM {
    [CmdletBinding()]param([string]$Name,[int]$Generation,[long]$MemoryStartupBytes,[string]$NewVHDPath,[long]$NewVHDSizeBytes,[string]$Path)
    Record-Mutation 'New-VM' $Name
    if($env:SOC_PROVISION_MODE -eq 'creation-error'){throw 'SYNTHETIC creation failure; preserve partial resources'}
    $global:SocProvisionRows[$Name]=[pscustomobject]@{Name=$Name;Id='SYNTHETIC-NEW';State='Off';Generation=$Generation;ProcessorCount=1;MemoryStartup=$MemoryStartupBytes}
    $global:SocProvisionAdapters[$Name]=@([pscustomobject]@{VMName=$Name;Name='Network Adapter';SwitchName=$null;MacAddress='00155D000002';PortMirroringMode='None'})
}
function Set-VMProcessor {
    [CmdletBinding()]param([string]$VMName,[int]$Count)
    Record-Mutation 'Set-VMProcessor' $VMName;$global:SocProvisionRows[$VMName].ProcessorCount=$Count
}
function Set-VMMemory {
    [CmdletBinding()]param([string]$VMName,[bool]$DynamicMemoryEnabled)
    Record-Mutation 'Set-VMMemory' $VMName
}
function Rename-VMNetworkAdapter {
    [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$InputObject,[string]$NewName)
    process{Record-Mutation 'Rename-VMNetworkAdapter' $InputObject.VMName;$InputObject.Name=$NewName}
}
function Connect-VMNetworkAdapter {
    [CmdletBinding()]param([string]$VMName,[string]$Name,[string]$SwitchName)
    Record-Mutation 'Connect-VMNetworkAdapter' $VMName
    @($global:SocProvisionAdapters[$VMName]|Where-Object Name -eq $Name)[0].SwitchName=$SwitchName
}
function Add-VMNetworkAdapter {
    [CmdletBinding()]param([string]$VMName,[string]$Name,[string]$SwitchName)
    Record-Mutation 'Add-VMNetworkAdapter' $VMName
    $global:SocProvisionAdapters[$VMName]+=@([pscustomobject]@{VMName=$VMName;Name=$Name;SwitchName=$SwitchName;MacAddress='00155D000003';PortMirroringMode='None'})
}
function Add-VMDvdDrive {
    [CmdletBinding()]param([string]$VMName,[string]$Path)
    Record-Mutation 'Add-VMDvdDrive' $VMName
}
function Set-VMFirmware {
    [CmdletBinding()]param([string]$VMName,[string]$EnableSecureBoot,[string]$SecureBootTemplate)
    Record-Mutation 'Set-VMFirmware' $VMName
}
function Test-Path {
    [CmdletBinding()]param([string]$LiteralPath,[string]$PathType)
    $global:SocProvisionMediaCalls.Add([pscustomobject]@{Command='Test-Path';Path=$LiteralPath})
    if($env:SOC_PROVISION_MODE -eq 'unused-media-reads-forbidden'){throw 'No media query is allowed for existing VMs'}
    if($env:SOC_PROVISION_MODE -eq 'missing-attacker-iso' -and $LiteralPath -notlike '*kali-linux-2026.2-installer-amd64.iso'){throw 'Unused Ubuntu media must not be queried'}
    if($env:SOC_PROVISION_MODE -eq 'iso-preflight-denied'){throw 'SYNTHETIC ISO metadata denied'}
    return ($env:SOC_PROVISION_MODE -in @('missing-sensor-iso','missing-attacker-iso','wrong-ubuntu-iso','hash-denied','hash-empty','hash-null','hash-malformed','hash-wrong-algorithm','hash-wrong-path'))
}
function Get-FileHash {
    [CmdletBinding()]param([string]$LiteralPath,[string]$Algorithm)
    if(-not $LiteralPath.StartsWith($env:SOC_PROVISION_ISOROOT,[StringComparison]::OrdinalIgnoreCase) -or $Algorithm -ne 'SHA256'){throw 'SYNTHETIC fixture refuses a real/unspecified hash read'}
    $global:SocProvisionMediaCalls.Add([pscustomobject]@{Command='Get-FileHash';Path=$LiteralPath})
    if($env:SOC_PROVISION_MODE -eq 'unused-media-reads-forbidden'){throw 'No hash read is allowed for existing VMs'}
    if($env:SOC_PROVISION_MODE -eq 'hash-denied'){throw [UnauthorizedAccessException]::new('SYNTHETIC hash read denied')}
    if($env:SOC_PROVISION_MODE -eq 'hash-empty'){return}
    $hash=if($LiteralPath -like '*kali-linux-2026.2-installer-amd64.iso'){'6dbefacc95e3b556c19c48e8bae39b8b505e2d3a1aba0bfb7ab62b036c3d2ba3'}else{'9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0'}
    if($env:SOC_PROVISION_MODE -eq 'wrong-ubuntu-iso'){$hash='e907d92eeec9df64163a7e454cbc8d7755e8ddc7ed42f99dbc80c40f1a138433'}
    $hash=if($env:SOC_PROVISION_MODE -eq 'hash-null'){$null}elseif($env:SOC_PROVISION_MODE -eq 'hash-malformed'){'not-a-digest'}else{$hash.ToUpperInvariant()}
    [pscustomobject]@{Algorithm=$(if($env:SOC_PROVISION_MODE -eq 'hash-wrong-algorithm'){'SHA1'}else{'SHA256'});Hash=$hash;Path=$(if($env:SOC_PROVISION_MODE -eq 'hash-wrong-path'){Join-Path $env:SOC_PROVISION_ISOROOT 'different.iso'}else{$LiteralPath})}
}
$params=@{VmRootPath=$env:SOC_PROVISION_VMROOT;IsoRootPath=$env:SOC_PROVISION_ISOROOT}
if($env:SOC_PROVISION_FLAG -eq 'Preview'){$params.Preview=$true}
if($env:SOC_PROVISION_FLAG -eq 'WhatIf'){$params.WhatIf=$true}
if($env:SOC_PROVISION_MAC){$params.MacMapPath=$env:SOC_PROVISION_MAC}
$reports=@(& $env:SOC_PROVISION_SCRIPT @params)
if($reports.Count -ne 1){throw 'Expected exactly one structured report; no process exit or incidental outputs'}
$reports[0].DataProvenance='SYNTHETIC_PROVIDER_FIXTURE'
@{report=$reports[0];mutations=@($global:SocProvisionMutations.ToArray());media_calls=@($global:SocProvisionMediaCalls.ToArray());read_calls=$global:SocProvisionReadCalls;before=$global:SocProvisionBefore;after=(@{VMs=@($global:SocProvisionRows.Values);NICs=$global:SocProvisionAdapters}|ConvertTo-Json -Depth 8 -Compress)}|ConvertTo-Json -Depth 14 -Compress
'''


@pytest.fixture
def copied_source(tmp_path):
    # Only an ignored synthetic copy has its token guard replaced. Never edit the
    # real script or use a fixture override that could call the actual provider.
    assert tmp_path.resolve().is_relative_to((ROOT / 'runtime').resolve())
    copied_root = tmp_path / 'synthetic-repo'
    path = copied_root / 'infrastructure/hyper-v/03_provision_vms.ps1'
    path.parent.mkdir(parents=True)
    source = SOURCE.read_text(encoding='utf-8')
    assert source.count(TOKEN) == 1
    path.write_text(source.replace(TOKEN, '$true'), encoding='utf-8')
    (copied_root / 'runtime').mkdir()
    return copied_root, path


def run_report(copied_source, mode='matching', flag='', mac_path=None):
    root, path = copied_source
    env = {**os.environ, 'SOC_PROVISION_SCRIPT': str(path), 'SOC_PROVISION_MODE': mode,
           'SOC_PROVISION_FLAG': flag, 'SOC_PROVISION_VMROOT': str(root / 'synthetic-vms'),
           'SOC_PROVISION_ISOROOT': str(root / 'synthetic-isos'), 'SOC_PROVISION_MAC': str(mac_path) if mac_path else ''}
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', HARNESS],
                          env=env, capture_output=True, text=True, encoding='utf-8', timeout=35)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    report = data['report']
    assert report['DataProvenance'] == 'SYNTHETIC_PROVIDER_FIXTURE'
    assert report['OverallResult'] == 'BLOCKED' and report['Pass'] is False
    assert report['PacketVisibility'] == report['GuestBoot'] == report['GuestOSInstallation'] == 'NOT VERIFIED'
    return data


def test_matching_saved_vms_are_inspected_preserved_and_not_runtime_pass(copied_source):
    data = run_report(copied_source)
    assert data['report']['ConfigurationResult'] == 'PASS'
    assert data['read_calls'] == 6 and len(data['report']['ExistingVMs']) == 4
    assert data['mutations'] == [] and data['before'] == data['after']
    assert data['media_calls'] == [] and data['report']['MediaVerification'] == []
    assert all(vm['State'] == 'Saved' for vm in data['report']['ExistingVMs'])
    assert all('Mirroring' not in check['Id'] for check in data['report']['Checks'])


def test_four_vms_and_seven_disconnected_nics_fail_without_modification(copied_source):
    data = run_report(copied_source, 'disconnected')
    assert data['report']['ConfigurationResult'] == 'FAIL'
    assert len([c for c in data['report']['Checks'] if c['Id'].startswith('NIC:') and c['Result'] == 'FAIL']) == 7
    assert data['mutations'] == [] and data['before'] == data['after']


@pytest.mark.parametrize('mode', ['wrong-generation','wrong-cpu','wrong-ram','wrong-nic-name',
                                 'extra-nic','duplicate-nic','wrong-binding','wrong-switch-type','missing-switch'])
def test_observed_configuration_mismatches_fail_before_any_write(copied_source, mode):
    data = run_report(copied_source, mode)
    assert data['report']['ConfigurationResult'] == 'FAIL'
    assert data['mutations'] == [] and data['before'] == data['after']


@pytest.mark.parametrize('mode', ['vm-denied','vm-provider-missing','switch-denied','nic-denied',
                                 'nameless-vm','nameless-nic','missing-hardware','missing-id','missing-binding-metadata'])
def test_query_or_metadata_errors_are_blocked_not_invented_missing_or_pass(copied_source, mode):
    data = run_report(copied_source, mode)
    assert data['report']['ConfigurationResult'] == 'BLOCKED'
    assert data['mutations'] == [] and data['before'] == data['after']


@pytest.mark.parametrize('flag', ['Preview','WhatIf'])
def test_preview_and_whatif_are_design_only_with_no_provider_or_file_writes(copied_source, flag):
    data = run_report(copied_source, flag=flag)
    assert data['read_calls'] == 0 and data['mutations'] == []
    assert data['media_calls'] == [] and data['report']['MediaVerification'] == []
    assert data['report']['ConfigurationResult'] == 'BLOCKED' and data['report']['Preview'] is True


def test_nonadmin_guard_returns_one_blocked_report_without_query(copied_source):
    _, path = copied_source
    path.write_text(path.read_text(encoding='utf-8').replace('$isAdmin=$true', '$isAdmin=$false'), encoding='utf-8')
    data = run_report(copied_source)
    assert data['report']['ConfigurationResult'] == 'BLOCKED'
    assert data['read_calls'] == 0 and data['mutations'] == [] and data['report']['Queries'] == []


def test_only_absent_vm_is_created_in_synthetic_provider_after_complete_preflight(copied_source):
    data = run_report(copied_source, 'missing-sensor')
    assert data['report']['ConfigurationResult'] == 'PASS', data['report']['Error']
    assert data['mutations'] and all(row['VMName'] == 'soc-sensor' for row in data['mutations'])
    assert data['report']['MissingVMs'] == [] and len(data['report']['ExistingVMs']) == 4
    assert not any(row['Command'] == 'Get-FileHash' for row in data['media_calls'])
    assert data['report']['MediaVerification'][0]['Result'] == 'BLOCKED'
    assert data['report']['MediaVerification'][0]['SelectedForAttachment'] is False
    assert data['mutations'][0]['ReadsBeforeMutation'] >= 5
    before, after = json.loads(data['before']), json.loads(data['after'])
    assert {v['Name']: v for v in before['VMs']} == {v['Name']: v for v in after['VMs'] if v['Name'] != 'soc-sensor'}
    assert not any('Mirroring' in row['Command'] for row in data['mutations'])


def test_preexisting_hardware_drift_blocks_all_new_vm_writes(copied_source):
    data = run_report(copied_source, 'missing-with-existing-drift')
    assert data['report']['ConfigurationResult'] == 'FAIL' and data['mutations'] == []


def test_iso_for_new_generation_two_vm_adds_dvd_without_touching_existing_vms(copied_source):
    data = run_report(copied_source, 'missing-sensor-iso')
    assert data['report']['ConfigurationResult'] == 'PASS', data['report']['Error']
    assert [row['VMName'] for row in data['mutations'] if row['Command'] == 'Add-VMDvdDrive'] == ['soc-sensor']
    assert all(row['VMName'] == 'soc-sensor' for row in data['mutations'])
    media = data['report']['MediaVerification']
    assert len(media) == 1 and media[0]['Role'] == 'Ubuntu' and media[0]['Result'] == 'PASS'
    assert media[0]['ActualSHA256'] == media[0]['ExpectedSHA256'] == '9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0'
    assert media[0]['SourceURL'] == 'https://releases.ubuntu.com/22.04.5/SHA256SUMS'


def test_iso_query_failure_stops_before_creating_any_directory_or_vm(copied_source):
    data = run_report(copied_source, 'iso-preflight-denied')
    assert data['report']['ConfigurationResult'] == 'BLOCKED' and data['mutations'] == []
    assert data['report']['PreflightResult'] == 'BLOCKED'


def test_wrong_release_with_approved_filename_fails_before_new_vm_or_directory(copied_source):
    data = run_report(copied_source, 'wrong-ubuntu-iso')
    report = data['report']
    assert report['ConfigurationResult'] == report['PreflightResult'] == 'FAIL'
    assert data['mutations'] == [] and data['before'] == data['after']
    media = report['MediaVerification'][0]
    assert media['Path'].endswith('ubuntu-22.04.5-live-server-amd64.iso')
    assert media['ActualSHA256'] == 'e907d92eeec9df64163a7e454cbc8d7755e8ddc7ed42f99dbc80c40f1a138433'
    assert media['HashQueryResult'] == 'PASS' and media['Result'] == 'FAIL'
    assert media['SelectedForAttachment'] is False


def test_only_selected_kali_is_verified_and_unused_ubuntu_is_not_read(copied_source):
    data = run_report(copied_source, 'missing-attacker-iso')
    assert data['report']['ConfigurationResult'] == 'PASS', data['report']['Error']
    assert all(row['VMName'] == 'soc-attacker' for row in data['mutations'])
    assert all(row['Path'].endswith('kali-linux-2026.2-installer-amd64.iso') for row in data['media_calls'])
    media = data['report']['MediaVerification'][0]
    assert media['Role'] == 'Kali' and media['Result'] == 'PASS'
    assert media['ActualSHA256'] == media['ExpectedSHA256'] == '6dbefacc95e3b556c19c48e8bae39b8b505e2d3a1aba0bfb7ab62b036c3d2ba3'
    assert media['SourceURL'] == 'https://cdimage.kali.org/kali-2026.2/SHA256SUMS'


@pytest.mark.parametrize('mode', ['hash-denied','hash-empty','hash-null','hash-malformed','hash-wrong-algorithm','hash-wrong-path'])
def test_hash_query_or_required_metadata_failure_blocks_before_any_write(copied_source, mode):
    data = run_report(copied_source, mode)
    report = data['report']
    assert report['ConfigurationResult'] == report['PreflightResult'] == 'BLOCKED'
    assert data['mutations'] == [] and data['before'] == data['after']
    media = report['MediaVerification'][0]
    assert media['Result'] == media['HashQueryResult'] == 'BLOCKED'
    assert media['ActualSHA256'] is None and media['SelectedForAttachment'] is False and media['Error']


def test_existing_exact_vms_do_not_read_or_authenticate_any_media(copied_source):
    data = run_report(copied_source, 'unused-media-reads-forbidden')
    assert data['report']['ConfigurationResult'] == 'PASS'
    assert data['report']['MediaVerification'] == [] and data['media_calls'] == []


def test_orphaned_disk_directory_is_preserved_without_creation(copied_source):
    root, _ = copied_source
    folder = root / 'synthetic-vms/soc-sensor'
    folder.mkdir(parents=True)
    disk = folder / 'soc-sensor.vhdx'
    disk.write_bytes(b'synthetic orphan disk fixture')
    data = run_report(copied_source, 'orphan-directory')
    assert data['report']['ConfigurationResult'] == 'BLOCKED' and data['mutations'] == []
    assert disk.read_bytes() == b'synthetic orphan disk fixture'


def test_creation_failure_returns_blocked_without_cleanup_or_incidental_exit(copied_source):
    data = run_report(copied_source, 'creation-error')
    assert data['report']['ConfigurationResult'] == 'BLOCKED' and data['report']['Error']
    assert data['report']['Changes'][-1]['Result'] == 'FAIL'
    assert [row['Command'] for row in data['mutations']] == ['New-Item','New-VM']


def test_legacy_docs_mac_csv_is_refused_before_provider_queries(copied_source):
    root, _ = copied_source
    target = root / 'docs/04-deployment/hyperv-mac-map.csv'
    target.parent.mkdir(parents=True)
    target.write_text('preserved historical mapping', encoding='utf-8')
    data = run_report(copied_source, mac_path=target)
    assert data['read_calls'] == 0 and data['report']['ConfigurationResult'] == 'BLOCKED'
    assert target.read_text(encoding='utf-8') == 'preserved historical mapping'


def test_existing_runtime_mac_map_is_not_overwritten(copied_source):
    root, _ = copied_source
    target = root / 'runtime/existing.csv'
    target.write_text('preserved mapping', encoding='utf-8')
    data = run_report(copied_source, mac_path=target)
    assert data['read_calls'] == 0 and data['report']['MacMapResult'] == 'BLOCKED'
    assert target.read_text(encoding='utf-8') == 'preserved mapping'


def test_new_runtime_mac_observation_csv_is_optional_and_not_gate_pass(copied_source):
    root, _ = copied_source
    target = root / 'runtime/new-map.csv'
    data = run_report(copied_source, mac_path=target)
    assert data['report']['ConfigurationResult'] == data['report']['MacMapResult'] == 'PASS'
    assert len(target.read_text(encoding='utf-8').splitlines()) == 8 and data['mutations'] == []


@pytest.mark.skipif(os.name != 'nt', reason='Windows junction fixture')
def test_runtime_mac_export_rejects_junction_ancestor_before_provider_queries(copied_source):
    root, _ = copied_source
    outside = root / 'synthetic-outside-runtime'
    outside.mkdir()
    link = root / 'runtime/junction'
    env = {**os.environ, 'SOC_FIXTURE_JUNCTION': str(link), 'SOC_FIXTURE_TARGET': str(outside)}
    setup = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
                            'New-Item -ItemType Junction -Path $env:SOC_FIXTURE_JUNCTION -Target $env:SOC_FIXTURE_TARGET -ErrorAction Stop | Out-Null'],
                           env=env, capture_output=True, text=True, timeout=30)
    assert setup.returncode == 0, setup.stderr
    data = run_report(copied_source, mac_path=link / 'rejected.csv')
    assert data['report']['ConfigurationResult'] == 'BLOCKED' and data['read_calls'] == 0
    assert not (outside / 'rejected.csv').exists()


def test_source_ast_has_no_vm_start_delete_merge_or_unguarded_provider_paths():
    env = {**os.environ, 'SOC_PROVISION_SCRIPT': str(SOURCE)}
    code = r'''
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_PROVISION_SCRIPT,[ref]$tokens,[ref]$errors)
$commands=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()}|Where-Object{$_}|Sort-Object -Unique)
@{errors=@($errors).Count;commands=$commands;exits=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.ExitStatementAst]},$true)).Count}|ConvertTo-Json -Compress
'''
    proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', code], env=env,
                          capture_output=True, text=True, encoding='utf-8', timeout=30)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['errors'] == data['exits'] == 0
    assert set(data['commands']) <= {
        'Assert-NoReparsePath','Read-Inventory','Add-Check','Inspect-Layout','Get-VM','Get-VMSwitch',
        'Get-VMNetworkAdapter','Select-Object','Where-Object','ForEach-Object','Join-Path','Get-Command',
        'New-Item','New-VM','Set-VMProcessor','Set-VMMemory','Rename-VMNetworkAdapter',
        'Connect-VMNetworkAdapter','Add-VMNetworkAdapter','Add-VMDvdDrive','Set-VMFirmware',
        'Test-Path','Get-FileHash','Out-Null','ConvertTo-Csv',
    }
