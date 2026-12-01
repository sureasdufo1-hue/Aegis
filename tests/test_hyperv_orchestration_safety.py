"""Exercise script boundaries with synthetic cmdlets; never contact Hyper-V."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'infrastructure/hyper-v'
MIRROR = SCRIPTS / '02_configure_port_mirroring.ps1'
DEPLOY = SCRIPTS / 'deploy_all.ps1'
SHELL = shutil.which('pwsh') or shutil.which('powershell')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell is required for mocked script tests')


def run_ps(command, **settings):
    proc = subprocess.run(
        [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command],
        env={**os.environ, **{key: str(value) for key, value in settings.items()}},
        capture_output=True, text=True, encoding='utf-8', timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line.removeprefix('SOC_TEST_JSON:') for line in proc.stdout.splitlines()
             if line.startswith('SOC_TEST_JSON:')]
    assert len(lines) == 1, proc.stdout
    return json.loads(lines[0])


MIRROR_FIXTURE = r'''
$global:socTestWrites = [System.Collections.Generic.List[object]]::new()
function Get-VMSwitch {
    [CmdletBinding()] param([string]$Name)
    if ($env:SOC_TEST_MODE -eq 'denied') { throw 'synthetic access denied' }
    if ($env:SOC_TEST_MODE -eq 'missing-switch') { return }
    $type = if ($Name -eq 'soc-vsw-victim') {'Private'} else {'Internal'}
    if ($env:SOC_TEST_MODE -eq 'wrong-switch-type') {$type='External'}
    $switchRecord=[pscustomobject]@{Name=$Name;SwitchType=$type}
    switch ($env:SOC_TEST_MODE) {
        'missing-switch-name' {$switchRecord.PSObject.Properties.Remove('Name')}
        'blank-switch-name' {$switchRecord.Name=' '}
        'missing-switch-type' {$switchRecord.PSObject.Properties.Remove('SwitchType')}
        'null-switch-type' {$switchRecord.SwitchType=$null}
    }
    $switchRecord
}
function Get-VMNetworkAdapter {
    [CmdletBinding()] param([string]$VMName)
    if ($env:SOC_TEST_MODE -eq 'denied') { throw 'synthetic access denied' }
    if ($env:SOC_TEST_MODE -eq 'verify-denied' -and $global:socTestWrites.Count -eq 2) {throw 'synthetic verify denied'}
    if ($VMName -eq 'soc-victim') {
        $name=if ($env:SOC_TEST_MODE -eq 'wrong-source-name') {'nic-other'} else {'nic-victim'}
        $mode=if (@($global:socTestWrites | Where-Object VM -eq 'soc-victim').Count) {'Source'} else {'None'}
        if ($env:SOC_TEST_MODE -eq 'wrong-source-mode') {$mode='Destination'}
        if ($env:SOC_TEST_MODE -eq 'ignored-setter') {$mode='None'}
        $switch=if ($env:SOC_TEST_MODE -eq 'disconnected') {$null} else {'soc-vsw-victim'}
        $adapter=[pscustomobject]@{VMName=$VMName;Name=$name;SwitchName=$switch;PortMirroringMode=$mode}
        switch ($env:SOC_TEST_MODE) {
            'missing-adapter-name' {$adapter.PSObject.Properties.Remove('Name')}
            'blank-adapter-name' {$adapter.Name=' '}
            'missing-switch-binding' {$adapter.PSObject.Properties.Remove('SwitchName')}
            'missing-mirror-mode' {$adapter.PSObject.Properties.Remove('PortMirroringMode')}
            'null-mirror-mode' {$adapter.PortMirroringMode=$null}
            'post-missing-mode' {if ($global:socTestWrites.Count -eq 2) {$adapter.PSObject.Properties.Remove('PortMirroringMode')}}
        }
        $adapter
        if ($env:SOC_TEST_MODE -eq 'extra-source-nic') {
            [pscustomobject]@{VMName=$VMName;Name='nic-mgmt';SwitchName='soc-vsw-mgmt';PortMirroringMode='None'}
        }
    } elseif ($VMName -eq 'soc-sensor') {
        $mode=if (@($global:socTestWrites | Where-Object VM -eq 'soc-sensor').Count) {'Destination'} else {'None'}
        if ($env:SOC_TEST_MODE -eq 'wrong-monitor-mode') {$mode='Source'}
        $switch=if ($env:SOC_TEST_MODE -eq 'wrong-monitor-switch') {'soc-vsw-mgmt'} else {'soc-vsw-victim'}
        $monitor=[pscustomobject]@{VMName=$VMName;Name='nic-monitor';SwitchName=$switch;PortMirroringMode=$mode}
        $monitor
        if ($env:SOC_TEST_MODE -eq 'duplicate-monitor') {$monitor}
        $mgmtMode=if ($env:SOC_TEST_MODE -eq 'wrong-management-mode' -or
            ($env:SOC_TEST_MODE -eq 'changed-management' -and $global:socTestWrites.Count -eq 2)) {'Destination'} else {'None'}
        $mgmtSwitch=if ($env:SOC_TEST_MODE -eq 'wrong-management-switch') {'soc-vsw-victim'} else {'soc-vsw-mgmt'}
        [pscustomobject]@{VMName=$VMName;Name='nic-mgmt';SwitchName=$mgmtSwitch;PortMirroringMode=$mgmtMode}
    } else {throw 'unexpected guest query'}
}
function Set-VMNetworkAdapter {
    [CmdletBinding()] param([string]$VMName,[string]$Name,[string]$PortMirroring)
    if ($env:SOC_TEST_MODE -eq 'apply-failure' -and $global:socTestWrites.Count -eq 1) {throw 'synthetic setter failed'}
    $global:socTestWrites.Add([pscustomobject]@{VM=$VMName;Name=$Name;Mode=$PortMirroring})
}
$arguments=@{}
if ($env:SOC_TEST_WHATIF -eq 'yes') {$arguments.WhatIf=$true}
$report=& $env:SOC_TEST_SCRIPT @arguments
'SOC_TEST_JSON:' + (@{Report=$report;Writes=@($global:socTestWrites.ToArray())} | ConvertTo-Json -Depth 10 -Compress)
'''


def mirror_report(mode='valid', whatif=False):
    return run_ps(MIRROR_FIXTURE, SOC_TEST_SCRIPT=MIRROR, SOC_TEST_MODE=mode,
                  SOC_TEST_WHATIF='yes' if whatif else 'no')


def test_exact_mirror_targets_requeried_configuration_is_not_runtime_pass():
    result = mirror_report()
    report = result['Report']
    assert result['Writes'] == [
        {'VM': 'soc-victim', 'Name': 'nic-victim', 'Mode': 'Source'},
        {'VM': 'soc-sensor', 'Name': 'nic-monitor', 'Mode': 'Destination'},
    ]
    assert report['PreflightResult'] == report['ConfigurationResult'] == 'PASS'
    assert report['OverallResult'] == 'BLOCKED'
    assert report['PrerequisiteVerification'] == report['SensorNoIPVerification'] == report['PacketVisibility'] == 'NOT VERIFIED'
    assert len(report['Before']) == len(report['After']) == 3


@pytest.mark.parametrize('mode', [
    'wrong-source-name', 'extra-source-nic', 'disconnected', 'wrong-monitor-switch',
    'duplicate-monitor', 'wrong-management-mode', 'wrong-management-switch',
    'wrong-source-mode', 'wrong-monitor-mode', 'wrong-switch-type', 'missing-switch',
])
def test_known_bad_preconditions_never_mutate(mode):
    result = mirror_report(mode)
    assert result['Writes'] == []
    assert result['Report']['PreflightResult'] == 'FAIL'
    assert result['Report']['ConfigurationResult'] == 'FAIL'
    assert result['Report']['OverallResult'] == 'BLOCKED'


def test_mirror_whatif_does_not_apply_or_certify_configuration():
    result = mirror_report(whatif=True)
    assert result['Writes'] == []
    assert result['Report']['ConfigurationResult'] == result['Report']['OverallResult'] == 'BLOCKED'


@pytest.mark.parametrize('mode', [
    'missing-adapter-name', 'blank-adapter-name', 'missing-switch-binding',
    'missing-mirror-mode', 'null-mirror-mode', 'missing-switch-name',
    'blank-switch-name', 'missing-switch-type', 'null-switch-type',
])
def test_missing_metadata_is_unknown_instead_of_an_observed_failure(mode):
    result = mirror_report(mode)
    assert result['Writes'] == []
    assert result['Report']['PreflightResult'] == result['Report']['ConfigurationResult'] == 'BLOCKED'
    assert result['Report']['OverallResult'] == 'BLOCKED'


def test_post_apply_missing_metadata_remains_unverified():
    result = mirror_report('post-missing-mode')
    assert len(result['Writes']) == 2
    assert result['Report']['ConfigurationResult'] == result['Report']['OverallResult'] == 'BLOCKED'


@pytest.mark.parametrize('mode', ['denied', 'verify-denied', 'apply-failure'])
def test_query_or_apply_failure_cannot_claim_success(mode):
    result = mirror_report(mode)
    assert result['Report']['ConfigurationResult'] == result['Report']['OverallResult'] == 'BLOCKED'
    if mode == 'denied':
        assert result['Writes'] == []
    else:
        assert len(result['Writes']) == (1 if mode == 'apply-failure' else 2)


@pytest.mark.parametrize('mode', ['ignored-setter', 'changed-management'])
def test_failed_postcondition_is_not_hidden_by_successful_setters(mode):
    result = mirror_report(mode)
    assert result['Report']['ConfigurationResult'] == 'FAIL'
    assert result['Report']['OverallResult'] == 'BLOCKED'


DEPLOY_RUNNER = r'''
$global:stages=[System.Collections.Generic.List[string]]::new()
function Start-VM {throw 'real provider must never be called'}
function Get-VM {throw 'real provider must never be called'}
function Get-VMSwitch {throw 'real provider must never be called'}
function Set-VMNetworkAdapter {throw 'real provider must never be called'}
$arguments=@{}
switch ($env:SOC_TEST_ARGUMENT) {
    'dryrun' {$arguments.DryRun=$true}
    'whatif' {$arguments.WhatIf=$true}
    'start' {$arguments.StartVMs=$true}
}
$report=& $env:SOC_TEST_SCRIPT @arguments
'SOC_TEST_JSON:' + (@{Report=$report;Stages=@($global:stages.ToArray())} | ConvertTo-Json -Depth 10 -Compress)
'''


@pytest.mark.parametrize('argument', ['dryrun', 'whatif', 'start'])
def test_deploy_preview_and_rejected_boot_never_query_or_stage(argument):
    result = run_ps(DEPLOY_RUNNER, SOC_TEST_SCRIPT=DEPLOY, SOC_TEST_ARGUMENT=argument)
    assert result['Stages'] == []
    assert result['Report']['OverallResult'] == 'BLOCKED'
    assert result['Report']['PacketVisibility'] == 'NOT VERIFIED'
    if argument != 'start':
        assert result['Report']['Scope'] == 'design_preview_only'
        assert result['Report']['ExecutionOrder'][2].startswith('STOP: manual Phase 4')


@pytest.mark.parametrize(('phase2', 'phase3', 'stages', 'result2', 'result3'), [
    ('PASS', 'PASS', ['02', '03'], 'PASS', 'PASS'),
    ('FAIL', 'PASS', ['02'], 'FAIL', 'BLOCKED'),
    ('BLOCKED', 'PASS', ['02'], 'BLOCKED', 'BLOCKED'),
    ('legacy', 'PASS', ['02'], 'BLOCKED', 'BLOCKED'),
    ('throw', 'PASS', ['02'], 'BLOCKED', 'BLOCKED'),
    ('PASS', 'FAIL', ['02', '03'], 'PASS', 'FAIL'),
    ('PASS', 'BLOCKED', ['02', '03'], 'PASS', 'BLOCKED'),
    ('PASS', 'legacy', ['02', '03'], 'PASS', 'BLOCKED'),
    ('PASS', 'throw', ['02', '03'], 'PASS', 'BLOCKED'),
])
def test_deploy_staging_stops_at_manual_boundary_and_honors_failure(
        tmp_path, phase2, phase3, stages, result2, result3):
    # The only modified production expression in this isolated fixture removes
    # the admin identity check. Both child scripts are wholly synthetic files.
    source = DEPLOY.read_text(encoding='utf-8-sig')
    identity = '$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
    assert source.count(identity) == 1
    fixture = tmp_path / 'deploy_all.ps1'
    fixture.write_text(source.replace(identity, '$isAdmin = $true'), encoding='utf-8-sig')
    for name, stage, outcome, parameters in [
        ('01_create_vswitches.ps1', '02', phase2, ''),
        ('03_provision_vms.ps1', '03', phase3, 'param($VmRootPath,$IsoRootPath)\n'),
    ]:
        response = ("throw 'synthetic child failure'" if outcome == 'throw' else
                    '[pscustomobject]@{Pass=$true}' if outcome == 'legacy' else
                    f"[pscustomobject]@{{ConfigurationResult='{outcome}';OverallResult='BLOCKED'}}")
        (tmp_path / name).write_text(parameters + f"$global:stages.Add('{stage}')\n" + response, encoding='utf-8-sig')
    result = run_ps(DEPLOY_RUNNER, SOC_TEST_SCRIPT=fixture)
    assert result['Stages'] == stages
    assert result['Report']['Phase2ConfigurationResult'] == result2
    assert result['Report']['Phase3ConfigurationResult'] == result3
    assert result['Report']['OverallResult'] == 'BLOCKED'
    assert result['Report']['PacketVisibility'] == 'NOT VERIFIED'
    assert result['Report']['BlockedPhase'] == (2 if result2 != 'PASS' else 3 if result3 != 'PASS' else 4)


def test_ast_has_no_orchestrated_downstream_scripts_or_provider_mutations():
    result = run_ps(r'''
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:SOC_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$commands=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true) | ForEach-Object {$_.GetCommandName()})
$scripts=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like '*.ps1'},$true) | ForEach-Object {$_.Value})
'SOC_TEST_JSON:' + (@{Errors=@($errors | ForEach-Object Message);Commands=$commands;Scripts=$scripts} | ConvertTo-Json -Depth 5 -Compress)
''', SOC_TEST_SCRIPT=DEPLOY)
    assert result['Errors'] == []
    assert result['Scripts'] == ['01_create_vswitches.ps1', '03_provision_vms.ps1']
    assert not {'Start-VM', 'Set-VMNetworkAdapter', 'Get-VM', 'Get-VMSwitch', 'Get-NetRoute'}.intersection(result['Commands'])
