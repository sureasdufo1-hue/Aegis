"""Preservation collector boundaries; these tests never query live Hyper-V state."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/collect_hyperv_preservation_readonly.ps1'
SHELL = shutil.which('powershell') or shutil.which('pwsh')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell parser/runtime unavailable')


def command(text, **kwargs):
    return subprocess.run(
        [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', text],
        capture_output=True, text=True, encoding='utf-8', timeout=30, **kwargs,
    )


def run_collector(target):
    return subprocess.run(
        [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
         str(SCRIPT), '-OutputDirectory', str(target)],
        capture_output=True, text=True, encoding='utf-8', timeout=30,
    )


def test_preservation_collector_uses_reviewed_queries_and_local_output_only():
    env = {**os.environ, 'SOC_PRESERVATION_TEST_SCRIPT': str(SCRIPT)}
    proc = command(r'''
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_PRESERVATION_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$names=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object {$_.GetCommandName()} | Where-Object {$_} | Sort-Object -Unique)
$members=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true) | ForEach-Object {$_.Member.Extent.Text} | Sort-Object -Unique)
@{errors=@($errors).Count; commands=$names; methods=$members} | ConvertTo-Json -Compress
''', env=env)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['errors'] == 0
    assert set(data['commands']) <= {
        'Get-VM', 'Get-VMCheckpoint', 'Get-VMSnapshot', 'Get-VMHardDiskDrive',
        'Get-VMNetworkAdapter', 'Get-VMSwitch', 'Get-VHD', 'Test-VHD',
        'Get-CimInstance', 'Get-Item', 'Get-ChildItem', 'Get-FileHash',
        'Select-Object', 'Where-Object', 'Sort-Object', 'Measure-Object',
        'Split-Path', 'Join-Path', 'ConvertTo-Json', 'New-Item', 'Out-Null',
        'Read-Observation', 'Write-LocalJson', 'Assert-NoReparsePath',
        'Assert-LabPath', 'Get-LabFileManifest',
    }
    # This is a review guard for .NET calls as well as cmdlets, not a sandbox.
    assert set(data['methods']) <= {
        'GetFullPath', 'TrimEnd', 'StartsWith', 'Exists', 'GetAttributes',
        'GetParent', 'new', 'GetBytes', 'Open', 'Write', 'Dispose',
        'GetCurrent', 'IsInRole', 'ToString', 'Add', 'GetType',
        'GetExtension', 'ToArray', 'Contains', 'ContainsKey',
        'ToLowerInvariant', 'Equals', 'Round', 'Enqueue', 'Dequeue',
    }
    source = SCRIPT.read_text(encoding='utf-8')
    assert '[IO.FileMode]::CreateNew' in source
    assert "readiness_gate = 'BLOCKED'" in source


@pytest.mark.skipif(os.name != 'nt', reason='Windows token check required')
def test_non_admin_preservation_run_stops_before_privileged_queries():
    check = command(r'([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) | ConvertTo-Json')
    assert check.returncode == 0
    if json.loads(check.stdout):
        pytest.skip('Guard test must not execute queries with an administrator token')
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='preservation-collector-nonadmin-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        proc = run_collector(target)
        assert proc.returncode == 2, proc.stderr
        report = json.loads((target / 'inventory.json').read_text(encoding='utf-8-sig'))
        assert report['administrator'] is False
        assert report['collection_status'] == report['readiness_gate'] == 'BLOCKED'
        assert report['observations'] == report['changes'] == []


def test_preservation_output_outside_runtime_is_refused_before_creation():
    # --basetemp may itself be inside runtime; it cannot define "outside".
    outside = (ROOT / '.pytest_tmp').resolve()
    assert outside.is_relative_to(ROOT.resolve())
    assert not outside.is_relative_to((ROOT / 'runtime').resolve())
    outside.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='preservation-outside-', dir=outside) as temp:
        assert Path(temp).resolve().is_relative_to(outside)
        target = Path(temp) / 'must-not-be-created'
        proc = run_collector(target)
        assert proc.returncode != 0 and 'runtime' in proc.stderr.lower()
        assert not target.exists()


def test_preservation_existing_report_is_kept_before_any_query():
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='preservation-collector-existing-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        report = target / 'inventory.json'
        report.write_text('preserved evidence', encoding='utf-8')
        proc = run_collector(target)
        assert proc.returncode != 0
        assert report.read_text(encoding='utf-8') == 'preserved evidence'
        assert not (target / 'started.json').exists()


@pytest.mark.skipif(os.name != 'nt', reason='Windows junction behavior required')
def test_preservation_junction_output_does_not_touch_target(tmp_path):
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='preservation-collector-junction-', dir=runtime) as temp:
        container = Path(temp).resolve()
        assert container.is_relative_to(runtime.resolve())
        junction = container / 'escape'
        destination = tmp_path / 'outside-runtime'
        destination.mkdir()
        env = {**os.environ, 'SOC_TEST_JUNCTION': str(junction),
               'SOC_TEST_JUNCTION_TARGET': str(destination)}
        make = command(r'New-Item -ItemType Junction -Path $env:SOC_TEST_JUNCTION -Target $env:SOC_TEST_JUNCTION_TARGET | Out-Null', env=env)
        assert make.returncode == 0, make.stderr
        try:
            proc = run_collector(junction / 'output')
            assert proc.returncode != 0
            assert list(destination.iterdir()) == []
        finally:
            assert junction.parent == container
            junction.rmdir()


@pytest.mark.parametrize('scenario', ['false', 'cycle', 'outside_parent'])
def test_synthetic_chain_failures_never_become_readiness_pass(scenario):
    """Exercise a temporary SYNTHETIC copy with every provider query mocked.

    Only this ignored fixture overrides the token guard. The real collector is
    never changed or run with the override, and no Hyper-V provider is invoked.
    """
    source = SCRIPT.read_text(encoding='utf-8')
    token_guard = '$administrator = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
    injection_point = "$labNames = @('soc-attacker', 'soc-gateway', 'soc-victim', 'soc-sensor')"
    final_report_point = '$report.observations = @($observations.ToArray())'
    assert source.count(token_guard) == source.count(injection_point) == source.count(final_report_point) == 1
    mocks = r'''
# SYNTHETIC TEST FIXTURE ONLY. No real provider calls or guest/disk reads.
$script:syntheticScenario = '__SCENARIO__'
$script:syntheticTestVhdCalls = [Collections.Generic.List[string]]::new()
$script:syntheticGetVhdCalls = [Collections.Generic.List[string]]::new()
function Get-VM {
    param([string]$Name)
    [pscustomobject]@{Name=$Name;Id='00000000-0000-0000-0000-000000000001';State='Saved';Generation=2}
}
function Get-VMSnapshot { param([string]$VMName) }
function Get-VMHardDiskDrive {
    param([string]$VMName, [object]$VMSnapshot)
    [pscustomobject]@{VMName=$VMName;Path=('C:\SOC-Lab\vm\' + $VMName + '\head.avhdx')}
}
function Get-VHD {
    param([string]$Path)
    $script:syntheticGetVhdCalls.Add($Path)
    $parent=$null; $type='Dynamic'
    if ($Path.EndsWith('\head.avhdx')) {
        $type='Differencing'
        if ($script:syntheticScenario -eq 'cycle') { $parent=$Path }
        elseif ($script:syntheticScenario -eq 'outside_parent') { $parent='C:\outside-lab\base.vhdx' }
        else { $parent=$Path.Replace('\head.avhdx','\base.vhdx') }
    }
    [pscustomobject]@{Path=$Path;FileSize=4194304;Size=42949672960;VhdFormat='VHDX';VhdType=$type;ParentPath=$parent;Attached=$false}
}
function Test-VHD {
    param([string]$Path)
    $script:syntheticTestVhdCalls.Add($Path)
    return $false
}
function Get-ChildItem { param([string]$LiteralPath, [switch]$Force) }
function Get-VMNetworkAdapter { param([string]$VMName) }
function Get-VMSwitch {}
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter)
    [pscustomobject]@{DeviceID='C:';Size=107374182400;FreeSpace=42949672960}
}
# The real reparse guard was exercised for the temporary output earlier. This
# replacement prevents synthetic C:\ paths from touching actual host metadata.
function Assert-NoReparsePath { param([string]$Path) }
'''.replace('__SCENARIO__', scenario)
    fixture_source = source.replace(token_guard, '$administrator = $true # SYNTHETIC fixture token only')
    fixture_source = fixture_source.replace("data_provenance = 'RUNTIME'", "data_provenance = 'SYNTHETIC'")
    fixture_source = fixture_source.replace(injection_point, mocks + '\n' + injection_point)
    fixture_source = fixture_source.replace(
        final_report_point,
        "$report['synthetic_test_vhd_calls'] = @($script:syntheticTestVhdCalls.ToArray())\n"
        "$report['synthetic_get_vhd_calls'] = @($script:syntheticGetVhdCalls.ToArray())\n" + final_report_point,
    )
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='synthetic-preservation-chain-', dir=runtime) as temp:
        container = Path(temp).resolve()
        assert container.is_relative_to(runtime.resolve())
        fixture_dir = container / 'scripts'
        fixture_dir.mkdir()
        fixture = fixture_dir / 'SYNTHETIC-collector.ps1'
        fixture.write_text(fixture_source, encoding='utf-8')
        target = container / 'runtime' / 'results'
        proc = subprocess.run(
            [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
             str(fixture), '-OutputDirectory', str(target)],
            capture_output=True, text=True, encoding='utf-8', timeout=30,
        )
        assert proc.returncode == 2, proc.stderr
        report = json.loads((target / 'inventory.json').read_text(encoding='utf-8-sig'))
        assert report['data_provenance'] == 'SYNTHETIC'
        assert report['readiness_gate'] == report['collection_status'] == 'BLOCKED'
        assert report['changes'] == []
        assert len(report['chains']) == 4
        if scenario == 'false':
            assert len(report['synthetic_test_vhd_calls']) == 4
            assert len(report['synthetic_get_vhd_calls']) == 8
            assert all(chain['metadata_result'] == 'PASS' and chain['test_vhd_result'] == chain['result'] == 'FAIL'
                       for chain in report['chains'])
            test_queries = [row for row in report['observations'] if row['id'].endswith('-TEST-VHD')]
            assert len(test_queries) == 4
            assert all(row['query_result'] == 'PASS' and row['actual'] == [False] for row in test_queries)
        else:
            assert report['synthetic_test_vhd_calls'] == []
            assert len(report['synthetic_get_vhd_calls']) == 4
            assert all(chain['metadata_result'] == chain['result'] == 'BLOCKED' for chain in report['chains'])
            assert all('outside-lab' not in path for path in report['synthetic_get_vhd_calls'])
    assert SCRIPT.read_text(encoding='utf-8') == source
