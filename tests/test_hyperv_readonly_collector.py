"""Read-only collector boundaries; privileged probes are never run by these tests."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/collect_hyperv_readonly.ps1'
SHELL = shutil.which('powershell') or shutil.which('pwsh')
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell parser/runtime unavailable')


def command(text, **kwargs):
    return subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', text],
                          capture_output=True, text=True, encoding='utf-8', timeout=30, **kwargs)


def test_collector_ast_has_only_reviewed_queries_and_local_output_commands():
    env = {**os.environ, 'SOC_COLLECTOR_TEST_SCRIPT': str(SCRIPT)}
    proc = command(r'''
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_COLLECTOR_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$names=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object {$_.GetCommandName()} | Where-Object {$_} | Sort-Object -Unique)
$members=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true) | ForEach-Object {$_.Member.Extent.Text} | Sort-Object -Unique)
@{errors=@($errors).Count; commands=$names; methods=$members} | ConvertTo-Json -Compress
''', env=env)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['errors'] == 0
    allowed = {
        'Get-WindowsOptionalFeature', 'Get-VM', 'Get-VMHost', 'Get-VMSwitch',
        'Get-VMNetworkAdapter', 'Get-VMHardDiskDrive', 'Get-VHD', 'Get-CimInstance',
        'Get-NetAdapter', 'Get-NetIPAddress', 'Get-NetRoute', 'Select-Object',
        'Where-Object', 'Split-Path', 'Join-Path', 'ConvertTo-Json', 'New-Item',
        'Out-Null', 'Read-Observation', 'Write-LocalJson',
    }
    assert set(data['commands']) <= allowed
    # This review guard also covers .NET calls, which do not appear as cmdlets.
    # A new method requires source review; it is not a security sandbox.
    assert set(data['methods']) <= {
        'GetFullPath', 'TrimEnd', 'StartsWith', 'Exists', 'GetAttributes',
        'GetParent', 'new', 'GetBytes', 'Open', 'Write', 'Dispose',
        'GetCurrent', 'IsInRole', 'ToString', 'Add', 'GetType',
        'GetExtension', 'ToArray',
    }
    source = SCRIPT.read_text(encoding='utf-8')
    assert 'New-Item -ItemType Directory -Path $outputRoot' in source
    assert '[IO.FileMode]::CreateNew' in source
    assert "readiness_gate = 'BLOCKED'" in source
    assert "packet_visibility = 'NOT VERIFIED'" in source


@pytest.mark.skipif(os.name != 'nt', reason='Windows token check required')
def test_non_admin_run_stops_before_privileged_queries():
    check = command(r'([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) | ConvertTo-Json')
    assert check.returncode == 0
    if json.loads(check.stdout):
        pytest.skip('Non-admin guard test does not execute queries under an admin token')
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='readonly-collector-test-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                               str(SCRIPT), '-OutputDirectory', str(target)],
                              capture_output=True, text=True, encoding='utf-8', timeout=30)
        assert proc.returncode == 2, proc.stderr
        report = json.loads((target / 'inventory.json').read_text(encoding='utf-8-sig'))
        assert report['administrator'] is False
        assert report['collection_status'] == report['readiness_gate'] == 'BLOCKED'
        assert report['observations'] == report['changes'] == []


def test_output_outside_ignored_runtime_is_refused_before_creation():
    outside = (ROOT / '.pytest_tmp').resolve()
    assert outside.is_relative_to(ROOT.resolve())
    assert not outside.is_relative_to((ROOT / 'runtime').resolve())
    outside.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='readonly-outside-', dir=outside) as temp:
        assert Path(temp).resolve().is_relative_to(outside)
        target = Path(temp) / 'must-not-be-created'
        proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                               str(SCRIPT), '-OutputDirectory', str(target)],
                              capture_output=True, text=True, encoding='utf-8', timeout=30)
        assert proc.returncode != 0 and 'runtime' in proc.stderr.lower()
        assert not target.exists()


def test_existing_report_is_preserved_before_any_query():
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='readonly-collector-existing-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        report = target / 'inventory.json'
        report.write_text('preserved evidence', encoding='utf-8')
        proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                               str(SCRIPT), '-OutputDirectory', str(target)],
                              capture_output=True, text=True, encoding='utf-8', timeout=30)
        assert proc.returncode != 0
        assert report.read_text(encoding='utf-8') == 'preserved evidence'
        assert not (target / 'started.json').exists()


@pytest.mark.skipif(os.name != 'nt', reason='Windows junction behavior required')
def test_junction_output_is_refused_before_touching_target(tmp_path):
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='readonly-collector-junction-', dir=runtime) as temp:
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
            proc = subprocess.run([SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
                                   str(SCRIPT), '-OutputDirectory', str(junction / 'output')],
                                  capture_output=True, text=True, encoding='utf-8', timeout=30)
            assert proc.returncode != 0
            assert list(destination.iterdir()) == []
        finally:
            # Remove the link itself, never recursively traverse its target.
            assert junction.parent == container
            junction.rmdir()
