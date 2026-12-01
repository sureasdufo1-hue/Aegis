"""Saved-state copy safety checks; never query providers or write a real backup."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/backup_hyperv_saved_state.ps1'
SHELL = shutil.which('powershell') or shutil.which('pwsh')
# The non-administrator guard must leave this uncreated. No test creates it.
UNCREATED_BACKUP = r'I:\SOC-Lab-Recovery\backup-20990101T000000-00000000'
pytestmark = pytest.mark.skipif(SHELL is None, reason='PowerShell parser/runtime unavailable')


def command(text, **kwargs):
    return subprocess.run(
        [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', text],
        capture_output=True, text=True, encoding='utf-8', timeout=30, **kwargs,
    )


def run_backup(output, backup=UNCREATED_BACKUP):
    return subprocess.run(
        [SHELL, '-NoLogo', '-NoProfile', '-NonInteractive', '-File', str(SCRIPT),
         '-OutputDirectory', str(output), '-BackupDirectory', str(backup)],
        capture_output=True, text=True, encoding='utf-8', timeout=30,
    )


def test_backup_ast_uses_reviewed_copy_and_query_operations_only():
    env = {**os.environ, 'SOC_BACKUP_TEST_SCRIPT': str(SCRIPT)}
    proc = command(r'''
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_BACKUP_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
$names=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object {$_.GetCommandName()} | Where-Object {$_} | Sort-Object -Unique)
$members=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true) | ForEach-Object {$_.Member.Extent.Text} | Sort-Object -Unique)
@{errors=@($errors).Count; commands=$names; methods=$members} | ConvertTo-Json -Compress
''', env=env)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout.lstrip('\ufeff'))
    assert data['errors'] == 0
    assert set(data['commands']) <= {
        'Split-Path', 'Join-Path', 'New-Item', 'Out-Null', 'ConvertTo-Json',
        'Get-VM', 'Get-VMSnapshot', 'Get-VMHardDiskDrive', 'Get-VMNetworkAdapter',
        'ForEach-Object', 'Sort-Object', 'Get-ChildItem', 'Get-Content',
        'ConvertFrom-Json', 'Where-Object', 'Get-Acl', 'Select-Object',
        'Get-VHD', 'Test-VHD', 'Assert-NoReparsePath', 'Assert-SourcePath',
        'Write-LocalJson', 'Get-LabState', 'Get-FileDigest', 'Copy-ExactFile',
        'Get-PreservationFiles',
    }
    # This review guard covers .NET calls; it does not replace source review.
    assert set(data['methods']) <= {
        'GetFullPath', 'TrimEnd', 'StartsWith', 'GetAttributes', 'GetParent',
        'Exists', 'GetBytes', 'Open', 'Write', 'Dispose', 'GetCurrent', 'new',
        'IsInRole', 'GetExtension', 'Create', 'ComputeHash', 'ToString',
        'Replace', 'ToLowerInvariant', 'Read', 'Min', 'ReadByte', 'Flush',
        'Add', 'Enqueue', 'Dequeue', 'ToArray', 'ToUnixTimeMilliseconds',
        'ToUniversalTime', 'Match', 'Substring', 'CreateDirectory',
        'SetAccessRuleProtection', 'AddAccessRule', 'SetAccessControl',
        'GetDirectoryName', 'GetType', 'Contains', 'ContainsKey',
    }


def isolated_functions(names):
    """Load selected function definitions without evaluating script top level."""
    wanted = ','.join("'" + name + "'" for name in names)
    return r'''
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($env:SOC_BACKUP_TEST_SCRIPT,[ref]$tokens,[ref]$errors)
if (@($errors).Count) {throw 'Collector parser errors'}
''' + "$wanted=@(" + wanted + ")\n" + r'''
$functions=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $wanted},$true))
if ($functions.Count -ne $wanted.Count) {throw 'Unexpected helper definitions'}
foreach ($function in $functions) {Invoke-Expression $function.Extent.Text}
'''


@pytest.mark.parametrize('length_delta', [0, -1, 1])
def test_copy_helper_keeps_source_unchanged_and_detects_length_drift(length_delta):
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='synthetic-backup-copy-', dir=runtime) as temp:
        container = Path(temp).resolve()
        assert container.is_relative_to(runtime.resolve())
        source = container / 'SYNTHETIC-source.vmrs'
        destination = container / 'SYNTHETIC-destination.vmrs'
        original = b'synthetic saved-state fixture\x00\xff' * 13
        source.write_bytes(original)
        initial_mtime = source.stat().st_mtime_ns
        env = {**os.environ, 'SOC_BACKUP_TEST_SCRIPT': str(SCRIPT),
               'SOC_TEST_SOURCE': str(source), 'SOC_TEST_DESTINATION': str(destination),
               'SOC_TEST_LENGTH': str(len(original) + length_delta)}
        proc = command(isolated_functions(['Copy-ExactFile', 'Get-FileDigest']) + r'''
Copy-ExactFile $env:SOC_TEST_SOURCE $env:SOC_TEST_DESTINATION ([long]$env:SOC_TEST_LENGTH)
@{source=(Get-FileDigest $env:SOC_TEST_SOURCE);copy=(Get-FileDigest $env:SOC_TEST_DESTINATION)} | ConvertTo-Json -Compress
''', env=env)
        assert source.read_bytes() == original
        assert source.stat().st_mtime_ns == initial_mtime
        if length_delta == 0:
            assert proc.returncode == 0, proc.stderr
            assert destination.read_bytes() == original
            digests = json.loads(proc.stdout.lstrip('\ufeff'))
            assert digests['source'] == digests['copy']
        else:
            assert proc.returncode != 0
            assert destination.exists(), 'Partial copy should remain for explicit inspection'


def test_copy_helper_never_overwrites_an_existing_destination():
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='synthetic-backup-no-overwrite-', dir=runtime) as temp:
        container = Path(temp).resolve()
        assert container.is_relative_to(runtime.resolve())
        source = container / 'SYNTHETIC-source.vhdx'
        destination = container / 'SYNTHETIC-existing.vhdx'
        source.write_bytes(b'synthetic original')
        destination.write_bytes(b'existing evidence')
        env = {**os.environ, 'SOC_BACKUP_TEST_SCRIPT': str(SCRIPT),
               'SOC_TEST_SOURCE': str(source), 'SOC_TEST_DESTINATION': str(destination)}
        proc = command(isolated_functions(['Copy-ExactFile']) + r'''
Copy-ExactFile $env:SOC_TEST_SOURCE $env:SOC_TEST_DESTINATION 18
''', env=env)
        assert proc.returncode != 0
        assert source.read_bytes() == b'synthetic original'
        assert destination.read_bytes() == b'existing evidence'


@pytest.mark.parametrize('scenario', ['source_parent', 'contained_true', 'contained_false'])
def test_synthetic_copied_chain_requires_payload_parent_resolution(scenario):
    """Execute only the chain-validation loop with mocked VHD cmdlets."""
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='synthetic-backup-chain-', dir=runtime) as temp:
        container = Path(temp).resolve()
        assert container.is_relative_to(runtime.resolve())
        env = {**os.environ, 'SOC_BACKUP_TEST_SCRIPT': str(SCRIPT),
               'SOC_TEST_BACKUP': str(container / 'copy'), 'SOC_TEST_CHAIN_CASE': scenario}
        proc = command(isolated_functions(['Assert-NoReparsePath']) + r'''
$backupRoot=$env:SOC_TEST_BACKUP
$script:testCase=$env:SOC_TEST_CHAIN_CASE
$script:testCalls=[Collections.Generic.List[string]]::new()
$script:getCalls=[Collections.Generic.List[string]]::new()
$baseline=[pscustomobject]@{chains=@([pscustomobject]@{
 vm='soc-victim';head='C:\SOC-Lab\vm\soc-victim\leaf.avhdx';origin='current_attachment';nodes=@(
  [pscustomobject]@{Path='C:\SOC-Lab\vm\soc-victim\leaf.avhdx';DiskIdentifier='SYNTHETIC-LEAF'},
  [pscustomobject]@{Path='C:\SOC-Lab\vm\soc-victim\base.vhdx';DiskIdentifier='SYNTHETIC-BASE'}
 )
})}
function Get-VHD {
 param([string]$Path)
 $script:getCalls.Add($Path)
 if ($Path.EndsWith('\leaf.avhdx')) {
  $parent=Join-Path (Join-Path $backupRoot 'payload') 'soc-victim\base.vhdx'
  if ($script:testCase -eq 'source_parent') {$parent='C:\SOC-Lab\vm\soc-victim\base.vhdx'}
  [pscustomobject]@{Path=$Path;ParentPath=$parent;VhdType='Differencing';DiskIdentifier='SYNTHETIC-LEAF';Size=1024}
 } else {
  [pscustomobject]@{Path=$Path;ParentPath=$null;VhdType='Dynamic';DiskIdentifier='SYNTHETIC-BASE';Size=1024}
 }
}
function Test-VHD {
 param([string]$Path)
 $script:testCalls.Add($Path)
 return ($script:testCase -ne 'contained_false')
}
$copyChains=[Collections.Generic.List[object]]::new()
$loops=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.ForEachStatementAst] -and $n.Extent.Text.StartsWith('foreach ($originalChain in $baseline.chains)')},$true))
if ($loops.Count -ne 1) {throw 'Expected one copied-chain validation loop'}
Invoke-Expression $loops[0].Extent.Text
@{provenance='SYNTHETIC';chains=@($copyChains.ToArray());test_calls=@($script:testCalls.ToArray());get_calls=@($script:getCalls.ToArray())} | ConvertTo-Json -Depth 12 -Compress
''', env=env)
        assert proc.returncode == 0, proc.stderr
        result = json.loads(proc.stdout.lstrip('\ufeff'))
        assert result['provenance'] == 'SYNTHETIC'
        chain = result['chains'][0]
        assert all(path.startswith(str(container)) for path in result['get_calls'])
        if scenario == 'source_parent':
            assert result['test_calls'] == []
            assert len(result['get_calls']) == 1
            assert chain['containment_result'] == 'FAIL'
            assert chain['usability_result'] == 'BLOCKED'
        else:
            assert len(result['get_calls']) == 2
            assert len(result['test_calls']) == 1
            assert chain['containment_result'] == 'PASS'
            assert chain['usability_result'] == ('PASS' if scenario == 'contained_true' else 'FAIL')


@pytest.mark.skipif(os.name != 'nt', reason='Windows token check required')
def test_non_admin_backup_stops_without_queries_or_backup_creation():
    check = command(r'([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) | ConvertTo-Json')
    assert check.returncode == 0
    if json.loads(check.stdout):
        pytest.skip('Guard test must not run a backup with an administrator token')
    assert not Path(UNCREATED_BACKUP).exists()
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='saved-backup-nonadmin-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        proc = run_backup(target)
        assert proc.returncode == 2, proc.stderr
        report = json.loads((target / 'inventory.json').read_text(encoding='utf-8-sig'))
        assert report['administrator'] is False
        assert report['collection_status'] == 'BLOCKED'
        assert report['observations'] == report['files'] == report['changes'] == []
    assert not Path(UNCREATED_BACKUP).exists()


def test_backup_output_outside_runtime_is_refused_before_creation():
    outside = (ROOT / '.pytest_tmp').resolve()
    assert outside.is_relative_to(ROOT.resolve())
    assert not outside.is_relative_to((ROOT / 'runtime').resolve())
    outside.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='backup-outside-', dir=outside) as temp:
        assert Path(temp).resolve().is_relative_to(outside)
        target = Path(temp) / 'must-not-be-created'
        proc = run_backup(target)
        assert proc.returncode != 0 and 'runtime' in proc.stderr.lower()
        assert not target.exists()
    assert not Path(UNCREATED_BACKUP).exists()


def test_backup_existing_report_is_preserved_before_any_query():
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='saved-backup-existing-', dir=runtime) as temp:
        target = Path(temp).resolve()
        assert target.is_relative_to(runtime.resolve())
        report = target / 'inventory.json'
        report.write_text('preserved evidence', encoding='utf-8')
        proc = run_backup(target)
        assert proc.returncode != 0
        assert report.read_text(encoding='utf-8') == 'preserved evidence'
        assert not (target / 'started.json').exists()
    assert not Path(UNCREATED_BACKUP).exists()


@pytest.mark.skipif(os.name != 'nt', reason='Windows junction behavior required')
def test_backup_junction_output_does_not_touch_target(tmp_path):
    runtime = ROOT / 'runtime'
    runtime.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='saved-backup-junction-', dir=runtime) as temp:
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
            proc = run_backup(junction / 'output')
            assert proc.returncode != 0
            assert list(destination.iterdir()) == []
        finally:
            assert junction.parent == container
            junction.rmdir()
    assert not Path(UNCREATED_BACKUP).exists()
