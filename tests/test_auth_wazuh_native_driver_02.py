"""The frozen 01 lifecycle regressions plus module-independent ACL bootstrap cases.

All PowerShell/Docker subprocesses are fakes. The old driver/test remain intact.
"""
import hashlib
from pathlib import Path

_OLD_TEST = Path(__file__).with_name('test_auth_wazuh_native_driver.py')
_OLD_TEST_BYTES = _OLD_TEST.read_bytes()
assert hashlib.sha256(_OLD_TEST_BYTES).hexdigest() == 'd546b0188f4f7bb83abee324a6f6b7b78ce31f8b7a5aee52bb3f6baba7530ed6'
_REUSED_TEST = _OLD_TEST_BYTES.decode().replace('native_wazuh_driver_01.py', 'native_wazuh_driver_02.py')
exec(compile(_REUSED_TEST, str(_OLD_TEST), 'exec'), globals())


def acl_paths(tmp_path, monkeypatch, name):
    monkeypatch.setattr(D, 'TASK_DIR', tmp_path)
    monkeypatch.setattr(D, 'Path', type(tmp_path))
    diagnostics = tmp_path / 'native-wazuh-02'
    diagnostics.mkdir(mode=0o700)
    return tmp_path / name, diagnostics


def test_acl_uses_framework_directory_apis_without_security_module_autoload(tmp_path, monkeypatch):
    target, diagnostics = acl_paths(tmp_path, monkeypatch, 'success-probe')
    commands = []

    def fake_run(argv, **kwargs):
        commands.append(argv)
        return subprocess.CompletedProcess(argv, 0, b'{"protected":true,"aces":3}', b'')

    with patch.object(D.os, 'name', 'nt'), patch.object(D.subprocess, 'run', side_effect=fake_run):
        D.private_output(target, reviewed_diagnostics=diagnostics)
    assert len(commands) == 1
    assert 'WindowsPowerShell' in commands[0][0]
    script = commands[0][-1]
    assert '[IO.Directory]::SetAccessControl' in script
    assert '[IO.Directory]::GetAccessControl' in script
    assert '.GetAccessRules(' in script
    assert 'Set-Acl' not in script and 'Get-Acl' not in script and 'Import-Module' not in script
    assert 'GetOwner' in script and '$v.Count -ne 3' in script
    assert (target / 'private-acl.stdout.bin').read_bytes() == b'{"protected":true,"aces":3}'


def test_acl_failure_raw_diagnostics_saved_only_to_reviewed_private_directory(tmp_path, monkeypatch):
    target, diagnostics = acl_paths(tmp_path, monkeypatch, 'failed-probe')
    reply = subprocess.CompletedProcess(['fake-powershell'], 1, b'', b'fixed fake ACL failure')
    with patch.object(D.os, 'name', 'nt'), patch.object(D, 'Path', type(tmp_path)), patch.object(D.subprocess, 'run', return_value=reply):
        with pytest.raises(RuntimeError, match='PRIVATE_OUTPUT_ACL_NOT_VERIFIED'):
            D.private_output(target, reviewed_diagnostics=diagnostics)
    assert (diagnostics / 'failed-probe-private-acl.stderr.bin').read_bytes() == b'fixed fake ACL failure'
    assert not (target / 'private-acl.stdout.bin').exists()
    row = json.loads((diagnostics / 'failed-probe-private-acl.private.json').read_bytes())
    assert row['exit_code'] == 1 and row['raw_streams_complete'] is True
    assert row['target_privacy_acceptance'].startswith('NOT VERIFIED')


def test_acl_timeout_preserves_partial_diagnostics_and_refuses_acceptance(tmp_path, monkeypatch):
    target, diagnostics = acl_paths(tmp_path, monkeypatch, 'timeout-probe')
    failure = subprocess.TimeoutExpired(['fake-powershell'], 20, output=b'partial', stderr=b'fake-timeout')
    with patch.object(D.os, 'name', 'nt'), patch.object(D.subprocess, 'run', side_effect=failure):
        with pytest.raises(RuntimeError, match='PRIVATE_OUTPUT_ACL_NOT_VERIFIED'):
            D.private_output(target, reviewed_diagnostics=diagnostics)
    row = json.loads((diagnostics / 'timeout-probe-private-acl.private.json').read_bytes())
    assert row['completion_error'] == 'OWNED_ACL_CLIENT_TIMEOUT'
    assert (diagnostics / 'timeout-probe-private-acl.stdout.bin').read_bytes() == b'partial'
    assert not (target / 'private-acl.stdout.bin').exists()


def test_acl_oversize_diagnostics_are_bounded_and_not_accepted(tmp_path, monkeypatch):
    target, diagnostics = acl_paths(tmp_path, monkeypatch, 'large-probe')
    reply = subprocess.CompletedProcess(['fake-powershell'], 0, b'x' * 8193, b'')
    with patch.object(D.os, 'name', 'nt'), patch.object(D.subprocess, 'run', return_value=reply):
        with pytest.raises(RuntimeError, match='PRIVATE_OUTPUT_ACL_NOT_VERIFIED'):
            D.private_output(target, reviewed_diagnostics=diagnostics)
    row = json.loads((diagnostics / 'large-probe-private-acl.private.json').read_bytes())
    assert row['stdout_bytes'] == 8193 and row['retained_stdout_bytes'] == 8192
    assert row['raw_streams_complete'] is False
    assert (diagnostics / 'large-probe-private-acl.stdout.bin').stat().st_size == 8192


def test_acl_failure_without_reviewed_diagnostics_does_not_write_unverified_target(tmp_path):
    target = tmp_path / 'no-reviewed-diagnostic'
    reply = subprocess.CompletedProcess(['fake-powershell'], 1, b'', b'fixed fake failure')
    with patch.object(D.os, 'name', 'nt'), patch.object(D, 'Path', type(tmp_path)), patch.object(D.subprocess, 'run', return_value=reply):
        with pytest.raises(RuntimeError, match='PRIVATE_OUTPUT_ACL_NOT_VERIFIED'):
            D.private_output(target)
    assert list(target.iterdir()) == []


def test_frozen_01_driver_is_unchanged():
    old = PATH.with_name('native_wazuh_driver_01.py')
    assert hashlib.sha256(old.read_bytes()).hexdigest() == '2d5654a5618d9e586b55756853a88bf3d0f5c17f45c8e4b382c27815914d90c9'
