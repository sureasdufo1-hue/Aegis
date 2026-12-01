"""Fake Docker clients only. No Docker daemon, VM, API or authentication calls."""
import copy
import base64
import importlib.util
import io
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

PATH = Path(__file__).resolve().parents[1] / 'runtime/auth-correlation-2026-11-25/native_wazuh_driver_01.py'
SPEC = importlib.util.spec_from_file_location('auth_native_driver_under_test', PATH)
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
ID = 'a' * 64
OTHER = 'b' * 64


def reply(label, raw=b'', exit_code=0, uncertain=False):
    return {'stdout': raw, 'stderr': b'', 'record': {'label': label, 'exit_code': exit_code,
        'client_timeout_or_output_error': 'FAKE_TIMEOUT' if uncertain else None,
        'reader_threads_finished': True, 'output_cap_exceeded': False}}


@pytest.fixture
def spec(tmp_path):
    files = {name: tmp_path / basename for name, basename in [
        ('/input/worker.py', 'worker.py'), ('/input/etc.tar', 'sanitized.tar'),
        ('/input/candidate.xml', 'candidate.xml'), ('/input/fixtures.json', 'fixtures.json')]}
    manifest = {'data_provenance': 'SYNTHETIC', 'cases': [
        {'case_id': 'fixture-one', 'events': [{'event_kind': 'syn-volume'}]}]}
    return D.clone_spec('fake-test', '1' * 64, '2' * 64, '3' * 64, files, manifest)


def native_command(argv, body=b'', code=0):
    result = {'argv': argv, 'exit_code': code, 'command_error': None, 'outputs_complete': True,
              'owned_child_reaped': True}
    for stream, raw in [('stdout', body), ('stderr', b'')]:
        result.update({stream + '_bytes': len(raw), stream + '_sha256': D.sha(raw),
                       stream + '_base64': base64.b64encode(raw).decode()})
    return result


def worker_receipt(spec, result):
    command = native_command(['/var/ossec/bin/wazuh-analysisd', '-t'])
    return {'result': result, 'global_gates': 'BLOCKED', 'all_owned_children_cleaned': True,
        'scope': 'ISOLATED_NATIVE_WAZUH_CANDIDATE_SYNTHETIC_REPLAY_ONLY', 'data_provenance': 'SYNTHETIC',
        'live_authentication_requests': 0, 'production_volume_writes': 0, 'legacy_logtest_used_as_acceptance': False,
        'input_pins': {'archive_sha256': D.ARCHIVE_SHA, 'candidate_sha256': D.CANDIDATE_SHA,
                       'fixtures_sha256': spec['fixture_sha256']},
        'versions': [native_command(['/var/ossec/bin/wazuh-analysisd', '-V'], b'Wazuh v4.14.7'),
                     native_command([D.PYTHON, '-B', '/var/ossec/framework/scripts/wazuh_logtest.py', '-V'], b'Wazuh v4.14.7')],
        'original_configuration_test': command, 'derived_configuration_test': copy.deepcopy(command),
        'cases': [{'result': 'PASS', 'data_provenance': 'SYNTHETIC', 'case_id': 'fixture-one',
                   'native_command': native_command([D.PYTHON, '-B', '/var/ossec/framework/scripts/wazuh_logtest.py']),
                   'analysisd_session': {'owned_children_cleaned': True, 'drain_error_type': None,
                       'socket_owned_by_analysisd_fd': True,
                       'native_output': native_command(['/var/ossec/bin/wazuh-analysisd', '-f'])},
                   'observed': [{'event_kind': 'syn-volume', 'rule_id': '100103', 'authentication_outcome': None}]}]}


def inspect(spec):
    return {'Id': ID, 'Name': '/' + spec['name'], 'Image': D.IMAGE,
        'Config': {'Image': D.IMAGE, 'Labels': dict(spec['labels']), 'Entrypoint': [D.PYTHON],
                   'Cmd': spec['cmd'], 'User': '0:0', 'WorkingDir': '/var/ossec'},
        'HostConfig': {'NetworkMode': 'none', 'IpcMode': 'private', 'CgroupnsMode': 'private',
            'PidMode': '', 'UTSMode': '', 'UsernsMode': '', 'Privileged': False, 'ReadonlyRootfs': False,
            'AutoRemove': False, 'Memory': D.MEMORY, 'MemorySwap': D.MEMORY, 'NanoCpus': 1000000000,
            'PidsLimit': 128, 'PublishAllPorts': False, 'CapDrop': ['ALL'], 'CapAdd': list(D.CAPS),
            'SecurityOpt': ['no-new-privileges'], 'RestartPolicy': {'Name': 'no', 'MaximumRetryCount': 0},
            'LogConfig': {'Type': 'none'}, 'Tmpfs': {'/var/ossec/etc': 'rw,nosuid,nodev,size=32m,mode=0750'}},
        'Mounts': [{'Type': 'bind', 'Source': str(path), 'Destination': name, 'RW': False,
                    'Propagation': 'rprivate'} for name, path in spec['files'].items()],
        'NetworkSettings': {'Networks': {'none': {}}, 'Ports': {}},
        'State': {'Status': 'created', 'Running': False, 'Paused': False, 'Restarting': False,
                  'OOMKilled': False, 'ExitCode': 0, 'Error': ''}}


class FakeDocker:
    def __init__(self, spec, mode='normal', worker_result='PASS'):
        self.spec = spec
        self.data = inspect(spec)
        self.mode, self.worker_result = mode, worker_result
        self.exists = mode == 'preexisting'
        self.calls = []

    def run(self, label, argv, timeout=60):
        self.calls.append((label, argv))
        if 'name-' in label or label in ['initial-name-absence', 'cleanup-absence-after-remove']:
            value = (OTHER if self.mode == 'wrong-id' and label.startswith('cleanup') else ID) if self.exists else None
            return reply(label, ((value + '\n').encode() if value else b''))
        if label == 'clone-create':
            self.exists = True
            if self.mode == 'missing-label':
                self.data['Config']['Labels'].pop('soc.lab.owner')
            if self.mode == 'volume':
                self.data['Mounts'].append({'Type': 'volume', 'Destination': '/var/ossec/queue'})
            return reply(label, (ID + '\n').encode(), uncertain=self.mode == 'create-timeout')
        if label in ['clone-created-inspect', 'clone-terminal-inspect', 'cleanup-exact-inspect', 'cleanup-terminal-inspect']:
            if self.mode == 'observe-fails' and label == 'cleanup-exact-inspect':
                return reply(label, exit_code=1)
            return reply(label, json.dumps([copy.deepcopy(self.data)]).encode())
        if label == 'clone-start-attached':
            if self.mode in ['start-timeout', 'still-running', 'observe-fails', 'running-unsafe', 'stop-timeout']:
                self.data['State'].update(Status='running', Running=True)
                if self.mode == 'running-unsafe':
                    self.data['HostConfig']['NetworkMode'] = 'host'
                return reply(label, b'{"partial":', exit_code=-15, uncertain=True)
            code = 0 if self.worker_result == 'PASS' else 2
            self.data['State'].update(Status='exited', ExitCode=code)
            worker = worker_receipt(self.spec, self.worker_result)
            if self.mode == 'bad-receipt':
                return reply(label, b'not-a-complete-json-receipt')
            return reply(label, json.dumps(worker).encode(), exit_code=code)
        if label == 'cleanup-stop-owned':
            if self.mode != 'still-running':
                self.data['State'].update(Status='exited', Running=False, ExitCode=143)
            return reply(label, uncertain=self.mode == 'stop-timeout')
        if label == 'cleanup-remove-owned':
            self.exists = False
            return reply(label, (ID + '\n').encode())
        raise AssertionError('Unreviewed fake call: ' + label)


def calls(fake, label):
    return [argv for name, argv in fake.calls if name == label]


def test_normal_exit_is_inspected_before_nonvolume_removal(spec):
    fake = FakeDocker(spec)
    result = D.run_clone(fake, spec)
    assert result['result'] == 'PASS'
    assert result['cleanup']['absent_verified'] is True
    labels = [name for name, argv in fake.calls]
    assert labels.index('clone-created-inspect') < labels.index('clone-start-attached')
    assert labels.index('clone-terminal-inspect') < labels.index('cleanup-remove-owned')
    assert calls(fake, 'cleanup-remove-owned') == [[D.DOCKER, 'container', 'rm', ID]]
    assert '--rm' not in calls(fake, 'clone-create')[0]


@pytest.mark.parametrize('status', ['FAIL', 'BLOCKED'])
def test_worker_failure_is_never_promoted_to_pass(spec, status):
    fake = FakeDocker(spec, worker_result=status)
    result = D.run_clone(fake, spec)
    assert result['result'] == status
    assert result['cleanup']['absent_verified'] is True


def test_create_timeout_is_reconciled_without_start_or_create_retry(spec):
    fake = FakeDocker(spec, 'create-timeout')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is True
    assert len(calls(fake, 'clone-create')) == 1
    assert not calls(fake, 'clone-start-attached')


def test_start_timeout_stops_only_verified_owned_id_then_observes_and_removes(spec):
    fake = FakeDocker(spec, 'start-timeout')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is True
    assert len(calls(fake, 'clone-create')) == len(calls(fake, 'clone-start-attached')) == 1
    assert calls(fake, 'cleanup-stop-owned') == [[D.DOCKER, 'container', 'stop', '--time', '10', ID]]
    assert calls(fake, 'cleanup-remove-owned') == [[D.DOCKER, 'container', 'rm', ID]]


@pytest.mark.parametrize('mode', ['wrong-id', 'missing-label', 'observe-fails', 'running-unsafe'])
def test_unverified_ownership_or_namespace_never_stops_or_removes(spec, mode):
    fake = FakeDocker(spec, mode)
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is False
    assert not calls(fake, 'cleanup-stop-owned')
    assert not calls(fake, 'cleanup-remove-owned')


def test_volume_is_rejected_before_start_and_no_volume_delete_flag_is_used(spec):
    fake = FakeDocker(spec, 'volume')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert not calls(fake, 'clone-start-attached')
    assert calls(fake, 'cleanup-remove-owned') == [[D.DOCKER, 'container', 'rm', ID]]


def test_existing_name_is_not_adopted_or_removed(spec):
    fake = FakeDocker(spec, 'preexisting')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert not calls(fake, 'clone-create')
    assert not calls(fake, 'cleanup-remove-owned')


def test_successful_cli_with_invalid_worker_receipt_is_blocked_and_terminal_clone_cleaned(spec):
    fake = FakeDocker(spec, 'bad-receipt')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is True
    assert len(calls(fake, 'clone-start-attached')) == 1


def test_oom_terminal_cannot_be_accepted_even_with_worker_pass(spec):
    fake = FakeDocker(spec)
    fake.data['State']['OOMKilled'] = True
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['terminal_state']['OOMKilled'] is True
    assert result['cleanup']['absent_verified'] is True


def test_still_running_after_stop_is_preserved_not_forced_or_removed(spec):
    fake = FakeDocker(spec, 'still-running')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is False
    assert len(calls(fake, 'cleanup-stop-owned')) == 1
    assert not calls(fake, 'cleanup-remove-owned')


def test_stop_timeout_with_observed_terminal_can_remove_but_stays_blocked(spec):
    fake = FakeDocker(spec, 'stop-timeout')
    result = D.run_clone(fake, spec)
    assert result['result'] == 'BLOCKED'
    assert result['cleanup']['absent_verified'] is True
    assert result['cleanup']['uncertain_client_commands'] == ['cleanup-stop-owned']


def test_config_volumes_key_absent_is_not_used_to_infer_no_actual_volumes(spec):
    value = inspect(spec)
    assert 'Volumes' not in value['Config']
    D.validate_clone(value, spec, ID)
    value['Mounts'].append({'Type': 'volume', 'Destination': '/unexpected'})
    with pytest.raises(RuntimeError, match='VOLUME_MOUNT_REFUSED'):
        D.validate_clone(value, spec, ID)


@pytest.mark.parametrize('mutation', ['bad-stream-sha', 'missing-original-test', 'wrong-case', 'auth-inference'])
def test_worker_pass_requires_bound_native_outputs_and_original_config_test(spec, mutation):
    worker = worker_receipt(spec, 'PASS')
    if mutation == 'bad-stream-sha':
        worker['versions'][0]['stdout_sha256'] = '0' * 64
    elif mutation == 'missing-original-test':
        del worker['original_configuration_test']
    elif mutation == 'wrong-case':
        worker['cases'][0]['case_id'] = 'unreviewed-case'
    else:
        worker['cases'][0]['observed'][0]['authentication_outcome'] = 'failure'
    with pytest.raises((RuntimeError, KeyError)):
        D.validate_worker_pass(worker, spec)


def test_input_archive_bind_is_sanitized_not_full_recovery_archive(spec):
    argv = D.create_argv(spec)
    assert 'fresh-etc.private.tar' not in ' '.join(map(str, argv))
    assert 'sanitized.tar' in ' '.join(map(str, argv))
    assert argv.count('--mount') == 4
    assert '--pull' in argv and argv[argv.index('--pull') + 1] == 'never'


class TimeoutClient:
    def __init__(self):
        self.stdout, self.stderr = io.BytesIO(b'{"partial":true'), io.BytesIO(b'fake stderr')
        self.returncode, self.terminated, self.killed = None, False, False

    def wait(self, timeout):
        if not self.terminated:
            raise subprocess.TimeoutExpired(['fake-docker'], timeout)
        return self.returncode

    def terminate(self):
        self.terminated, self.returncode = True, -15

    def kill(self):
        self.killed, self.returncode = True, -9

    def poll(self):
        return self.returncode


def test_client_timeout_preserves_partial_raw_and_does_not_imply_remote_stop(tmp_path):
    process = TimeoutClient()
    runner = D.Runner(tmp_path, popen=lambda *args, **kwargs: process)
    result = runner.run('fake-start', ['fake-docker', 'start', '-a', ID], timeout=0.01)
    assert process.terminated and not process.killed
    assert result['record']['client_timeout_or_output_error'] == 'OWNED_CLIENT_TIMEOUT_REMOTE_STATE_UNCERTAIN'
    assert (tmp_path / 'fake-start.stdout.bin').read_bytes() == b'{"partial":true'
    assert (tmp_path / 'fake-start.stderr.bin').read_bytes() == b'fake stderr'
    assert result['record']['automatic_retry'] is False
    with pytest.raises(RuntimeError, match='COMMAND_COMPLETION_NOT_ACCEPTED'):
        D.complete(result)


def test_output_overflow_preserves_bounded_prefix_and_cannot_be_accepted(tmp_path, monkeypatch):
    process = TimeoutClient()
    process.stdout = io.BytesIO(b'0123456789')
    monkeypatch.setattr(D, 'STDOUT_CAP', 8)
    runner = D.Runner(tmp_path, popen=lambda *args, **kwargs: process)
    result = runner.run('fake-output-limit', ['fake-docker'], timeout=0.01)
    assert result['record']['output_cap_exceeded'] is True
    assert (tmp_path / 'fake-output-limit.stdout.bin').read_bytes() == b'01234567'
    with pytest.raises(RuntimeError, match='COMMAND_COMPLETION_NOT_ACCEPTED'):
        D.complete(result)


def test_existing_receipt_label_is_rejected_before_client_dispatch(tmp_path):
    (tmp_path / 'already.stdout.bin').write_bytes(b'original')
    called = []
    runner = D.Runner(tmp_path, popen=lambda *a, **k: called.append(True))
    with pytest.raises(RuntimeError, match='NEW_COMMAND_LABEL_REQUIRED'):
        runner.run('already', ['fake-docker'])
    assert called == []
    assert (tmp_path / 'already.stdout.bin').read_bytes() == b'original'


@pytest.mark.parametrize('fd_changes', [False, True])
def test_windows_cross_api_ctime_difference_keeps_same_api_stability_checks(tmp_path, fd_changes):
    actual = tmp_path / 'stable-input.bin'
    actual.write_bytes(b'fixed bytes')
    original = actual.lstat()
    fields = {name: getattr(original, name) for name in [
        'st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink']}
    path_info = SimpleNamespace(**fields, st_file_attributes=0)
    fd_fields = dict(fields, st_ctime_ns=fields['st_ctime_ns'] + 1000)
    fd_first = SimpleNamespace(**fd_fields)
    fd_second = SimpleNamespace(**dict(fd_fields, st_ctime_ns=fd_fields['st_ctime_ns'] + int(fd_changes)))

    class ExactInput:
        parent = actual.parent

        def lstat(self):
            return path_info

        def is_symlink(self):
            return False

        def open(self, mode):
            return actual.open(mode)

        def __str__(self):
            return str(actual)

    with patch.object(D.os, 'name', 'nt'), patch.object(D.os, 'fstat', side_effect=[fd_first, fd_second]):
        if fd_changes:
            with pytest.raises(RuntimeError, match='LOCAL_INPUT_CHANGED_DURING_READ'):
                D.pinned_file(ExactInput())
        else:
            body, identity = D.pinned_file(ExactInput(), D.sha(b'fixed bytes'))
            assert body == b'fixed bytes'
            assert identity['ctime_ns'] == original.st_ctime_ns
