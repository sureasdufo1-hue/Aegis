"""Frozen lifecycle/ACL regressions plus clone-local DB evidence. All I/O clients fake."""
import hashlib
from pathlib import Path

_REUSED = Path(__file__).with_name('test_auth_wazuh_native_driver_02.py').read_bytes()
assert hashlib.sha256(_REUSED).hexdigest() == '9d4d93b157c82b5066ea8e05e5a640c64c0a98b873df01030adcdf396eb814c5'
exec(compile(_REUSED.decode().replace('native_wazuh_driver_02.py', 'native_wazuh_driver_05.py'),
             str(Path(__file__).with_name('test_auth_wazuh_native_driver_02.py')), 'exec'), globals())

_BASE_RECEIPT = worker_receipt


def child(pid):
    return {'pid': pid, 'ppid': 1, 'start_ticks': 1000 + pid, 'pgid': pid, 'session_id': pid,
            'cgroup_sha256': '4' * 64, 'exe_device': 2096, 'exe_inode': 9000 + pid}


def daemon(pid, name):
    identity = child(pid)
    return {'argv': ['/var/ossec/bin/' + name, '-f'], 'child_identity': identity,
        'supervisor_pid': 1, 'foreground_only': True, 'exit_code': 1,
        'owned_children_cleaned': True, 'owned_child_reaped': True,
        'socket_cleanup': 'PASS', 'drain_error_type': None, 'runtime_errors_absent': True,
        'runtime_diagnostics': {'warnings': [], 'errors': []},
        'runtime_log': {'offset': 0, 'bytes': 0, 'sha256': D.sha(b''), 'base64': '',
                        'scope': 'CLONE_RUNTIME_APPEND_ONLY', 'outputs_complete': True},
        'socket_filesystem_identity': {'device': 100, 'inode': 5000 + pid},
        'socket_ownership_method': 'OWNED_FD_KERNEL_INODE_TO_PROC_NET_UNIX_PATH_THEN_SEPARATE_FILESYSTEM_LSTAT',
        'shutdown_observed_alive': True, 'shutdown_requested': True, 'shutdown_identity_verified': True,
        'shutdown_target_pid': pid, 'shutdown_target_pgid': pid, 'shutdown_identity': copy.deepcopy(identity),
        'shutdown_signal': 15, 'shutdown_kill_requested': False,
        'native_output': native_command(['/var/ossec/bin/' + name, '-f'], code=1)}


def mitre_probe():
    body = b'ok ' + json.dumps([{'id': value} for value in D.MITRE_IDS], separators=(',', ':')).encode()
    return {'result': 'PASS', 'query': D.MITRE_QUERY, 'socket_path': D.DB_SOCKET,
        'status': 'ok', 'ids': list(D.MITRE_IDS), 'peer_pid': 51, 'peer_uid': 999, 'peer_gid': 999,
        'response_framing': 'UINT32_LE_LENGTH_THEN_UTF8_BODY', 'owned_socket_fd_verified': True,
        'response_bytes': len(body), 'response_sha256': D.sha(body),
        'response_base64': base64.b64encode(body).decode(),
        'response_header_base64': base64.b64encode(len(body).to_bytes(4, 'little')).decode()}


def worker_receipt(spec, result):
    value = _BASE_RECEIPT(spec, result)
    value['versions'].append(native_command(['/var/ossec/bin/wazuh-db', '-V'], b'Wazuh v4.14.7'))
    database = daemon(51, 'wazuh-db')
    database.update(socket_path=D.DB_SOCKET, socket_owned_by_daemon_fd=True,
        cleanup_order='AFTER_ALL_CASE_ANALYSISD_SESSIONS',
        image_mitre_source={'path': '/var/ossec/var/db/mitre.db', 'bytes': 4096, 'sha256': '5' * 64,
            'sqlite_header_verified': True, 'origin': 'EXISTING_FIXED_IMAGE_ARTIFACT_NO_PRODUCTION_COPY'},
        availability_probes=[mitre_probe(), mitre_probe()])
    value['database_session'] = database
    for case in value['cases']:
        case['analysisd_session'] = daemon(61, 'wazuh-analysisd')
        case['analysisd_session']['socket_owned_by_analysisd_fd'] = True
        case['database_probe'] = copy.deepcopy(database['availability_probes'][1])
        case['native_event_end_markers_verified'] = True
        case['native_diagnostics'] = {'warnings': [], 'errors': []}
        phases = b'**Phase 1: Completed pre-decoding.\n**Phase 2: Completed decoding.\n**Phase 3: Completed filtering.\n**Alert to be generated.\n'
        case['native_command'] = native_command([D.PYTHON, '-B', '/var/ossec/framework/scripts/wazuh_logtest.py'], phases)
    return value


def rewrite_stream(record, data, stream='stdout'):
    record.update({stream + '_bytes': len(data), stream + '_sha256': D.sha(data),
                   stream + '_base64': base64.b64encode(data).decode()})


def rewrite_probe(probe, body):
    probe.update(response_bytes=len(body), response_sha256=D.sha(body), response_base64=base64.b64encode(body).decode(),
                 response_header_base64=base64.b64encode(len(body).to_bytes(4, 'little')).decode())


def test_positive_native_dependency_has_three_versions_bound_probe_and_requested_exit_one(spec):
    value = worker_receipt(spec, 'PASS')
    D.validate_worker_pass(value, spec)
    assert len(value['versions']) == 3
    assert value['database_session']['native_output']['exit_code'] == 1


@pytest.mark.parametrize('mutation', [
    'missing-db', 'missing-version', 'wrong-db-version', 'wrong-db-argv', 'wrong-pid-group',
    'wrong-supervisor', 'wrong-socket', 'no-fd-ownership', 'peer-pid-mismatch', 'write-query',
    'forged-positive-response', 'bad-response-hash', 'bad-frame-length', 'missing-case-probe',
    'case-probe-mismatch', 'production-db-origin', 'not-sqlite', 'db-not-cleaned', 'wrong-cleanup-order',
    'db-raw-error', 'db-runtime-error', 'analysis-runtime-error', 'runtime-log-incomplete',
    'spontaneous-exit-one', 'wrong-shutdown-identity', 'wrong-shutdown-target', 'wrong-shutdown-signal',
    'exit-one-after-kill', 'missing-end-marker-proof', 'missing-end-marker-raw', 'wrong-phase-order',
    'next-event-warning', 'forged-runtime-sha', 'case-analysis-cgroup-mismatch',
    'db-drain-incomplete', 'db-not-foreground', 'db-outer-exit-mismatch', 'db-raw-warning',
    'analysis-argv-mismatch', 'db-session-reset',
])
def test_worker_pass_is_rejected_without_each_actual_dependency_and_boundary_proof(spec, mutation):
    value = worker_receipt(spec, 'PASS'); db = value['database_session']; case = value['cases'][0]
    probe = db['availability_probes'][0]
    if mutation == 'missing-db': del value['database_session']
    elif mutation == 'missing-version': value['versions'].pop()
    elif mutation == 'wrong-db-version': rewrite_stream(value['versions'][2], b'Wazuh v4.14.6')
    elif mutation == 'wrong-db-argv': db['argv'][-1] = '-h'
    elif mutation == 'wrong-pid-group': db['child_identity']['pgid'] += 1
    elif mutation == 'wrong-supervisor': db['supervisor_pid'] = 99
    elif mutation == 'wrong-socket': db['socket_path'] = '/var/ossec/queue/db/other'
    elif mutation == 'no-fd-ownership': db['socket_owned_by_daemon_fd'] = False
    elif mutation == 'peer-pid-mismatch': probe['peer_pid'] += 1
    elif mutation == 'write-query': probe['query'] = 'mitre sql delete from technique'
    elif mutation == 'forged-positive-response': rewrite_probe(probe, b'ok []')
    elif mutation == 'bad-response-hash': probe['response_sha256'] = '0' * 64
    elif mutation == 'bad-frame-length': probe['response_header_base64'] = base64.b64encode((1).to_bytes(4, 'little')).decode()
    elif mutation == 'missing-case-probe': db['availability_probes'].pop()
    elif mutation == 'case-probe-mismatch': case['database_probe']['peer_uid'] += 1
    elif mutation == 'production-db-origin': db['image_mitre_source']['origin'] = 'PRODUCTION_VOLUME_COPY'
    elif mutation == 'not-sqlite': db['image_mitre_source']['sqlite_header_verified'] = False
    elif mutation == 'db-not-cleaned': db['owned_children_cleaned'] = False
    elif mutation == 'wrong-cleanup-order': db['cleanup_order'] = 'BEFORE_CASES'
    elif mutation == 'db-raw-error': rewrite_stream(db['native_output'], b'2026/11/26 00:01:02 wazuh-db: ERROR: matrix unavailable\n')
    elif mutation in ('db-runtime-error', 'analysis-runtime-error'):
        session = db if mutation == 'db-runtime-error' else case['analysisd_session']
        raw = b'2026/11/26 00:01:02 wazuh-analysisd: ERROR: Mitre matrix information could not be loaded.\n'
        session['runtime_log'].update(bytes=len(raw), sha256=D.sha(raw), base64=base64.b64encode(raw).decode())
    elif mutation == 'runtime-log-incomplete': db['runtime_log']['outputs_complete'] = False
    elif mutation == 'spontaneous-exit-one': db['shutdown_requested'] = False
    elif mutation == 'wrong-shutdown-identity': db['shutdown_identity']['start_ticks'] += 1
    elif mutation == 'wrong-shutdown-target': db['shutdown_target_pid'] += 1
    elif mutation == 'wrong-shutdown-signal': db['shutdown_signal'] = 9
    elif mutation == 'exit-one-after-kill': db['shutdown_kill_requested'] = True
    elif mutation == 'missing-end-marker-proof': case['native_event_end_markers_verified'] = False
    elif mutation == 'missing-end-marker-raw': rewrite_stream(case['native_command'], b'**Phase 1:\n**Phase 2:\n**Phase 3:\n')
    elif mutation == 'wrong-phase-order': rewrite_stream(case['native_command'], b'**Phase 1:\n**Phase 3:\n**Phase 2:\n**Alert to be generated.\n')
    elif mutation == 'next-event-warning':
        raw = base64.b64decode(case['native_command']['stdout_base64'])
        rewrite_stream(case['native_command'], raw+b'** Wazuh-Logtest: WARNING: next event vendor metadata T1110\n')
    elif mutation == 'forged-runtime-sha': db['runtime_log']['sha256'] = '0' * 64
    elif mutation == 'db-drain-incomplete': db['drain_error_type'] = 'OSError'
    elif mutation == 'db-not-foreground': db['foreground_only'] = False
    elif mutation == 'db-outer-exit-mismatch': db['exit_code'] = 0
    elif mutation == 'db-raw-warning': rewrite_stream(db['native_output'], b'wazuh-db: WARNING: matrix not characterized\n')
    elif mutation == 'analysis-argv-mismatch': case['analysisd_session']['argv'][-1] = '-d'
    elif mutation == 'db-session-reset': rewrite_stream(db['native_output'], b'New session was created with token synthetic-fixture\n')
    else: case['analysisd_session']['child_identity']['cgroup_sha256'] = '7' * 64
    with pytest.raises((RuntimeError, KeyError)):
        D.validate_worker_pass(value, spec)


@pytest.mark.parametrize('raw', [
    b'2026/11/25 15:01:38 wazuh-analysisd: ERROR: Unable to connect to Wazuh-DB for Mitre matrix information.',
    b'wazuh-db: CRITICAL: failed', b'** Wazuh-logtest error: decoder unavailable', b'Traceback (most recent call last):',
])
def test_actual_native_error_prefixes_are_never_accepted_as_clean(raw):
    assert D.native_runtime_errors_absent(raw) is False


def test_warning_is_not_reclassified_as_native_error_or_authentication_outcome():
    warning = b'** Wazuh-Logtest: WARNING: event input not characterized T1110'
    assert D.native_runtime_errors_absent(warning) is True


def test_frozen_04_driver_unchanged():
    assert hashlib.sha256(PATH.with_name('native_wazuh_driver_04.py').read_bytes()).hexdigest() == \
        '355a44bee74540ec10d80ab9908aeba7c489f35c662305708dece4e7e5e7bbf0'
