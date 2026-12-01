"""Fake native runner / constructed archives only. No Docker, VM or auth calls."""
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import base64
import struct
import time
from types import SimpleNamespace

import pytest

SOURCE = Path(__file__).resolve().parents[1] / 'runtime/auth-correlation-2026-11-25/native-wazuh-worker-03.py'
SPEC = importlib.util.spec_from_file_location('auth_native_worker_test', SOURCE)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


def config():
    return (b'<ossec_config><global><jsonout_output>yes</jsonout_output></global>'
        b'<ruleset><decoder_dir>ruleset/decoders</decoder_dir><rule_dir>ruleset/rules</rule_dir>'
        b'<rule_dir>etc/rules</rule_dir><decoder_dir>etc/decoders</decoder_dir></ruleset></ossec_config>'
        b'<ossec_config><auth><port>1515</port></auth></ossec_config>'
        b'<ossec_config><rule_test><enabled>yes</enabled><threads>1</threads>'
        b'<max_sessions>64</max_sessions><session_timeout>15m</session_timeout></rule_test></ossec_config>')


def archive(extra=(), omit=()):
    data = io.BytesIO()
    defaults = [('etc/ossec.conf', config(), tarfile.REGTYPE, ''),
                ('etc/internal_options.conf', b'vulnerability-detection.report_queue_size=1024\n', tarfile.REGTYPE, ''),
                ('etc/local_internal_options.conf', b'analysisd.debug=0\n', tarfile.REGTYPE, ''),
                ('etc/rules/local_rules.xml', b'<group/>', tarfile.REGTYPE, '')]
    with tarfile.open(fileobj=data, mode='w') as stream:
        for name, body, kind, link in [v for v in defaults if v[0] not in omit]+list(extra):
            item = tarfile.TarInfo(name); item.type = kind; item.linkname = link
            item.size = len(body) if kind == tarfile.REGTYPE else 0
            stream.addfile(item, io.BytesIO(body) if item.size else None)
    return data.getvalue()


def render_case(case, *, omit_network_full=False):
    parts = []
    for event in case['events']:
        kind, line = event['event_kind'], event['line']
        network = not kind.startswith('host-')
        phase1 = "**Phase 1: Completed pre-decoding.\n"
        if not (network and omit_network_full): phase1 += "\tfull event: '"+line+"'\n"
        fields = {'name': 'json' if network else 'sshd'}
        if network:
            source = json.loads(line)
            fields.update({k: str(source[k]) for k in ('timestamp','src_ip','dest_ip','src_port','dest_port','proto')})
            fields.update({'alert.'+k: str(v) for k,v in source['alert'].items()})
            rid, level = ('100100',3) if kind == 'unknown-volume' else ('100103',8)
            description = m.NEUTRAL_DESCRIPTION if rid == '100103' else 'Generic Suricata source event'
            groups = ['suricata','ids','soc_correlation']
            mitre = None
        else:
            fields.update(srcip='10.77.20.20',dstuser='fixture_user')
            success = kind == 'host-success'
            rid,level = ('5715',3) if success else ('5716',5)
            description = 'sshd: authentication success.' if success else 'sshd: authentication failed.'
            groups = ['syslog','sshd','authentication_success' if success else 'authentication_failed']
            mitre = ['T1078','T1021'] if success else ['T1110']
        phase2 = '**Phase 2: Completed decoding.\n'+''.join("\t"+k+": '"+v+"'\n" for k,v in fields.items())
        phase3 = ("**Phase 3: Completed filtering (rules).\n\tid: '"+rid+"'\n\tlevel: '"+str(level)+
            "'\n\tdescription: '"+description+"'\n\tgroups: '"+repr(groups)+"'\n")
        if mitre: phase3 += "\tmitre.id: '"+repr(mitre)+"'\n"
        parts.append(phase1+phase2+phase3+'**Alert to be generated.\n')
    return ''.join(parts).encode()


def command(body, *, stdout=b'\n', exit_code=0):
    return m.command_record(['FAKE_NATIVE_ONLY'], exit_code, stdout, body,
        owned_child_reaped=True, command_error=None)


def test_import_is_inert_and_manifest_is_explicitly_synthetic(monkeypatch):
    monkeypatch.setattr(m.subprocess,'Popen',lambda *a,**k: pytest.fail('No native process allowed'))
    manifest=m.build_fixture_manifest()
    assert manifest['data_provenance']=='SYNTHETIC'
    assert len(manifest['cases'])==11 and sum(len(v['events'])for v in manifest['cases'])==20
    assert m.validate_fixtures(m.encoded(manifest))==manifest
    assert 'wazuh-logtest' not in m.modern_argv(Path('/clone'))[0]
    assert m.modern_argv(Path('/clone'))[-1].replace('\\','/').endswith('/framework/scripts/wazuh_logtest.py')


@pytest.mark.parametrize('change',['missing','extra','source','expected','duplicate-json'])
def test_fixture_mutation_or_caller_expectation_injection_is_rejected(change):
    manifest=m.build_fixture_manifest()
    if change=='missing':manifest['cases'].pop()
    if change=='extra':manifest['private']='value'
    if change=='source':manifest['cases'][0]['events'][0]['line']='actual source cannot be substituted'
    if change=='expected':manifest['cases'][0]['expected_rule']='100111'
    raw=m.encoded(manifest)
    if change=='duplicate-json':raw=b'{"schema_version":1,"schema_version":1}'
    with pytest.raises(m.Blocked):m.validate_fixtures(raw)


def test_archive_validation_does_not_select_secrets():
    raw=archive([('etc/client.keys',b'PRIVATE_KEY_MATERIAL',tarfile.REGTYPE,''),
                 ('etc/sslmanager.key',b'PRIVATE_KEY_MATERIAL',tarfile.REGTYPE,''),
                 ('etc/api/configuration/api.yaml',b'PRIVATE_API_SECRET',tarfile.REGTYPE,'')])
    selected,receipt=m.validate_archive(raw)
    assert selected['etc/ossec.conf']==config()
    assert not any('client.keys'in p or '/api/'in p or p.endswith('.key')for p in selected)
    assert 'PRIVATE'not in json.dumps(receipt)
    assert receipt['whole_archive_validated_before_restore']is True


@pytest.mark.parametrize('name,kind,link',[('../escape',tarfile.REGTYPE,''),
    ('/etc/absolute',tarfile.REGTYPE,''),('etc/../escape',tarfile.REGTYPE,''),
    ('etc/link',tarfile.SYMTYPE,'ossec.conf'),('etc/hard',tarfile.LNKTYPE,'etc/ossec.conf'),
    ('etc/device',tarfile.CHRTYPE,''),('etc/ossec.conf',tarfile.REGTYPE,''),
    ('etc\\escape',tarfile.REGTYPE,'')])
def test_archive_escape_duplicate_and_special_file_rejected(name,kind,link):
    with pytest.raises(m.Blocked):m.validate_archive(archive([(name,b'fixture',kind,link)]))


@pytest.mark.parametrize('change',['trailing','truncated','missing','bound'])
def test_archive_container_bounds_and_required_inputs(change,monkeypatch):
    raw=archive(omit=('etc/ossec.conf',)if change=='missing'else())
    if change=='trailing':raw+=b'HIDDEN_UNVERIFIED_ENTRY'
    if change=='truncated':raw=raw[:2048]
    if change=='bound':monkeypatch.setattr(m,'MAX_MEMBER_BYTES',16)
    with pytest.raises((m.Blocked,tarfile.TarError)):m.validate_archive(raw)


def test_derive_accepts_three_roots_and_keeps_only_reviewed_sections():
    data,receipt=m.derive_config(config())
    assert receipt['original_ossec_config_block_count']==3
    tree=m.ET.fromstring(data)
    assert [v.tag for v in tree]==['ruleset','rule_test']
    assert receipt['structural_diff_omitted_sections']=={'global':1,'auth':1}
    assert receipt['secret_section_values_or_original_configuration_exported']is False


@pytest.mark.parametrize('raw',[b'<ossec_config><password>PRIVATE_VALUE</password></ossec_config>',
    b'<!DOCTYPE x><ossec_config/>',b'<wrong/>',
    config().replace(b'ruleset/rules',b'../../outside'),
    config().replace(b'<threads>1</threads>',b'<threads>999</threads>')])
def test_unknown_or_sensitive_config_fails_closed(raw):
    with pytest.raises(m.Blocked):m.derive_config(raw)


def test_restore_keeps_original_option_bytes_and_config_and_explicit_permissions(tmp_path,monkeypatch):
    (tmp_path/'etc').mkdir();selected,_=m.validate_archive(archive());calls=[]
    monkeypatch.setattr(m.os,'chown',lambda *args:calls.append(args),raising=False)
    data,receipt,_=m.install_selected(selected,b'<candidate/>',tmp_path,{'uid':123,'gid':456})
    assert (tmp_path/'etc/internal_options.conf').read_bytes()==selected['etc/internal_options.conf']
    assert (tmp_path/'etc/ossec.conf').read_bytes()==config()
    assert (tmp_path/'etc/rules/local_rules.xml').read_bytes()==b'<candidate/>'
    assert receipt['original_internal_and_local_options_exact_bytes_preserved']is True
    assert any(v[0]==tmp_path/'etc'and v[1:]==(0,456)for v in calls)
    assert b'<auth>'not in data


@pytest.mark.parametrize('case',m.build_fixture_manifest()['cases'],ids=lambda v:v['case_id'])
def test_complete_native_phases_validate_and_preserve_vendor_mitre(case):
    result=m.validate_case(case,command(render_case(case)))
    assert result['result']=='PASS' and result['phase_stream']=='stderr'
    for row in result['observed']:
        if row['event_kind']=='host-success':assert 'T1078'in row['vendor_mitre_metadata']['mitre.id']
        assert row['mitre_scope']=='NATIVE_RULE_METADATA_NOT_VERIFIED_BEHAVIOR_MAPPING'


def test_network_no_full_log_requires_all_decoded_fields():
    case=m.build_fixture_manifest()['cases'][0]
    body=render_case(case,omit_network_full=True)
    assert m.validate_case(case,command(body))['observed'][0]['input_binding'].startswith('EXACT_DECODED_FIELDS_ONLY')
    body=body.replace(b"\talert.rev: '3'\n",b'')
    with pytest.raises(m.Blocked):m.validate_case(case,command(body))


@pytest.mark.parametrize('change',['missing-phase','missing-full-host','wrong-full','extra-error',
    'missing-id','duplicate-field','missing-source','two-streams','zero-only','nonzero'])
def test_native_exit_zero_or_partial_fields_never_supply_semantic_pass(change):
    case=m.build_fixture_manifest()['cases'][3];body=render_case(case);stdout=b'\n';code=0
    if change=='missing-phase':body=body.replace(b'**Phase 2:',b'NO_SECOND_PHASE:')
    if change=='missing-full-host':body=b'\n'.join(v for v in body.splitlines()if b'full event:'not in v)
    if change=='wrong-full':body=body.replace(b'fixture_user from',b'other_user from',1)
    if change=='extra-error':body+=b'** Wazuh-logtest error when connecting with wazuh-analysisd\n'
    if change=='missing-id':body=body.replace(b"\tid: '5716'\n",b'')
    if change=='duplicate-field':body+=b"\tid: '5716'\n"
    if change=='missing-source':body=body.replace(b"\tsrcip: '10.77.20.20'\n",b'')
    if change=='two-streams':stdout=body
    if change=='zero-only':body=b'Starting wazuh-logtest v4.14.7\n'
    if change=='nonzero':code=1
    with pytest.raises(m.Blocked):m.validate_case(case,command(body,stdout=stdout,exit_code=code))


@pytest.mark.parametrize('change',['cross','automatic-mitre','outcome'])
def test_known_semantic_regressions_are_failures_not_characterization(change):
    case=m.build_fixture_manifest()['cases'][0];body=render_case(case)
    if change=='cross':body=body.replace(b"id: '100103'",b"id: '100111'")
    if change=='automatic-mitre':body=body.replace(b'**Alert to be generated.',b"\tmitre.id: '['T1110']'\n**Alert to be generated.")
    if change=='outcome':body=body.replace(b"'soc_correlation'",b"'soc_correlation', 'authentication_failed'")
    with pytest.raises(m.SemanticFailure):m.validate_case(case,command(body))


def test_unknown_vendor_outcome_remains_blocked():
    case=m.build_fixture_manifest()['cases'][3]
    body=render_case(case).replace(b'authentication_failed',b'authentication_failures')
    with pytest.raises(m.Blocked,match='HOST_VENDOR_OUTCOME_UNCHARACTERIZED'):
        m.validate_case(case,command(body))


def test_partial_output_preserved_with_hash_and_cannot_pass():
    result=command(b'x'*(m.MAX_COMMAND_OUTPUT+1),stdout=b'')
    assert result['outputs_complete']is False
    assert len(m.output_bytes(result,'stderr'))==m.MAX_COMMAND_OUTPUT
    with pytest.raises(m.Blocked):m.require_command(result)


class FakeSession:
    def __init__(self,events,fail_cleanup=False):self.events=events;self.fail_cleanup=fail_cleanup
    def start(self):self.events.append('start')
    def pump(self):pass
    def stop(self):
        self.events.append('stop')
        return {'owned_children_cleaned':True,'drain_error_type':'FakeOverflow'if self.fail_cleanup else None,
                'runtime_errors_absent':True,
                'shutdown_observed_alive':True,'shutdown_requested':True,'shutdown_identity_verified':True,
                'shutdown_signal':15,'exit_code':1,
                'child_identity':{'pid':231,'pgid':231},'shutdown_identity':{'pid':231,'pgid':231},
                'shutdown_target_pid':231,'shutdown_target_pgid':231,
                'native_output':{'outputs_complete':not self.fail_cleanup}}


class FakeRunner:
    root=Path('/FAKE_CLONE')
    def __init__(self,cases,events):self.cases=iter(cases);self.calls=[];self.events=events
    def run(self,argv,data,timeout,tick):
        self.events.append('logtest');case=next(self.cases);self.calls.append((argv,data))
        assert data==('\n'.join(v['line']for v in case['events'])+'\n').encode()
        return command(render_case(case))


def test_each_sequence_has_a_fresh_supervisor_and_one_complete_modern_cli():
    manifest=m.build_fixture_manifest();events=[];runner=FakeRunner(manifest['cases'],events)
    results,cleaned=m.execute_scenarios(manifest,runner,lambda:FakeSession(events))
    assert cleaned and all(v['result']=='PASS'for v in results)
    assert events==['start','logtest','stop']*11 and len(runner.calls)==11
    assert all(call[0][0].replace('\\','/').endswith('/framework/python/bin/python3')for call in runner.calls)


def test_daemon_output_failure_blocks_even_when_child_was_cleaned():
    manifest=m.build_fixture_manifest();events=[];runner=FakeRunner(manifest['cases'],events)
    results,cleaned=m.execute_scenarios(manifest,runner,lambda:FakeSession(events,True))
    assert not cleaned and len(results)==1 and results[0]['result']=='BLOCKED'
    assert results[0]['analysisd_session']['owned_children_cleaned']is True


def test_actual_warning_boundary_is_not_custom_mitre_but_remains_blocked():
    case=m.build_fixture_manifest()['cases'][5]
    warning=b"** Wazuh-Logtest: WARNING: Mitre Technique ID 'T1110.001' not found in database.\n"
    body=render_case(case).replace(b'**Alert to be generated.\n',b'**Alert to be generated.\n'+warning,1)
    parsed=m.parse_stream(body)
    assert len(parsed)==2 and all(v['end_marker_verified']for v in parsed)
    assert not any('T1110'in v for v in parsed[0]['phase3_text'])
    assert m.native_diagnostics(body)['warnings']==[warning.decode().strip()]
    with pytest.raises(m.Blocked,match='NATIVE_LOGTEST_WARNING_UNCHARACTERIZED'):
        m.validate_case(case,command(body))


@pytest.mark.parametrize('change',['missing','duplicate','orphan-field','orphan-marker'])
def test_native_event_end_markers_are_mandatory_and_exclusive(change):
    case=m.build_fixture_manifest()['cases'][0];body=render_case(case)
    if change=='missing':body=body.replace(b'**Alert to be generated.\n',b'')
    if change=='duplicate':body+=b'**Alert to be generated.\n'
    if change=='orphan-field':body+=b"\tmitre.id: '['T1110']'\n"
    if change=='orphan-marker':body=b'**Alert to be generated.\n'+body
    with pytest.raises(m.Blocked):m.validate_case(case,command(body))


@pytest.mark.parametrize('body',[
    b'2026/11/25 15:03:47 wazuh-analysisd: ERROR: Mitre matrix information could not be loaded.\n',
    b'2026/11/25 15:03:47 wazuh-db: CRITICAL: failed\n',
    b"2026/11/25 15:03:47 wazuh-analysisd: INFO: Cannot find 'queue/db/wdb'. Waiting\n",
    b'** Wazuh-logtest error when connecting with wazuh-analysisd\n'])
def test_timestamped_runtime_error_and_missing_dependency_cannot_pass(body):
    assert m.native_diagnostics(body)['errors']
    with pytest.raises(m.Blocked):m.require_command(command(body))


def test_unexpected_native_session_reset_is_retained_and_blocked():
    case=m.build_fixture_manifest()['cases'][3]
    body=render_case(case)+b'** Wazuh-Logtest: WARNING: New session was created with token unexpected\n'
    with pytest.raises(m.Blocked,match='NATIVE_LOGTEST_WARNING_UNCHARACTERIZED'):
        m.validate_case(case,command(body))


def test_plain_python_logging_session_reset_is_blocked_without_warning_label():
    case=m.build_fixture_manifest()['cases'][5]
    message=b'New session was created with token fixture-reset\n'
    body=render_case(case).replace(b'**Alert to be generated.\n',b'**Alert to be generated.\n'+message,1)
    assert m.native_diagnostics(body)['warnings']==[message.decode().strip()]
    with pytest.raises(m.Blocked,match='NATIVE_LOGTEST_WARNING_UNCHARACTERIZED'):
        m.validate_case(case,command(body))


@pytest.mark.parametrize('text',['queue/db/wdb','/var/ossec/queue/db/wdb'])
def test_database_socket_resolution_is_exact_and_separate(text):
    root=Path('/var/ossec')
    assert m.resolve_wdb_socket_path(text,root,str(root),'/')==root/'queue/db/wdb'
    assert m.resolve_socket_path(text,root,str(root),'/')is None


@pytest.mark.parametrize('text',['queue/db/other','queue/db/../wdb','queue/db//wdb','/var/ossec/queue/db/wdb/','queue/sockets/wdb'])
def test_database_socket_resolver_never_broadens_queue_allowlist(text):
    assert m.resolve_wdb_socket_path(text,Path('/var/ossec'),'/var/ossec','/')is None


def test_database_relative_socket_requires_observed_process_root():
    with pytest.raises(m.Blocked):m.resolve_wdb_socket_path('queue/db/wdb',Path('/var/ossec'),'/tmp','/')


def mitre_body():
    return b'ok '+m.encoded([{'id':v}for v in m.MITRE_IDS])


def test_mitre_response_uses_external_ids_and_exact_native_wire_frame():
    body=mitre_body();header=struct.pack('<I',len(body))
    assert m.validate_mitre_response(header,body)==list(m.MITRE_IDS)
    assert 'reference r join technique t on t.id=r.id'in m.MITRE_QUERY
    assert "r.source='mitre-attack'"in m.MITRE_QUERY and "r.type='technique'"in m.MITRE_QUERY


@pytest.mark.parametrize('kind',['err','due','wrong-length','missing','duplicate','extra','unknown','wrong-order','uuid'])
def test_mitre_availability_requires_positive_exact_five_ids(kind):
    rows=[{'id':v}for v in m.MITRE_IDS]
    if kind=='missing':rows.pop()
    if kind=='duplicate':rows[-1]=rows[0]
    if kind=='extra':rows.append({'id':'T9999'})
    if kind=='unknown':rows[-1]={'id':'T9999'}
    if kind=='wrong-order':rows.reverse()
    if kind=='uuid':rows[0]={'id':'attack-pattern--fixture-uuid'}
    body=(kind.encode()if kind in {'err','due'}else b'ok')+b' '+m.encoded(rows)
    header=struct.pack('<I',len(body)+(kind=='wrong-length'))
    with pytest.raises(m.Blocked):m.validate_mitre_response(header,body)


def test_image_catalog_is_observed_locally_and_missing_never_injected(tmp_path):
    with pytest.raises(FileNotFoundError):m.observe_image_mitre(tmp_path)
    path=tmp_path/'var/db/mitre.db';path.parent.mkdir(parents=True)
    raw=b'SQLite format 3\0'+b'LOCAL_IMAGE_FIXTURE_NOT_PRODUCTION'*4;path.write_bytes(raw)
    result=m.observe_image_mitre(tmp_path)
    assert result['bytes']==len(raw)and result['sha256']==m.sha(raw)
    assert result['origin']=='EXISTING_FIXED_IMAGE_ARTIFACT_NO_PRODUCTION_COPY'
    path.write_bytes(b'NOT A DATABASE')
    with pytest.raises(m.Blocked):m.observe_image_mitre(tmp_path)


def test_runtime_log_checkpoint_excludes_old_bytes_and_refuses_truncation(tmp_path):
    path=tmp_path/'logs/ossec.log';path.parent.mkdir();path.write_bytes(b'OLD ERROR NOT THIS SESSION\n')
    observation=m.RuntimeLog(tmp_path)
    with path.open('ab')as stream:stream.write(b'new current INFO\n')
    assert observation.read()==b'new current INFO\n'
    record=observation.record()
    assert base64.b64decode(record['base64'])==observation.read()and record['sha256']==m.sha(observation.read())
    path.write_bytes(b'')
    with pytest.raises(m.Blocked):observation.read()


class FakeSocket:
    def __init__(self,body,peer=231):self.body=bytearray(struct.pack('<I',len(body))+body);self.peer=peer;self.sent=b'';self.path=None
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def settimeout(self,value):pass
    def connect(self,path):self.path=path
    def getsockopt(self,*args):return struct.pack('3i',self.peer,999,999)
    def sendall(self,data):self.sent=data
    def recv(self,size):
        data=bytes(self.body[:min(size,3)]);del self.body[:len(data)];return data


def fake_database(monkeypatch,peer=231,body=None):
    database=m.NativeDatabase(Path('/var/ossec'),m.Budget())
    database.pin={'pid':231};database.process=SimpleNamespace(pid=231,poll=lambda:None)
    database.sockets={str(database.root/'queue/db/wdb'):(1,2)}
    monkeypatch.setattr(database,'health',lambda:None)
    monkeypatch.setattr(m,'process_pin',lambda *args:database.pin)
    monkeypatch.setattr(m,'owned_sockets',lambda *args:database.sockets)
    connection=FakeSocket(mitre_body()if body is None else body,peer)
    monkeypatch.setattr(m.socket,'SO_PEERCRED',17,raising=False)
    monkeypatch.setattr(m.socket,'AF_UNIX',1,raising=False)
    monkeypatch.setattr(m.socket,'socket',lambda *args:connection)
    return database,connection


def test_database_probe_binds_peer_fd_query_and_positive_frame(monkeypatch):
    database,connection=fake_database(monkeypatch);result=database.probe()
    request=m.MITRE_QUERY.encode()
    assert connection.sent==struct.pack('<I',len(request))+request
    assert result['result']=='PASS'and result['peer_pid']==231 and result['owned_socket_fd_verified']is True
    body=base64.b64decode(result['response_base64']);header=base64.b64decode(result['response_header_base64'])
    assert len(body)==result['response_bytes']==struct.unpack('<I',header)[0]
    assert m.sha(body)==result['response_sha256']and result['ids']==list(m.MITRE_IDS)
    assert database.report['availability_probes']==[result]


def test_database_probe_refuses_another_process_peer_and_retains_failure(monkeypatch):
    database,connection=fake_database(monkeypatch,peer=999)
    with pytest.raises(m.Blocked,match='WDB_PEER_NOT_OWNED_CHILD'):database.probe()
    assert not connection.sent and database.report['availability_probes'][0]['result']=='BLOCKED'


def test_database_unavailable_blocks_before_any_cli_or_analysisd():
    events=[];manifest={'cases':m.build_fixture_manifest()['cases'][:1]};runner=FakeRunner(manifest['cases'],events)
    def dependency():raise m.Blocked('WDB_UNAVAILABLE')
    result,cleaned=m.execute_scenarios(manifest,runner,lambda:FakeSession(events),dependency)
    assert result[0]['result']=='BLOCKED'and not runner.calls and events==['stop']


def test_positive_dependency_probe_is_bound_to_every_case():
    manifest=m.build_fixture_manifest();events=[];runner=FakeRunner(manifest['cases'],events);probes=[]
    def dependency():
        row={'result':'PASS','sequence':len(probes)};probes.append(row);return row
    results,cleaned=m.execute_scenarios(manifest,runner,lambda:FakeSession(events),dependency)
    assert cleaned and [v['database_probe']for v in results]==probes and len(probes)==11


@pytest.mark.parametrize('code',[0,1,-15,-9])
def test_native_foreground_exit_one_only_with_owned_requested_shutdown(code):
    report={'shutdown_observed_alive':True,'shutdown_requested':True,'shutdown_identity_verified':True,
        'shutdown_signal':15,'exit_code':code,'child_identity':{'pid':231,'pgid':231},
        'shutdown_identity':{'pid':231,'pgid':231},'shutdown_target_pid':231,'shutdown_target_pgid':231}
    m.require_owned_shutdown(report)
    for key in ('shutdown_observed_alive','shutdown_requested','shutdown_identity_verified'):
        mutated=dict(report);mutated[key]=False
        with pytest.raises(m.Blocked):m.require_owned_shutdown(mutated)


@pytest.mark.parametrize('text', ['queue/sockets/logtest','/var/ossec/queue/sockets/logtest'])
def test_absolute_and_relative_observed_socket_names_bind_to_clone(text):
    root=Path('/var/ossec')
    assert m.resolve_socket_path(text,root,str(root),'/')==root/'queue/sockets/logtest'


@pytest.mark.parametrize('text',['queue/sockets/../secret','queue/sockets//logtest','queue/sockets/logtest/'])
def test_socket_path_ambiguity_is_rejected(text):
    with pytest.raises(m.Blocked):m.resolve_socket_path(text,Path('/var/ossec'),'/var/ossec','/')


def test_unrelated_owned_socket_is_not_misinterpreted_as_logtest():
    assert m.resolve_socket_path('queue/alerts/ar',Path('/var/ossec'),'/var/ossec','/')is None


def test_exhausted_budget_does_not_spawn_child(monkeypatch):
    runner=m.NativeRunner(Path('/FAKE_CLONE'),m.Budget(-1))
    monkeypatch.setattr(m.subprocess,'Popen',lambda *a,**k:pytest.fail('Budget failed before spawn'))
    with pytest.raises(m.Blocked):runner.run(['/FAKE_CLONE/binary'])


def test_pin_setup_failure_still_reaps_owned_child(monkeypatch):
    class FakeProcess:
        pid=12345;returncode=None
        stdin=io.BytesIO();stdout=io.BytesIO();stderr=io.BytesIO()
        def poll(self):return self.returncode
        def wait(self,timeout):self.returncode=-15;return -15
    process=FakeProcess();signals=[]
    monkeypatch.setattr(m.subprocess,'Popen',lambda *a,**k:process)
    monkeypatch.setattr(m,'process_pin',lambda *a:(_ for _ in ()).throw(m.Blocked('FAKE_PIN_REJECTED')))
    def stop(p,pin,expected,sig):signals.append(sig);p.returncode=-15
    monkeypatch.setattr(m,'signal_owned',stop)
    result=m.NativeRunner(Path('/FAKE_CLONE'),m.Budget()).run(['/FAKE_CLONE/binary'])
    assert signals and process.poll()==-15 and result['owned_child_reaped']is True
    assert result['command_error']=='Blocked'


def test_daemon_cleanup_still_signals_after_pump_failure(monkeypatch):
    class FakeProcess:
        pid=12345;returncode=None
        stdout=io.BytesIO();stderr=io.BytesIO()
        def poll(self):return self.returncode
        def wait(self,timeout):self.returncode=-15;return -15
    session=m.NativeSession(Path('/FAKE_CLONE'),m.Budget());session.process=FakeProcess();session.pin={'fake':True}
    session.pump=lambda:(_ for _ in ()).throw(m.Blocked('FAKE_DRAIN_FAILURE'))
    monkeypatch.setattr(m,'owned_sockets',lambda *a:{})
    monkeypatch.setattr(m,'assert_no_daemons',lambda *a:None)
    signals=[]
    def stop(p,pin,expected,sig):signals.append(sig);p.returncode=-15
    monkeypatch.setattr(m,'signal_owned',stop)
    receipt=session.stop()
    assert signals and receipt['owned_children_cleaned']is True
    assert receipt['drain_error_type']=='Blocked'


def test_ar_conf_exact_bytes_restored_but_other_shared_and_keys_not_selected(tmp_path,monkeypatch):
    ar=b'fixture-safe-ar-config\n'
    raw=archive([('etc/shared/ar.conf',ar,tarfile.REGTYPE,''),
        ('etc/shared/other.conf',b'PRIVATE_OTHER_SHARED',tarfile.REGTYPE,''),
        ('etc/shared/ar.conf.key',b'PRIVATE_KEY',tarfile.REGTYPE,''),
        ('etc/sslmanager.key',b'PRIVATE_KEY',tarfile.REGTYPE,''),
        ('etc/client.keys',b'PRIVATE_AGENT_KEYS',tarfile.REGTYPE,'')])
    selected,receipt=m.validate_archive(raw)
    assert selected['etc/shared/ar.conf']==ar
    assert set(selected).isdisjoint({'etc/shared/other.conf','etc/shared/ar.conf.key',
                                   'etc/sslmanager.key','etc/client.keys'})
    (tmp_path/'etc').mkdir()
    monkeypatch.setattr(m.os,'chown',lambda *args:None,raising=False)
    m.install_selected(selected,b'<candidate/>',tmp_path,{'uid':123,'gid':456})
    assert (tmp_path/'etc/shared/ar.conf').read_bytes()==ar
    assert not (tmp_path/'etc/shared/other.conf').exists()
    assert not (tmp_path/'etc/shared/ar.conf.key').exists()
    assert receipt['private_keys_client_keys_api_configuration_extracted']is False


@pytest.mark.parametrize('kind,link',[(tarfile.SYMTYPE,'../client.keys'),
                                    (tarfile.LNKTYPE,'etc/client.keys')])
def test_allowlisted_ar_conf_still_cannot_be_link_or_special_file(kind,link):
    with pytest.raises(m.Blocked):
        m.validate_archive(archive([('etc/shared/ar.conf',b'',kind,link)]))
