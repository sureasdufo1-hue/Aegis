"""Synthetic local consumer regressions; no native/runtime acceptance evidence.

Records marked RUNTIME below exercise declared-provenance filtering with fake
loaded records and temporary local files. They are not actual Lab observations.
"""
import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from analyzer.ai.localization.interpreter import SecurityEventInterpreter
from analyzer.detection.batch_correlation import BatchCorrelationEngine
from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity
from dashboard import rules_manager as rules
from dashboard import telemetry

SYN = 'SOC-ANOMALY: SSH-port TCP SYN packet volume threshold matched (5 packets in 30 seconds)'
POST = 'SOC-ANOMALY: HTTP POST request volume to login URI threshold matched (10 requests in 60 seconds)'
LEGACY_SYN = 'SOC-ANOMALY: High-Frequency SSH Connection Threshold Exceeded (Potential Brute Force Attempt)'
LEGACY_POST = 'SOC-ANOMALY: High-Volume HTTP POST to Login Endpoint (Potential Web Auth Brute Force)'
NOW = datetime(2026, 11, 26, 1, 0, tzinfo=UTC)
VOLUMES = [(EngineType.SURICATA, 9020001, SYN),
           (EngineType.SURICATA, 9020010, POST),
           (EngineType.WAZUH, 100103, 'SOC-AUTH: High-Frequency Brute Force Authentication Attempt')]
AUTH_RULES = (
    '# SYNTHETIC source fixture, not native/deployment evidence.\n'
    f'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"{SYN}"; flow:to_server; flags:S; threshold:type both, track by_src, count 5, seconds 30; classtype:misc-activity; sid:9020001; rev:3; metadata:severity Medium, confidence Low;)\n'
    f'alert http $EXTERNAL_NET any -> $HOME_NET [80,443,3000] (msg:"{POST}"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/login"; threshold:type both, track by_src, count 10, seconds 60; classtype:misc-activity; sid:9020010; rev:3; metadata:severity Medium, confidence Low;)\n'
)


def alert(sid=9020001, *, engine=EngineType.SURICATA, signature=SYN,
          severity=Severity.MEDIUM, seconds=0, gid=1, rev=3, mitre=None, dst='10.77.30.20'):
    return NormalizedAlert(
        id=f'SYNTHETIC-CONSUMER-{engine}-{sid}-{seconds}', timestamp=NOW + timedelta(seconds=seconds),
        engine=engine, data_provenance=DataProvenance.SYNTHETIC, signature=signature,
        sid=sid, gid=gid, rev=rev, src_ip='10.77.20.20', dst_ip=dst,
        dst_port=22 if sid == 9020001 else 80, severity=severity, mitre_technique=mitre,
        raw_data={'data_provenance': 'SYNTHETIC', 'scope': 'PURE_LOCAL_CONSUMER_TEST'},
    )


@pytest.mark.parametrize('engine,sid,signature', VOLUMES)
@pytest.mark.parametrize('rev', [2, 3])
def test_owned_volume_precedes_stale_attack_labels(engine, sid, signature, rev):
    item = alert(sid, engine=engine, signature=signature + ' BRUTE FORCE SQL',
                 mitre='T1110.001', severity=Severity.CRITICAL, rev=rev)
    before = item.model_dump()
    core = CorrelationEngine()
    assert core.classify_stage(item) == 'Generic Security Activity'
    assert core.process_alert(item) is None
    assert item.model_dump() == before and core.ip_sessions[item.src_ip] == [item]


@pytest.mark.parametrize('engine,sid,signature', VOLUMES)
@pytest.mark.parametrize('reverse', [False, True])
def test_recon_and_neutral_volume_are_not_two_attack_stages(engine, sid, signature, reverse):
    items = [alert(9000001, signature='Port scan', seconds=0),
             alert(sid, engine=engine, signature=signature, seconds=10, severity=Severity.CRITICAL, mitre='T1110')]
    if reverse:
        items.reverse()
    before = [item.model_dump() for item in items]
    core = CorrelationEngine()
    assert all(core.process_alert(item) is None for item in items)
    assert len(core.ip_sessions[items[0].src_ip]) == 2
    assert BatchCorrelationEngine().analyze_alert_batch(items) == []
    assert [item.model_dump() for item in items] == before


@pytest.mark.parametrize('engine,sid,signature', VOLUMES)
def test_neutral_volume_does_not_raise_web_candidate_priority_or_select_ssh(engine, sid, signature):
    recon = alert(9000001, signature='Port scan', seconds=0, mitre='T1046')
    web = alert(9010001, signature='SQL Injection Attempt', severity=Severity.HIGH, seconds=10, mitre='T1190')
    neutral = alert(sid, engine=engine, signature=signature, severity=Severity.CRITICAL,
                    seconds=20, mitre='T1110.001')
    core = CorrelationEngine()
    assert core.process_alert(recon) is None
    before = core.process_alert(web)
    after = core.process_alert(neutral)
    assert before and after
    assert after.highest_severity == before.highest_severity == Severity.HIGH
    assert after.playbook_ref == before.playbook_ref == 'playbooks/03_web_attack_investigation.md'
    assert after.attack_stages == before.attack_stages
    assert after.incident_id == before.incident_id
    assert after.start_time == before.start_time and after.last_seen == before.last_seen
    assert after.activity_status == 'SUSPICIOUS_ATTEMPT'
    assert len(after.alerts) == 3 and neutral in after.alerts
    campaign = BatchCorrelationEngine().analyze_alert_batch([recon, web, neutral])[0]
    assert campaign.highest_severity == Severity.HIGH and campaign.remediation_priority == 'P1-HIGH'
    assert campaign.recommended_playbook == 'playbooks/03_web_attack_investigation.md'
    assert campaign.mitre_techniques == ['T1046', 'T1190']
    assert len(campaign.alerts) == campaign.total_alerts == 3


def test_volume_cannot_supply_batch_long_dwell_or_slow_attack_pattern():
    volume = [alert(seconds=offset, severity=Severity.CRITICAL, mitre='T1110') for offset in (0, 3600, 7200)]
    batch = BatchCorrelationEngine()
    assert batch.analyze_alert_batch(volume) == []
    assert batch.analyze_alert_batch([alert(9000001, signature='Port scan'), *volume]) == []
    web = alert(9010001, signature='SQL Injection Attempt', severity=Severity.HIGH, seconds=10)
    campaign = batch.analyze_alert_batch([alert(9000001, signature='Port scan'), web, *volume])[0]
    assert campaign.dwell_time_hours == 0 and not campaign.is_low_and_slow
    assert campaign.pattern_type == 'RAPID_MULTI_STAGE'
    assert campaign.highest_severity == Severity.HIGH


@pytest.mark.parametrize('engine,sid,signature', VOLUMES)
def test_neutral_other_destination_is_retained_without_becoming_an_attack_target(engine, sid, signature):
    recon = alert(9000001, signature='Port scan')
    web = alert(9010001, signature='SQL Injection Attempt', severity=Severity.HIGH, seconds=10)
    neutral = alert(sid, engine=engine, signature=signature, seconds=20, dst='10.77.30.21')
    core = CorrelationEngine()
    core.process_alert(recon)
    core.process_alert(web)
    incident = core.process_alert(neutral)
    assert incident.target_ips == ['10.77.30.20'] and 'across 1 target host(s)' in incident.verdict
    assert incident.verdict.startswith('UNRESOLVED: Correlation candidate')
    assert neutral in incident.alerts
    campaign = BatchCorrelationEngine().analyze_alert_batch([recon, web, neutral])[0]
    assert campaign.targeted_ips == ['10.77.30.20'] and 'across 1 target host(s)' in campaign.verdict
    assert neutral in campaign.alerts


def test_earlier_neutral_observation_does_not_start_an_incident_scope():
    core = CorrelationEngine()
    neutral = alert(seconds=-100, severity=Severity.CRITICAL)
    core.process_alert(neutral)
    web = alert(9010040, signature='Critical Web Exploit Attempt', seconds=10, severity=Severity.CRITICAL)
    incident = core.process_alert(web)
    assert incident.start_time == incident.last_seen == web.timestamp
    assert incident.incident_id.endswith(str(int(web.timestamp.timestamp())))
    assert neutral in incident.alerts


def test_reverse_arrival_keeps_actionable_event_time_scope_and_identity():
    core = CorrelationEngine()
    recon = alert(9000001, signature='Port scan', seconds=0)
    web = alert(9010001, signature='SQL Injection Attempt', seconds=10, severity=Severity.HIGH)
    neutral = alert(seconds=100, severity=Severity.CRITICAL)
    assert core.process_alert(web) is None
    before = core.process_alert(recon)  # Older source event arrives second.
    after = core.process_alert(neutral)
    assert before and after
    assert before.start_time == after.start_time == recon.timestamp
    assert before.last_seen == after.last_seen == web.timestamp
    assert before.start_time <= before.last_seen
    assert before.incident_id == after.incident_id == f'INC-{web.src_ip}-synthetic-{int(web.timestamp.timestamp())}'
    assert after.highest_severity == Severity.HIGH and neutral in after.alerts


@pytest.mark.parametrize('engine,sid,gid', [(EngineType.SNORT, 9020001, 1),
                                           (EngineType.SURICATA, 9020001, 2),
                                           (EngineType.SURICATA, 100103, 1)])
def test_native_id_on_another_owner_is_not_silently_reclassified(engine, sid, gid):
    item = alert(sid, engine=engine, gid=gid, signature='SQL Injection Attempt')
    assert CorrelationEngine().classify_stage(item) == '2. Initial Access / Exploitation'


def test_critical_web_and_existing_c2_classification_are_preserved_not_revalidated():
    core = CorrelationEngine()
    critical = alert(9010040, signature='Critical Web Exploit Attempt', severity=Severity.CRITICAL)
    assert core.process_alert(critical).highest_severity == Severity.CRITICAL
    assert core.classify_stage(alert(9030010, signature='Reverse Shell')) == '3. Command & Control / Execution'
    assert core.window == timedelta(minutes=15)  # Approved window drift is now corrected.


@pytest.mark.parametrize('signature,kind', [(SYN, 'SYN'), (POST, 'POST'),
                                          (LEGACY_SYN, 'SYN'), (LEGACY_POST, 'POST'),
                                          ('SOC-ATTACK: SSH Brute Force Attack - High Frequency Connection Threshold Exceeded', 'SYN')])
def test_known_volume_translation_does_not_invent_authentication(signature, kind):
    value = SecurityEventInterpreter().interpret_alert(signature, mitre_id='T1110.001')
    assert kind in value['korean_title'] and value['source_signature'] == signature
    assert '우회하려는 시도' not in value['security_meaning']
    assert '탈취하려는 공격' not in value['security_meaning']
    assert '확인되지 않습니다' in value['security_meaning']
    assert all('ATT&CK' not in text and 'T1110' not in text for text in value['recommended_checks'])
    critical = SecurityEventInterpreter().interpret_alert(signature, severity='CRITICAL')
    assert '긴급 침해 사고' not in critical['severity_desc']


def test_alert_cache_includes_every_semantic_context_input():
    interpreter = SecurityEventInterpreter()
    signature = 'Unclassified synthetic test observation'
    a = interpreter.interpret_alert(signature, category='one', severity='MEDIUM', mitre_id='T1046')
    assert interpreter.interpret_alert(signature, category='one', severity='MEDIUM', mitre_id='T1046') == a
    b = interpreter.interpret_alert(signature, category='one', severity='HIGH', mitre_id='T1190')
    assert b['severity_ko'] != a['severity_ko']
    assert any('T1190' in text for text in b['recommended_checks'])
    assert all('T1046' not in text for text in b['recommended_checks'])
    interpreter.interpret_alert(signature, category='two', severity='HIGH', mitre_id='T1190')
    assert len(interpreter.cache._cache) == 3
    interpreter.interpret_alert(signature + ' ', category='two', severity='HIGH', mitre_id='T1190')
    assert len(interpreter.cache._cache) == 4


def test_incident_cache_does_not_reuse_an_old_severity_or_target_context():
    interpreter = SecurityEventInterpreter()
    value = {'incident_id': 'SYNTHETIC-CACHE-ONLY', 'src_ip': '10.77.20.20',
             'target_ips': ['10.77.30.20'], 'attack_stages': ['1. Reconnaissance'], 'highest_severity': 'MEDIUM'}
    a = interpreter.interpret_incident(value)
    b = interpreter.interpret_incident(dict(value, target_ips=['10.77.30.21'], highest_severity='HIGH'))
    assert a['highest_severity_ko'] != b['highest_severity_ko']
    assert '10.77.30.21' in b['plain_korean_summary']


@pytest.mark.parametrize('status', ['SUSPICIOUS_ATTEMPT', 'CONFIRMED_COMPROMISE'])
def test_incident_interpretation_reports_a_candidate_without_proving_identity_or_compromise(status):
    core = CorrelationEngine()
    core.process_alert(alert(9000001, signature='Port scan'))
    incident = core.process_alert(alert(9010001, signature='SQL Injection Attempt', seconds=10, severity=Severity.HIGH))
    assert incident and incident.activity_status == 'SUSPICIOUS_ATTEMPT'
    payload = incident.model_dump(mode='json')
    payload['activity_status'] = status  # Existing C2 flags are not independent evidence.
    before = copy.deepcopy(payload)
    value = SecurityEventInterpreter().interpret_incident(payload)
    assert value['incident_id'] == incident.incident_id
    assert value['highest_severity_ko'] == '높음'
    assert '상관 후보' in value['korean_title'] and '추가 검증' in value['plain_korean_summary']
    assert value['compromise_status'] == '상관 후보: 추가 검증 필요 (침해·계정 도용 미확정)'
    assert '입증' not in value['security_meaning'] and '공격자 IP' not in value['plain_korean_summary']
    assert payload == before


def test_web_translation_retains_explicit_context():
    value = SecurityEventInterpreter().interpret_alert(
        'SOC-ATTACK: Web SQL Injection - UNION SELECT Pattern Detected', severity='HIGH', mitre_id='T1190')
    assert 'SQL 인젝션' in value['korean_title']
    assert any('T1190' in text for text in value['recommended_checks'])


@pytest.fixture
def catalog(tmp_path):
    for directory in ('suricata', 'snort', 'wazuh'):
        (tmp_path / directory / 'rules').mkdir(parents=True)
    (tmp_path/'suricata/rules/auth.rules').write_text(AUTH_RULES, encoding='utf-8')
    (tmp_path/'suricata/rules/extra.rules').write_text(
        'alert tcp any any -> any any (msg:"SSH revision four"; sid:9020001; rev:4;)\n'
        'alert tcp any any -> any any (msg:"SSH other generator"; gid:2; sid:9020001; rev:3;)\n'
        'alert tcp any any -> any any (msg:"SSH attack_technique T1110.001"; content:"; metadata:attack_technique T1078;"; sid:9000999; rev:1;)\n'
        'alert tcp any any -> any any (msg:"Declared web"; sid:9010001; rev:1; metadata:attack_technique T1190, attack_technique T1083;)\n', encoding='utf-8')
    (tmp_path/'snort/rules/collision.rules').write_text(
        'alert tcp any any -> any any (msg:"SSH ID collision fixture"; sid:9020001; rev:3;)\n', encoding='utf-8')
    (tmp_path/'wazuh/rules/test.xml').write_text(
        '<group name="synthetic_fixture"><rule id="100103" level="8"><description>Network volume source</description></rule>'
        '<rule id="100999" level="5"><description>Declared metadata fixture</description>'
        '<mitre><id>T1190</id><id>T1083</id></mitre></rule></group>', encoding='utf-8')
    return tmp_path


def row(data, engine, sid, rev=None, gid=None):
    choices = [r for r in data['rules'] if r['engine'] == engine and r['sid'] == sid
               and (rev is None or r['rev'] == rev) and (gid is None or r['gid'] == gid)]
    assert len(choices) == 1
    return choices[0]


def loaded_record(tmp_path, engine=EngineType.SURICATA, sid=9020001, rev=3, gid=1):
    """Fake runtime-*labelled* input; never actual native/runtime evidence."""
    source = tmp_path / ('synthetic-test-loaded-' + engine.value + '.json')
    source.write_text('SYNTHETIC LOCAL UNIT FIXTURE; NOT LAB EVIDENCE\n', encoding='utf-8')
    item = alert(sid, engine=engine, rev=rev, gid=gid)
    item.data_provenance = DataProvenance.RUNTIME
    item.source_path = str(source)
    raw = {'data_provenance': 'RUNTIME', 'fixture_scope': 'SYNTHETIC_UNIT_TEST_NOT_RUNTIME_EVIDENCE'}
    if engine == EngineType.SURICATA:
        raw['alert'] = {'signature_id': sid, 'rev': rev, 'gid': gid}
    elif engine == EngineType.SNORT:
        raw['rule'] = f'{gid}:{sid}:{rev}'
    else:
        raw['rule'] = {'id': str(sid)}
    item.raw_data = raw
    return item


def load(monkeypatch, catalog, records):
    monkeypatch.setattr(telemetry, 'load_normalized_alerts', lambda: records)
    return rules.get_all_detection_rules(catalog)


def test_source_catalog_keeps_rules_without_implying_runtime_or_inventing_mitre(monkeypatch, catalog):
    def forbidden():
        raise AssertionError('SOURCE CATALOG MUST NOT LOAD TELEMETRY')
    monkeypatch.setattr(telemetry, 'load_normalized_alerts', forbidden)
    values = rules.get_repository_detection_rules(catalog)
    assert values and {r['engine'] for r in values} == {'Suricata', 'Snort', 'Wazuh'}
    for value in values:
        assert value['status'] == 'SOURCE_ONLY' and value['runtime_status'] == 'NOT VERIFIED'
        assert 'hits' not in value and value['file'] and value['raw']
    volumes = [r for r in values if r['sid'] in (9020001, 9020010)]
    assert volumes and all(r['mitre_id'] == '' and r['mitre_ids'] == [] and r['mitre_mapping_status'] == 'NOT VERIFIED' for r in volumes)
    declared = [r for r in values if r['mitre_mapping_status'] == 'RULE_DECLARED']
    assert len(declared) == 2 and all(r['mitre_ids'] == ['T1190', 'T1083'] for r in declared)
    assert next(r for r in values if r['sid'] == 9000999)['mitre_ids'] == []


def test_synthetic_rev3_message_contract_is_translated_as_volume(catalog):
    candidates = [r for r in rules.get_repository_detection_rules(catalog)
                  if r['engine'] == 'Suricata' and r['file'].endswith('/auth.rules')]
    assert [(r['sid'], r['rev']) for r in candidates] == [(9020001, 3), (9020010, 3)]
    assert [r['msg'] for r in candidates] == [SYN, POST]
    for value in candidates:
        assert '빈도 관측' in SecurityEventInterpreter().interpret_alert(value['msg'])['korean_title']


def test_hits_are_separate_for_native_engine_generator_and_revision(monkeypatch, catalog, tmp_path):
    s3 = loaded_record(tmp_path)
    s4 = loaded_record(tmp_path, rev=4)
    g2 = loaded_record(tmp_path, gid=2)
    snort = loaded_record(tmp_path, EngineType.SNORT)
    wazuh = loaded_record(tmp_path, EngineType.WAZUH, sid=100103)
    data = load(monkeypatch, catalog, [s3, s4, copy.deepcopy(s4), g2, snort, wazuh])
    for engine, sid, rev, gid, expected in [('Suricata',9020001,3,1,1), ('Suricata',9020001,4,1,2),
                                          ('Suricata',9020001,3,2,1), ('Snort',9020001,3,1,1),
                                          ('Wazuh',100103,None,None,1)]:
        value = row(data, engine, sid, rev, gid)
        assert value['hits'] == expected and value['last_hit'] == NOW.isoformat()
        assert value['hits_scope'] == 'LOADED_SUBSET_NOT_GLOBAL'
        assert value['runtime_status'] == 'NOT VERIFIED' and value['status'] == 'SOURCE_ONLY'


def test_suricata_volume_hits_do_not_supply_a_wazuh_match(monkeypatch, catalog, tmp_path):
    data = load(monkeypatch, catalog, [loaded_record(tmp_path)])
    assert row(data, 'Suricata', 9020001, 3, 1)['hits'] == 1
    assert row(data, 'Wazuh', 100103)['hits'] is None
    assert row(data, 'Snort', 9020001)['hits'] is None
    # A different recorded Wazuh ID establishes only that engine's loaded subset.
    data = load(monkeypatch, catalog, [loaded_record(tmp_path), loaded_record(tmp_path, EngineType.WAZUH, sid=100999)])
    value = row(data, 'Wazuh', 100103)
    assert value['hits'] == 0 and value['hits_scope'] == 'LOADED_SUBSET_NOT_GLOBAL'
    assert value['last_hit'] is None  # Zero loaded matches is not a missed detection.


@pytest.mark.parametrize('kind', ['synthetic-model', 'synthetic-raw', 'unknown-model', 'unknown-raw', 'simulation'])
def test_synthetic_and_unknown_labels_do_not_contribute_hits(monkeypatch, catalog, tmp_path, kind):
    item = loaded_record(tmp_path)
    if kind == 'synthetic-model': item.data_provenance = DataProvenance.SYNTHETIC
    elif kind == 'synthetic-raw': item.raw_data['data_provenance'] = 'SYNTHETIC'
    elif kind == 'unknown-model': item.data_provenance = DataProvenance.UNKNOWN
    elif kind == 'unknown-raw': item.raw_data['data_provenance'] = 'UNKNOWN'
    elif kind == 'simulation': item.raw_data['simulation'] = True
    data = load(monkeypatch, catalog, [item])
    assert all(r['hits'] is None and r['hits_scope'] == 'NOT VERIFIED' for r in data['rules'])


@pytest.mark.parametrize('kind', ['missing-source', 'nonexistent-source', 'source-stat-error', 'wrong-native-id', 'missing-generator', 'null-generator'])
def test_unavailable_or_inconsistent_source_never_turns_into_zero(monkeypatch, catalog, tmp_path, kind):
    item = loaded_record(tmp_path)
    if kind == 'missing-source': item.source_path = None
    elif kind == 'nonexistent-source': item.source_path += '.missing'
    elif kind == 'source-stat-error':
        original = Path.lstat
        def denied(path, *args, **kwargs):
            if str(path) == item.source_path:
                raise PermissionError('SYNTHETIC STAT FAILURE')
            return original(path, *args, **kwargs)
        monkeypatch.setattr(Path, 'lstat', denied)
    elif kind == 'wrong-native-id': item.raw_data['alert']['signature_id'] = 9020010
    elif kind == 'missing-generator': item.raw_data['alert'].pop('gid')
    elif kind == 'null-generator': item.raw_data['alert']['gid'] = None
    data = load(monkeypatch, catalog, [item])
    assert all(r['hits'] is None and r['last_hit'] is None for r in data['rules'])


def test_missing_revision_does_not_borrow_counts_for_a_source_revision(monkeypatch, catalog, tmp_path):
    item = loaded_record(tmp_path)
    item.raw_data['alert'].pop('rev')
    data = load(monkeypatch, catalog, [item])
    assert row(data, 'Suricata', 9020001, 3, 1)['hits'] is None
    assert row(data, 'Suricata', 9020001, 4, 1)['hits'] is None


def test_loader_failure_preserves_useful_catalog_with_unknown_statistics(monkeypatch, catalog):
    def unavailable():
        raise OSError('SYNTHETIC INPUT FAILURE')
    monkeypatch.setattr(telemetry, 'load_normalized_alerts', unavailable)
    data = rules.get_all_detection_rules(catalog)
    assert data['total_rules'] == len(data['rules']) > 0
    assert all(r['hits'] is None and r['last_hit'] is None and r['hits_verification_status'] == 'NOT VERIFIED' for r in data['rules'])


def test_unprovided_catalog_revision_cannot_claim_zero_for_a_versioned_native_match(monkeypatch, catalog, tmp_path):
    item = loaded_record(tmp_path, EngineType.WAZUH, sid=100103)
    item.raw_data['rule']['rev'] = item.rev
    value = row(load(monkeypatch, catalog, [item]), 'Wazuh', 100103)
    assert value['hits'] is None and value['hits_scope'] == 'NOT VERIFIED'
