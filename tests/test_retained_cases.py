"""Constructed unit fixtures only; no real source, credentials, VM or API I/O.

Fixture packet/source labels and review pins test contracts, not actual Lab
measurement or runtime acceptance. Public output never includes fixture bytes.
"""
import base64
import hashlib
import json
import struct
from dataclasses import FrozenInstanceError, asdict
from datetime import UTC, datetime, timedelta

import pytest

import dashboard.retained_cases as retained
from dashboard.console_live import event_metadata_sha256
from dashboard.source_admission import REVIEW_BASIS, ArtifactPin
from dashboard.wazuh_reader_profile import SOURCE_FILTER

NOW = datetime(2026, 11, 25, 13, 30, tzinfo=UTC)
OCCURRED = NOW - timedelta(hours=1)
RECEIVED = OCCURRED + timedelta(seconds=2)
PRIVATE = "PRIVATE_HTTP_PAYLOAD_MUST_NOT_BE_EXPORTED"


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()


def keys(value):
    if isinstance(value, dict):
        yield from value
        for item in value.values():
            yield from keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys(item)


def checksum(raw):
    raw += b'\0' * (len(raw) % 2)
    value = sum(struct.unpack('!' + 'H' * (len(raw) // 2), raw))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def frame(payload=b'', sequence=100, tcp_flags=16):
    src, dst = bytes((10, 77, 20, 20)), bytes((10, 77, 30, 20))
    tcp = struct.pack('!HHIIBBHHH', 45130, 80, sequence, 200, 80, tcp_flags, 1024, 0, 0) + payload
    value = checksum(src + dst + b'\0\x06' + struct.pack('!H', len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack('!H', value) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 20 + len(tcp), 1, 16384, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes(12) + b'\x08\x00' + ip + tcp


def pcap(rows):
    raw = b'\xd4\xc3\xb2\xa1' + struct.pack('<HHIIII', 2, 4, 0, 0, 65535, 1)
    for when, packet in rows:
        raw += struct.pack('<IIII', int(when.timestamp()), when.microsecond, len(packet), len(packet)) + packet
    return raw


def put(root, name, body):
    (root / name).write_bytes(body)
    return ArtifactPin(name, len(body), hashlib.sha256(body).hexdigest())


def reseal(state):
    root = state['root']
    state['pins'] = {name: put(root, name + ext, body) for name, ext, body in (
        ('eve', '.ndjson', encoded(state['eve']) + b'\n'),
        ('sensor_pcap', '.pcap', state['sensor']), ('victim_pcap', '.pcap', state['victim']))}
    manifest = {'schema_version': 1, 'evidence_id': 'EV-E2E-999', 'review_basis': REVIEW_BASIS,
        'ingest_mode': state['mode'], 'source_received_at': RECEIVED.isoformat(),
        'artifacts': {name: asdict(pin) for name, pin in state['pins'].items()}}
    state['manifest_pin'] = put(root, 'source-manifest.json', encoded(manifest))
    state['metadata_pin'] = put(root, 'metadata.json', encoded(state['row']))
    state['metadata_sha'] = event_metadata_sha256(state['row'])
    state['facts'].update(source_manifest_sha256=state['manifest_pin'].sha256,
        metadata_sha256=state['metadata_sha'], raw_event_ref='sha256:' + state['pins']['eve'].sha256)
    state['facts_pin'] = put(root, 'facts.json', encoded(state['facts']))


def registry(state, *, clock=lambda: NOW):
    source = retained.RetainedCaseSource(state['root'], state['manifest_pin'],
        state['metadata_pin'], state['metadata_sha'], 'EV-E2E-999')
    return retained.ReviewedRetainedCases(source, state['facts_pin'], clock=clock)


@pytest.fixture
def bundle(tmp_path):
    packet = frame()
    eve = {'timestamp': OCCURRED.isoformat(), 'event_type': 'alert',
        'flow_id': 18446744073709551615, 'src_ip': '10.77.20.20', 'dest_ip': '10.77.30.20',
        'src_port': 45130, 'dest_port': 80, 'proto': 'TCP', 'private_note': PRIVATE,
        'packet': base64.b64encode(packet).decode(),
        'alert': {'signature_id': 9010001, 'rev': 3, 'severity': 1, 'signature': 'Unit source label'}}
    metadata = dict(SOURCE_FILTER)
    metadata.update({'timestamp': (OCCURRED + timedelta(seconds=1)).isoformat(), 'id': '1795610000.123456',
        'data.timestamp': eve['timestamp'], 'data.src_ip': eve['src_ip'], 'data.dest_ip': eve['dest_ip'],
        'data.src_port': '45130', 'data.dest_port': '80', 'data.proto': 'TCP',
        'data.flow_id': '18446744073709551615.000000'})
    metadata.update({'data.alert.' + key: str(value) for key, value in eve['alert'].items()})
    row = {'index': 'wazuh-alerts-4.x-2026.11.25', 'document_id': 'unit-document',
        'manager_alert_id': metadata['id'], 'manager_timestamp': metadata['timestamp'], 'metadata': metadata,
        'declared_provenance': 'UNKNOWN', 'source_runtime_claim': False, 'synthetic_marker_present': False,
        'unknown_marker_present': False, 'provenance_status': 'NOT_ADMITTED'}
    packets = [(OCCURRED-timedelta(microseconds=1), frame(PRIVATE.encode(), 50)), (OCCURRED, packet)]
    facts = {'schema_version': 1, 'review_basis': retained.CASE_REVIEW_BASIS,
        'case_id': retained.CASE_ID, 'evidence_id': 'EV-E2E-999',
        'title': '보존된 선택 사건', 'summary': '구성한 단위 시험의 선택 자료입니다.',
        'reasoning': '유효한 조건 매치와 악성 의도 또는 침해 성공을 분리합니다.',
        'steps': [{'number': index+1, 'name': name,
                   'status': 'HISTORICAL_SCOPE_ONLY' if index < 10 else 'NOT VERIFIED',
                   'details': '이 단계의 검토 범위와 미확인 항목을 보존합니다.'}
                  for index, name in enumerate(retained.STEP_NAMES)],
        'limitations': ['구성한 단위 시험이며 실제 운영 인수를 입증하지 않습니다.']}
    state = {'root': tmp_path, 'eve': eve, 'row': row, 'sensor': pcap(packets),
             'victim': pcap([(when-timedelta(seconds=2), pkt) for when, pkt in packets]),
             'mode': 'ONLINE', 'facts': facts}
    reseal(state)
    return state


def test_retained_output_keeps_actual_source_context_without_current_admission(bundle):
    result = registry(bundle).get_case(retained.CASE_ID)
    assert result['case']['origin'] == retained.HISTORY
    assert result['case']['source_ingest_mode'] == 'ONLINE'
    assert retained.parse_source_timestamp(result['case']['source_received_at']) == RECEIVED
    assert retained.parse_source_timestamp(result['case']['observed_at']) == OCCURRED
    assert result['case']['verdict'] == 'UNRESOLVED'
    assert result['case']['runtime_verified'] is False
    assert result['case']['global_gates'] == 'BLOCKED'
    assert len(result['steps']) == 14
    assert result['alerts'][0]['siem']['document_id'] == 'unit-document'
    assert all(item['download_url'] is None for item in result['evidence'])
    assert result['case']['raw_original_utf8_identity'] == 'NOT VERIFIED'
    assert 'current' not in result and 'collection' not in result


def test_raw_payload_paths_and_originals_are_not_exported(bundle):
    result = registry(bundle).get_case(retained.CASE_ID)
    text = json.dumps(result, ensure_ascii=False)
    assert PRIVATE not in text and str(bundle['root']) not in text
    assert bundle['eve']['packet'] not in text
    assert set(keys(result)).isdisjoint({'full_log', 'packet', 'raw_data', 'raw_evidence', 'source_path', 'path'})
    assert '18446744073709551615.000000' not in text  # No metadata passthrough.
    assert 'metadata.json' not in text and 'source-manifest.json' not in text


def test_snapshot_contribution_is_only_historical_and_matches_case(bundle):
    service = registry(bundle)
    snapshot = service.snapshot()
    assert snapshot['historical'] == {'alert_count': 1, 'case_count': 1,
        'window_start': snapshot['alerts'][0]['timestamp'], 'window_end': snapshot['alerts'][0]['timestamp']}
    assert snapshot['cases'][0] == service.get_case(retained.CASE_ID)['case']
    assert snapshot['trend'][0]['count'] == 1
    assert set(snapshot) == {'cases', 'alerts', 'trend', 'historical'}


def test_response_mutation_cannot_mutate_registry_or_later_reads(bundle):
    service = registry(bundle)
    first = service.get_case(retained.CASE_ID)
    first['case']['verdict'] = 'TRUE_POSITIVE'
    first['evidence'][0]['download_url'] = '/api/console/assets/unreviewed'
    assert service.get_case(retained.CASE_ID)['case']['verdict'] == 'UNRESOLVED'
    assert service.get_case(retained.CASE_ID)['evidence'][0]['download_url'] is None
    with pytest.raises(FrozenInstanceError):
        service._facts_pin = bundle['metadata_pin']


def test_construction_and_unknown_lookup_never_read_artifacts(bundle, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('UNEXPECTED_SOURCE_READ')
    monkeypatch.setattr(retained, '_read_pinned', forbidden)
    service = registry(bundle)
    for case_id in ('../private', 'web-sql-20261125-extra', 'PRIVATE_ID', None):
        with pytest.raises(retained.RetainedCaseNotFound) as caught:
            service.get_case(case_id)
        assert 'PRIVATE_ID' not in str(caught.value)


def test_every_read_rebuilds_pinned_source_and_preserves_old_receive_time(bundle, monkeypatch):
    real = retained.build_source_admission
    calls = []
    def tracked(**kwargs):
        calls.append(kwargs['observed_at'])
        return real(**kwargs)
    monkeypatch.setattr(retained, 'build_source_admission', tracked)
    service = registry(bundle, clock=lambda: NOW + timedelta(days=1))
    assert retained.parse_source_timestamp(service.snapshot()['cases'][0]['source_received_at']) == RECEIVED
    service.get_case(retained.CASE_ID)
    assert len(calls) == 2 and all(when == NOW+timedelta(days=1) for when in calls)


@pytest.mark.parametrize('which', ['eve.ndjson', 'sensor_pcap.pcap', 'victim_pcap.pcap',
                                  'source-manifest.json', 'metadata.json', 'facts.json'])
def test_mutation_after_construction_never_returns_cached_or_partial_case(bundle, which):
    service = registry(bundle)
    service.snapshot()
    path = bundle['root'] / which
    path.write_bytes(path.read_bytes() + b' ')
    with pytest.raises(retained.RetainedCaseError, match='^RETAINED_CASE_EVIDENCE_UNAVAILABLE$'):
        service.get_case(retained.CASE_ID)


@pytest.mark.parametrize('field,value', [('case_id', 'other-case'), ('evidence_id', 'EV-E2E-998'),
    ('source_manifest_sha256', '0'*64), ('metadata_sha256', '0'*64),
    ('raw_event_ref', 'sha256:'+'0'*64), ('review_basis', 'RUNTIME'), ('schema_version', True)])
def test_even_repinned_narrative_cannot_rebind_source_or_skip_review(bundle, field, value):
    bundle['facts'][field] = value
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()


@pytest.mark.parametrize('change', ['missing', 'duplicate', 'wrong-name', 'pass', 'mapped', 'accepted-verdict'])
def test_fourteen_steps_and_unverified_conclusions_are_enforced(bundle, change):
    if change == 'missing': bundle['facts']['steps'].pop()
    if change == 'duplicate': bundle['facts']['steps'][1]['number'] = 1
    if change == 'wrong-name': bundle['facts']['steps'][0]['name'] = 'Invented stage'
    if change == 'pass': bundle['facts']['steps'][0]['status'] = 'PASS'
    if change == 'mapped': bundle['facts']['steps'][10]['status'] = 'HISTORICAL_SCOPE_ONLY'
    if change == 'accepted-verdict': bundle['facts']['steps'][11]['status'] = 'HISTORICAL_SCOPE_ONLY'
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()


@pytest.mark.parametrize('text', ['C:\\Users\\PRIVATE_USER\\secret.json', '/var/log/private-eve.json',
    'runtime/private/receipt.json', 'https://private.invalid/raw', '{"packet":"PRIVATE_BASE64"}',
    'line\nPRIVATE_NEXT_LINE'])
def test_pinned_narrative_cannot_export_private_paths_or_raw_record_fields(bundle, text):
    bundle['facts']['steps'][0]['details'] = text
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    with pytest.raises(retained.RetainedCaseError) as caught:
        registry(bundle).snapshot()
    assert 'PRIVATE' not in str(caught.value) and str(bundle['root']) not in str(caught.value)


@pytest.mark.parametrize('verdict', ['BENIGN', 'TRUE_POSITIVE', 'FALSE_POSITIVE'])
def test_explicit_attributed_pinned_analyst_decision_is_required(bundle, verdict):
    bundle['facts']['verdict'] = verdict
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()
    bundle['facts'].update(analyst='검토 분석가', decision_basis='EXPLICIT_PINNED_REVIEWED_ANALYST_DECISION')
    bundle['facts']['steps'][11]['status'] = 'HISTORICAL_SCOPE_ONLY'
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    result = registry(bundle).get_case(retained.CASE_ID)
    assert result['case']['verdict'] == verdict and result['case']['analyst'] == '검토 분석가'
    assert result['case']['runtime_verified'] is False and result['case']['global_gates'] == 'BLOCKED'


@pytest.mark.parametrize('marker', ['SYNTHETIC', 'UNKNOWN'])
def test_repinned_negative_source_marker_overrides_narrative_review(bundle, marker):
    bundle['eve']['data_provenance'] = marker
    reseal(bundle)
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()


def test_replay_context_stays_replay_in_retained_history(bundle):
    bundle['mode'] = 'OFFLINE_REPLAY'
    reseal(bundle)
    result = registry(bundle).get_case(retained.CASE_ID)
    assert result['case']['source_ingest_mode'] == 'OFFLINE_REPLAY'
    assert result['case']['origin'] == retained.HISTORY


def test_whole_capture_checksum_is_revalidated_even_when_all_pins_are_reissued(bundle):
    damaged = bytearray(bundle['sensor'])
    damaged[24+16+14+10] ^= 1
    bundle['sensor'] = bytes(damaged)
    reseal(bundle)
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()


def test_explicit_typed_inputs_cannot_be_replaced_by_arbitrary_dicts(bundle):
    with pytest.raises(retained.RetainedCaseError):
        retained.ReviewedRetainedCases({'data_provenance': 'RUNTIME'}, bundle['facts_pin'])
    source = retained.RetainedCaseSource(bundle['root'], bundle['manifest_pin'], bundle['metadata_pin'],
        bundle['metadata_sha'], 'EV-E2E-999')
    with pytest.raises(retained.RetainedCaseError):
        retained.ReviewedRetainedCases(source, asdict(bundle['facts_pin']))


def test_unknown_narrative_fields_and_download_injection_are_rejected(bundle):
    bundle['facts']['download_url'] = '/api/console/assets/private'
    bundle['facts_pin'] = put(bundle['root'], 'facts.json', encoded(bundle['facts']))
    with pytest.raises(retained.RetainedCaseError):
        registry(bundle).snapshot()


def test_invalid_clock_fails_with_content_free_error(bundle):
    with pytest.raises(retained.RetainedCaseError, match='^RETAINED_CASE_EVIDENCE_UNAVAILABLE$'):
        registry(bundle, clock=lambda: NOW.replace(tzinfo=None)).snapshot()


@pytest.mark.parametrize('which', ['document_id', 'signature'])
def test_safe_projection_rejects_private_paths_even_in_repinned_source_labels(bundle, which):
    if which == 'document_id':
        bundle['row']['document_id'] = '/var/log/PRIVATE_DOCUMENT_ID'
    else:
        bundle['eve']['alert']['signature'] = '/var/log/PRIVATE_SIGNATURE'
        bundle['row']['metadata']['data.alert.signature'] = '/var/log/PRIVATE_SIGNATURE'
    reseal(bundle)
    with pytest.raises(retained.RetainedCaseError) as caught:
        registry(bundle).snapshot()
    assert 'PRIVATE' not in str(caught.value)


def test_packet_context_exposes_reverified_attachment_and_exact_capture_locations(bundle):
    result = registry(bundle).get_case(retained.CASE_ID)
    context = result['packet_context']
    assert context['scope'] == 'REVERIFIED_RETAINED_ALERT_PACKET_AND_PAIRED_CAPTURES_ONLY'
    assert context['alert_packet'] == {'sha256': hashlib.sha256(frame()).hexdigest(), 'bytes': len(frame()),
        'tcp_flags': 16, 'payload_bytes': 0, 'attachment_kind': 'ACK_WITHOUT_PAYLOAD'}
    assert [item['role'] for item in context['captures']] == ['sensor', 'victim']
    for capture, evidence in zip(context['captures'], result['evidence'], strict=True):
        assert capture['evidence_id'] == evidence['id']
        assert capture['records'] == evidence['records'] == 2
        assert capture['matched_record_ordinal'] == evidence['matched_record_ordinal'] == 2
        assert capture['matched_record_timestamp'] == evidence['matched_record_timestamp']
    assert retained.parse_source_timestamp(context['captures'][0]['matched_record_timestamp']) == OCCURRED
    assert retained.parse_source_timestamp(context['captures'][1]['matched_record_timestamp']) == OCCURRED-timedelta(seconds=2)
    assert context['visibility'] == {'victim_request_frame_count': 2, 'sensor_request_frame_count': 2,
        'victim_request_frames_visible': 'PASS', 'clock_synchronization': 'NOT VERIFIED'}
    assert result['case']['runtime_verified'] is False and result['case']['global_gates'] == 'BLOCKED'


def test_packet_report_is_generated_from_the_same_case_capture_data(bundle):
    result = registry(bundle).get_case(retained.CASE_ID)
    report, context = result['report_markdown'], result['packet_context']
    assert '## 패킷 근거' in report and 'payload 없는 ACK' in report
    assert context['alert_packet']['sha256'] in report
    assert f"{context['alert_packet']['bytes']}B · TCP flags 0x10 · payload 0B" in report
    for capture, evidence in zip(context['captures'], result['evidence'], strict=True):
        assert f"전체 {capture['records']} records · 첨부 일치 record {capture['matched_record_ordinal']}" in report
        assert capture['matched_record_timestamp'] in report and evidence['sha256'] in report
    assert '출발지→목적지 방향 프레임: Victim 2개 / Sensor 2개.' in report
    assert '방향별 프레임 수는 HTTP 요청 횟수나 전체 망 손실률이 아닙니다' in report
    assert result['case']['verdict'] == 'UNRESOLVED' and len(result['steps']) == 14


@pytest.mark.parametrize('flags,payload,expected', [(16, b'', 'ACK_WITHOUT_PAYLOAD'),
    (17, b'', 'ALERT_PACKET'), (24, b'', 'ALERT_PACKET'), (16, PRIVATE.encode(), 'ALERT_PACKET')])
def test_ack_label_requires_exact_flags_and_zero_payload_without_exporting_bytes(bundle, flags, payload, expected):
    attached = frame(payload, tcp_flags=flags)
    bundle['eve']['packet'] = base64.b64encode(attached).decode()
    rows = [(OCCURRED-timedelta(microseconds=1), frame(PRIVATE.encode(), 50)), (OCCURRED, attached)]
    bundle['sensor'] = pcap(rows)
    bundle['victim'] = pcap([(when-timedelta(seconds=2), packet) for when, packet in rows])
    reseal(bundle)
    result = registry(bundle).get_case(retained.CASE_ID)
    assert result['packet_context']['alert_packet']['attachment_kind'] == expected
    assert result['packet_context']['alert_packet']['payload_bytes'] == len(payload)
    assert PRIVATE not in json.dumps(result, ensure_ascii=False)


def test_packet_locations_follow_actual_capture_order_not_alert_or_engine_packet_numbers(bundle):
    attached = frame()
    rows = [(OCCURRED-timedelta(microseconds=2), frame(b'one', 10)),
            (OCCURRED-timedelta(microseconds=1), frame(b'two', 20)), (OCCURRED, attached)]
    bundle['sensor'] = pcap(rows)
    bundle['victim'] = pcap([(when-timedelta(seconds=2), packet) for when, packet in rows])
    reseal(bundle)
    result = registry(bundle).get_case(retained.CASE_ID)
    assert all(capture['records'] == 3 and capture['matched_record_ordinal'] == 3
               for capture in result['packet_context']['captures'])
    assert '첨부 일치 record 3' in result['report_markdown']


def test_packet_context_response_mutation_cannot_change_future_case_or_report(bundle):
    service = registry(bundle)
    first = service.get_case(retained.CASE_ID)
    first['packet_context']['captures'][0]['matched_record_ordinal'] = 999
    first['packet_context']['alert_packet']['payload_bytes'] = 999
    again = service.get_case(retained.CASE_ID)
    assert again['packet_context']['captures'][0]['matched_record_ordinal'] == 2
    assert again['packet_context']['alert_packet']['payload_bytes'] == 0
    assert 'record 999' not in again['report_markdown']
