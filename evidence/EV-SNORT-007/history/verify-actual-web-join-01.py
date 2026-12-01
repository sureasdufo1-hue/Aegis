"""Root local verification of preserved inputs and newly collected native output."""
import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from analyzer.parsers.snort_parser import stream_snort_log


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checksum(raw):
    if len(raw) % 2:
        raw += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(raw) // 2), raw))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def capture(name, expected_sha):
    path = ROOT / 'evidence/EV-E2E-005' / (name + '-sensor.pcap')
    raw = path.read_bytes()
    assert sha(raw) == expected_sha
    assert struct.unpack('<IHHIIII', raw[:24]) == (0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
    offset, rows = 24, []
    while offset < len(raw):
        assert len(raw) - offset >= 16
        start = offset
        sec, usec, cap, wire = struct.unpack_from('<IIII', raw, offset)
        offset += 16
        assert sec > 0 and usec < 1000000 and 0 < cap == wire <= 262144
        assert cap <= len(raw) - offset
        packet = raw[offset:offset + cap]
        offset += cap
        assert packet[12:14] == b'\x08\x00'
        ip = packet[14:]
        ihl = (ip[0] & 15) * 4
        assert ip[0] >> 4 == 4 and 20 <= ihl <= len(ip)
        assert struct.unpack_from('!H', ip, 2)[0] == len(ip)
        assert struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0 and ip[9] == 6
        tcp = ip[ihl:]
        hlen = (tcp[12] >> 4) * 4
        assert 20 <= hlen <= len(tcp) and checksum(ip[:ihl])
        pseudo = ip[12:20] + b'\0\x06' + struct.pack('!H', len(tcp))
        assert checksum(pseudo + tcp)
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        sport, dport, seq, ack = struct.unpack_from('!HHII', tcp)
        payload = tcp[hlen:]
        rows.append(dict(record=len(rows) + 1, record_byte_offset=start,
                         seconds=sec, microseconds=usec, epoch_us=sec * 1000000 + usec,
                         frame_bytes=cap, frame_sha256=sha(packet), src=src, dst=dst,
                         src_port=sport, dst_port=dport, seq=seq, ack=ack, flags=tcp[13],
                         payload_bytes=len(payload), payload_sha256=sha(payload),
                         _payload=payload))
    assert offset == len(raw) and len(rows) == 10
    return dict(path=path.relative_to(ROOT).as_posix(), sha256=sha(raw), bytes=len(raw),
                records=rows, exact_EOF=True, all_IPv4_TCP_checksums_valid=True)


def report(prefix):
    p = ROOT / 'runtime/ops-validation-2026-11-24/root-20261124-01' / (prefix + '.json')
    data = json.loads(p.read_bytes())
    assert data['result'] == 'PASS'
    return data['helper'], dict(basename=p.name, bytes=p.stat().st_size,
                               sha256=sha(p.read_bytes()), private_original=True)


def main():
    products = ['analyzer/parsers/snort_parser.py', 'analyzer/parsers/snort_identity.py',
                'analyzer/parsers/coordinates.py', 'analyzer/parsers/raw_json.py', 'analyzer/evidence.py']
    before = {name: sha((ROOT / name).read_bytes()) for name in products}
    captures = {name: capture(name, digest) for name, digest in [
        ('normal', 'cdbc22080cdd370cb64d53817022a3afccd035e20473dbd5debaea7052ee515e'),
        ('sql', '0b7c285d244bba0a0f47a2174d274f31f9d3ecbfe0a7425d7986c632d3b270b5')]}
    baseline, bref = report('snort-web-collect-03')
    uri, uref = report('snort-web-uri-collect-01')
    for item in (baseline, uri):
        assert item['parent_full_guard'] == 'PASS'
        job = item['job_result']
        assert job['native_execution_result'] == 'PASS'
        assert [c['tag'] for c in job['commands']] == ['loader', 'version', 'daq', 'T', 'normal', 'sql']
        assert all(c['exit_code'] == 0 for c in job['commands'])
        for row, name in zip(job['commands'][-2:], ('normal', 'sql')):
            assert row['readback_packet_counters'] == dict(pcaps=1, received=10, analyzed=10,
                                                         rx_bytes=1004 if name == 'normal' else 1019)
    assert baseline['job_behavior_result'] == 'FAIL' and uri['job_behavior_result'] == 'PASS'
    assert [r['actual_selected_count'] for r in baseline['job_result']['behavior']] == [0, 0]
    assert [r['actual_selected_count'] for r in uri['job_result']['behavior']] == [0, 1]
    original_path = BASE / 'uri01-collected/logs/sql/alert_json.txt'
    original = original_path.read_bytes()
    assert len(original) == 466 and sha(original) == '16bf07afb398d4178429f8dc0d1319e90dfe9bfeb1bf3a04b85bf9a8f34c7eca'
    native = json.loads(original)
    errors = []
    alerts = list(stream_snort_log(original_path, on_error=errors.append))
    assert len(alerts) == 1 and errors == []
    alert = alerts[0]
    assert (alert.gid, alert.sid, alert.rev) == (1, 9100010, 4)
    assert alert.timestamp.isoformat() == '2026-11-24T23:20:13.446346+00:00'
    assert alert.raw_data == native and alert.raw_evidence.original.encode() == original
    assert alert.raw_evidence.sha256 == sha(original) and alert.raw_evidence.byte_offset == 0
    assert alert.raw_evidence.byte_length == 466 and alert.data_provenance.value == 'UNKNOWN'
    rows = captures['sql']['records']
    request, response, ack = rows[3], rows[5], rows[4]
    assert [r['record'] for r in rows if r['_payload']] == [4, 6]
    payload = request['_payload']
    assert len(payload) == 158 and payload.startswith(b'HEAD ') and b'q=union+select ' in payload
    assert request['seq'] + len(payload) == ack['ack'] and ack['payload_bytes'] == 0
    assert response['_payload'].startswith(b'HTTP/1.0 200 OK\r\n')
    assert [native[k] for k in ('src_addr', 'src_port', 'dst_addr', 'dst_port')] == [
        request[k] for k in ('src', 'src_port', 'dst', 'dst_port')]
    epoch_us = native['seconds'] * 1000000 + int(re.fullmatch(r'\d\d/\d\d-\d\d:\d\d:\d\d\.(\d{6})', native['timestamp'])[1])
    assert epoch_us == request['epoch_us']
    encoded_data = base64.b64decode(native['b64_data'], validate=True)
    assert payload.count(encoded_data) == 1 and encoded_data != payload
    assert native['pkt_num'] == 5 and native['service'] == 'unknown'
    assert epoch_us != ack['epoch_us'] and (native['src_addr'], native['dst_addr']) != (ack['src'], ack['dst'])
    eve_raw = (ROOT / 'evidence/EV-E2E-005/sql-eve.ndjson').read_bytes()
    assert sha(eve_raw) == '3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc'
    eve = json.loads(eve_raw)
    assert (eve['src_ip'], eve['src_port'], eve['dest_ip'], eve['dest_port']) == (
        native['src_addr'], native['src_port'], native['dst_addr'], native['dst_port'])
    assert (eve['alert']['signature_id'], eve['alert']['rev']) == (9010001, 3)
    assert eve['http']['url'].encode() == payload.split(b' ')[1]
    selected = json.loads((ROOT / 'evidence/EV-E2E-005/correlation-and-representation-selected.json').read_bytes())['selected']
    assert sha(payload) == selected['http_transaction_attachment']['request_stream_sha256']
    assert selected['matched_packets'][0]['packet_sha256'] == rows[7]['frame_sha256']
    assert rows[7]['epoch_us'] != epoch_us
    cleanup_refs = []
    for prefix in ('snort-web-cleanup-03', 'snort-web-uri-cleanup-01'):
        cleanup, ref = report(prefix)
        assert cleanup['result'] == 'PASS' and cleanup['unit']['LoadState'] == 'not-found'
        assert cleanup['unit']['MainPID'] == '0' and cleanup['production_actions'] == 0
        cleanup_refs.append(ref)
    after = {name: sha((ROOT / name).read_bytes()) for name in products}
    assert before == after
    for cap in captures.values():
        for row in cap['records']:
            row.pop('_payload')
    result = dict(result='PASS', scope='TWO_ACTUAL_ORIGINAL_PCAPS_SELECTED_RULE_FLOW_AND_PARTIAL_HEADER_BYTE_JOIN_ONLY',
        verified_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        input_provenance='HISTORICAL_ACTUAL_LAB_CAPTURE', execution_provenance='RUNTIME_NATIVE_OFFLINE',
        original_inputs=captures, baseline=dict(selected_identity='1:9100010:3', counts=[0, 0], result='FAIL', source=bref),
        uri=dict(selected_identity='1:9100010:4', counts=[0, 1], result='PASS', source=uref),
        normalized_actual_alert=dict(gid=alert.gid, sid=alert.sid, rev=alert.rev,
            timestamp=alert.timestamp.isoformat(), provenance=alert.data_provenance.value,
            raw_bytes=466, raw_sha256=sha(original), raw_offset=0,
            local_reference_metadata_basis='ACTUAL_HOST_READER_NOT_ORIGINAL_GUEST_OFFSET', errors=0),
        native_attachment=dict(pkt_num=5, service='unknown', seconds=native['seconds'],
            epoch_us=epoch_us, original_timestamp_match_records=[r['record'] for r in rows if r['epoch_us'] == epoch_us],
            decoded_header_bytes=len(encoded_data), decoded_header_sha256=sha(encoded_data),
            matching_payload_records=[4], request_payload_offset=payload.index(encoded_data),
            full_frame_or_full_TCP_payload_identity=False, pkt_num_as_original_record_index_valid=False,
            record5_actual_role='OPPOSITE_DIRECTION_ACK_NO_PAYLOAD_DIFFERENT_TIMESTAMP',
            same_flow_suricata=dict(sid=9010001, rev=3, original_eve_sha256=sha(eve_raw),
                attached_sensor_record=8, exact_same_packet_or_timestamp_as_snort=False),
            limitation='pkt_num, pseudo/reassembled headers and source timestamp do not establish a one-to-one original-frame attachment or detection latency'),
        cleanup_refs=cleanup_refs, product_sha256_before=before, product_sha256_after=after,
        new_capture_or_transmission=0, primary_IDS_or_SIEM_actions=0, global_gates='BLOCKED')
    out = BASE / 'actual-web-join-01.json'
    out.open('x', encoding='utf-8').write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(result=result['result'], output=str(out), sha256=sha(out.read_bytes()),
                         baseline=[0, 0], uri=[0, 1], header_bytes=len(encoded_data),
                         source_time_match_records=result['native_attachment']['original_timestamp_match_records'])))


if __name__ == '__main__':
    main()
