"""Synthetic unit fixtures only: these tests are not measured source evidence."""
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
import base64
import hashlib
import json
import struct

import pytest

from dashboard.console_live import LiveConsoleAdapter, ReadResponse, event_metadata_sha256
from dashboard.source_admission import (
    ArtifactPin, REVIEW_BASIS, SourceAdmissionError, build_source_admission,
)
from dashboard.wazuh_reader_profile import (
    QueryWindow, ReaderProfile, validate_search_response,
)

NOW = datetime(2026, 11, 25, 10, 0, 1, tzinfo=UTC)
OCCURRED = NOW - timedelta(seconds=1)
INDEX = "wazuh-alerts-4.x-2026.11.25"
EVIDENCE = "EV-E2E-999"


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def checksum(raw):
    raw += b"\0" * (len(raw) % 2)
    value = sum(struct.unpack("!" + "H" * (len(raw) // 2), raw))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return (~value) & 0xffff


def packet(*, payload=b"", flags=16, reverse=False, sequence=100):
    src, dst = (bytes((10, 77, 20, 20)), bytes((10, 77, 30, 20)))
    sport, dport = 45130, 80
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    tcp = struct.pack("!HHIIBBHHH", sport, dport, sequence, 200, 80, flags, 1024, 0, 0) + payload
    check = checksum(src + dst + b"\0\x06" + struct.pack("!H", len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("000102030405060708090a0b0800") + ip + tcp


def capture(rows, *, nano=False):
    raw = (b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1") + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for timestamp, frame in rows:
        seconds = int(timestamp.timestamp())
        fraction = timestamp.microsecond * (1000 if nano else 1)
        raw += struct.pack("<IIII", seconds, fraction, len(frame), len(frame)) + frame
    return raw


def profile():
    return ReaderProfile("synthetic_source_reader", "synthetic_source_role", (INDEX,), 10)


def search(hit):
    return {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0, "skipped": 0},
            "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [hit]}}


@pytest.fixture
def bundle(tmp_path):
    alert_packet = packet()
    request = packet(payload=b"HEAD /synthetic-unit-fixture HTTP/1.0\r\n\r\n", sequence=50)
    eve = {"timestamp": OCCURRED.isoformat(), "event_type": "alert", "flow_id": 18446744073709551615,
           "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 45130, "dest_port": 80,
           "proto": "TCP", "packet": base64.b64encode(alert_packet).decode(),
           "alert": {"signature_id": 9010001, "rev": 4, "severity": 1, "signature": "synthetic unit signature"}}
    hit = {"_index": INDEX, "_id": "synthetic-source-document", "_source": {
        "timestamp": OCCURRED.isoformat(), "id": "1795600800.100102", "agent": {"id": "001", "name": "soc-sensor"},
        "manager": {"name": "soc-wazuh-manager"}, "decoder": {"name": "json"}, "location": "/var/log/suricata/eve.json",
        "rule": {"id": "100102", "level": 10, "description": "synthetic metadata"},
        "data": {key: value for key, value in eve.items() if key != "packet"}}}
    hit["_source"]["data"]["flow_id"] = "18446744073709551615.000000"
    row = validate_search_response(profile(), QueryWindow(NOW-timedelta(minutes=15), NOW, NOW, 10), encoded(search(hit))).rows()[0]
    state = {"root": tmp_path, "eve": eve, "row": row, "hit": hit,
             "sensor": [(OCCURRED-timedelta(microseconds=1), request), (OCCURRED, alert_packet),
                        (OCCURRED+timedelta(microseconds=1), packet(reverse=True))],
             # Different guest clocks are preserved; only Sensor/EVE exact time is required.
             "victim": [(OCCURRED-timedelta(seconds=2,microseconds=1), request),
                        (OCCURRED-timedelta(seconds=2), alert_packet)],
             "mode": "ONLINE", "received": NOW}
    return state


def seal(state, *, framing=b"\n", nano=False):
    root = state["root"]
    raw = {"eve": encoded(state["eve"]) + framing,
           "sensor_pcap": capture(state["sensor"], nano=nano),
           "victim_pcap": capture(state["victim"], nano=nano)}
    raw.update(state.get("raw_overrides", {}))
    pins = {}
    for name, value in raw.items():
        namepath = name + (".ndjson" if name == "eve" else ".pcap")
        (root/namepath).write_bytes(value)
        pins[name] = asdict(ArtifactPin(namepath, len(value), hashlib.sha256(value).hexdigest()))
    manifest = {"schema_version": 1, "evidence_id": EVIDENCE, "review_basis": REVIEW_BASIS,
                "ingest_mode": state["mode"], "source_received_at": state["received"].isoformat(), "artifacts": pins}
    manifest.update(state.get("manifest_overrides", {}))
    value = encoded(manifest)
    (root/"source-manifest.json").write_bytes(value)
    return ArtifactPin("source-manifest.json", len(value), hashlib.sha256(value).hexdigest())


def build(state, *, manifest_pin=None, **changes):
    options = dict(root=state["root"], manifest_pin=manifest_pin or seal(state), projected_row=state["row"],
                   expected_metadata_sha256=event_metadata_sha256(state["row"]), evidence_id=EVIDENCE,
                   observed_at=NOW)
    options.update(changes)
    return build_source_admission(**options)


def test_paired_ack_and_exact_uint64_metadata_join_without_raw_or_storage_claim(bundle):
    result = build(bundle)
    detail = result.detail()
    assert result.commitment.raw_event_ref == "sha256:" + hashlib.sha256((bundle["root"]/"eve.ndjson").read_bytes()).hexdigest()
    assert detail["packet"]["payload_bytes"] == 0
    assert detail["packet"]["tcp_flags"] == 16
    assert detail["captures"]["sensor_pcap"]["matched_record_ordinal"] == 2
    assert detail["captures"]["victim_pcap"]["matched_record_timestamp"] != detail["source_timestamp"]
    assert detail["visibility"]["victim_request_frame_count"] == 2
    assert detail["manager_original_utf8_equal"] == detail["ecs_event_original_storage"] == "NOT VERIFIED"
    assert detail["global_gates"] == "BLOCKED" and detail["verdict"] == "UNRESOLVED"
    text = json.dumps(detail)
    assert str(bundle["root"]) not in text and bundle["eve"]["packet"] not in text
    assert "synthetic-unit-fixture HTTP" not in text and "event.original" not in text
    detail["siem"]["document_id"] = "mutated-copy"
    assert result.detail()["siem"]["document_id"] == "synthetic-source-document"


@pytest.mark.parametrize("framing", [b"", b"\n", b"\r\n"])
def test_exact_original_framing_is_hashed_without_stripping(bundle, framing):
    result = build(bundle, manifest_pin=seal(bundle, framing=framing))
    raw = (bundle["root"]/"eve.ndjson").read_bytes()
    assert result.commitment.raw_event_ref == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert result.detail()["original_record_bytes"] == len(raw)


def test_changed_framing_cannot_match_old_external_artifact_pin(bundle):
    manifest = seal(bundle)
    path = bundle["root"]/"eve.ndjson"
    path.write_bytes(path.read_bytes().removesuffix(b"\n") + b"\r\n")
    with pytest.raises(SourceAdmissionError):
        build(bundle, manifest_pin=manifest)


@pytest.mark.parametrize("which", ["manifest", "eve", "sensor", "victim"])
def test_pinned_manifest_or_member_tampering_is_rejected(bundle, which):
    pin = seal(bundle)
    name = {"manifest":"source-manifest.json", "eve":"eve.ndjson", "sensor":"sensor_pcap.pcap", "victim":"victim_pcap.pcap"}[which]
    path = bundle["root"]/name
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes((raw[-1] ^ 1,)))
    with pytest.raises(SourceAdmissionError):
        build(bundle, manifest_pin=pin)


@pytest.mark.parametrize("mutation", ["missing_sensor", "missing_victim", "duplicate_sensor", "duplicate_victim", "sensor_time", "victim_extra_request"])
def test_packet_missing_ambiguous_time_or_visibility_failure_is_rejected_even_when_repinned(bundle, mutation):
    alert = bundle["sensor"][1]
    if mutation == "missing_sensor": bundle["sensor"].pop(1)
    elif mutation == "missing_victim": bundle["victim"].pop(1)
    elif mutation == "duplicate_sensor": bundle["sensor"].append(alert)
    elif mutation == "duplicate_victim": bundle["victim"].append(bundle["victim"][1])
    elif mutation == "sensor_time": bundle["sensor"][1] = (OCCURRED+timedelta(microseconds=1), alert[1])
    else: bundle["victim"].append((OCCURRED, packet(sequence=333)))
    with pytest.raises(SourceAdmissionError):
        build(bundle)


@pytest.mark.parametrize("mutation", ["ip_checksum", "tcp_checksum", "trailing_record", "snaplen", "truncated_frame", "fragment", "unsupported_arp"])
def test_entire_capture_structure_and_checksums_are_required_even_beyond_matched_packet(bundle, mutation):
    raw = bytearray(capture(bundle["sensor"]))
    if mutation in {"ip_checksum", "tcp_checksum"}:
        # Change the last reverse packet, not the matched alert packet.
        position = len(raw)-len(bundle["sensor"][-1][1]) + (14+10 if mutation=="ip_checksum" else 14+20+16)
        raw[position] ^= 1
    elif mutation == "trailing_record": raw += b"\0"
    elif mutation == "snaplen": raw[16:20] = struct.pack("<I", 20)
    elif mutation == "truncated_frame": raw[36:40] = struct.pack("<I", len(bundle["sensor"][0][1])+1)
    elif mutation == "fragment":
        frame = bytearray(bundle["sensor"][-1][1]); frame[20:22] = b"\x20\x00"
        bundle["sensor"][-1] = (OCCURRED, bytes(frame)); raw = capture(bundle["sensor"])
    else:
        frame = bytearray(bundle["sensor"][-1][1]); frame[12:14] = b"\x08\x06"
        bundle["sensor"][-1] = (OCCURRED, bytes(frame)); raw = capture(bundle["sensor"])
    bundle["raw_overrides"] = {"sensor_pcap": bytes(raw)}
    with pytest.raises(SourceAdmissionError):
        build(bundle)


def test_microsecond_aligned_nanosecond_capture_preserves_exact_source_time(bundle):
    result = build(bundle, manifest_pin=seal(bundle, nano=True))
    assert result.detail()["source_timestamp"] == "2026-11-25T10:00:00.000000Z"


def test_submicrosecond_capture_is_refused_without_rounding(bundle):
    raw = bytearray(capture(bundle["sensor"], nano=True))
    raw[28:32] = struct.pack("<I", 1)
    bundle["raw_overrides"] = {"sensor_pcap": bytes(raw)}
    with pytest.raises(SourceAdmissionError):
        build(bundle)


@pytest.mark.parametrize("field,value", [
    ("data.flow_id", "18446744073709551614.000000"), ("data.flow_id", 1.8446744073709552e19),
    ("data.src_port", "45131"), ("data.src_ip", "10.77.20.21"), ("data.alert.rev", "3"),
    ("data.alert.signature", "other signature"), ("data.timestamp", "2026-11-25T09:59:59Z"),
    ("agent.id", "002"), ("id", "1795600800.100103"),
])
def test_re_reviewed_metadata_cannot_join_different_source_identity(bundle, field, value):
    bundle["row"]["metadata"][field] = value
    with pytest.raises(SourceAdmissionError):
        build(bundle)


def test_old_metadata_pin_does_not_accept_a_changed_projection(bundle):
    old = event_metadata_sha256(bundle["row"])
    bundle["row"]["metadata"]["rule.description"] = "changed metadata"
    with pytest.raises(SourceAdmissionError):
        build(bundle, expected_metadata_sha256=old)


@pytest.mark.parametrize("field,value", [("data_origin", "SYNTHETIC"), ("data_provenance", "UNKNOWN"),
                                        ("provenance", {"kind":"RUNTIME","type":"SYNTHETIC"}),
                                        ("synthetic", True), ("scenario_id", "fixture"),
                                        ("generator", "unit-simulator")])
def test_raw_markers_cannot_be_hidden_by_metadata_fls(bundle, field, value):
    bundle["eve"][field] = value
    with pytest.raises(SourceAdmissionError):
        build(bundle)


def test_online_freshness_is_checked_at_observed_receiver_and_offline_stays_explicit(bundle):
    bundle["received"] = OCCURRED + timedelta(seconds=601)
    with pytest.raises(SourceAdmissionError):
        build(bundle, observed_at=bundle["received"])
    bundle["mode"] = "OFFLINE_REPLAY"
    result = build(bundle, observed_at=bundle["received"])
    assert result.commitment.ingest_mode == "OFFLINE_REPLAY"
    assert result.commitment.source_timestamp == OCCURRED


@pytest.mark.parametrize("difference", [-600, 600])
def test_online_freshness_boundaries_are_inclusive_without_ntp_claim(bundle, difference):
    bundle["received"] = OCCURRED + timedelta(seconds=difference)
    result = build(bundle, observed_at=max(NOW,bundle["received"]))
    assert result.detail()["visibility"]["clock_synchronization"] == "NOT VERIFIED"


def test_future_receiver_observation_is_rejected(bundle):
    bundle["received"] = NOW + timedelta(seconds=1)
    with pytest.raises(SourceAdmissionError):
        build(bundle)


@pytest.mark.parametrize("overrides", [{"review_basis":"RUNTIME"}, {"data_provenance":"RUNTIME"},
                                      {"schema_version": True}, {"ingest_mode":"AUTO"}, {"evidence_id":"EV-E2E-998"}])
def test_labels_unknown_manifest_fields_and_wrong_review_are_not_authority(bundle, overrides):
    bundle["manifest_overrides"] = overrides
    with pytest.raises(SourceAdmissionError):
        build(bundle)


@pytest.mark.parametrize("path", ["../eve.ndjson", "/eve.ndjson", "C:/eve.ndjson", "folder\\eve.ndjson", "a//b", "a/./b"])
def test_artifact_paths_cannot_escape_or_use_ambiguous_platform_spelling(path):
    with pytest.raises(SourceAdmissionError):
        ArtifactPin(path, 1, "1"*64)


def test_error_does_not_leak_private_path_or_original(bundle):
    bundle["raw_overrides"] = {"eve": b'{"private_value":"SYNTHETIC_PRIVATE_ORIGINAL"}\n'}
    with pytest.raises(SourceAdmissionError) as error:
        build(bundle)
    assert str(error.value) == "SOURCE_ADMISSION_REJECTED"
    assert error.value.__cause__ is None
    assert str(bundle["root"]) not in str(error.value)


@pytest.mark.parametrize("raw", [b'{"event_type":"alert","event_type":"flow"}\n',
                                  b'{"flow_id":NaN}\n', b'{}\n{}\n', b'\xff\n'])
def test_invalid_or_multirecord_source_is_never_normalized_into_an_original(bundle, raw):
    bundle["raw_overrides"] = {"eve": raw}
    with pytest.raises(SourceAdmissionError):
        build(bundle)


def test_explicit_absolute_root_and_distinct_capture_paths_are_required(bundle):
    pin = seal(bundle)
    with pytest.raises(SourceAdmissionError):
        build(bundle, manifest_pin=pin, root=bundle["root"].relative_to(bundle["root"].parent))
    manifest_path = bundle["root"]/"source-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["victim_pcap"] = manifest["artifacts"]["sensor_pcap"]
    raw = encoded(manifest)
    manifest_path.write_bytes(raw)
    pin = ArtifactPin("source-manifest.json", len(raw), hashlib.sha256(raw).hexdigest())
    with pytest.raises(SourceAdmissionError):
        build(bundle, manifest_pin=pin)


def test_explicit_replay_commitment_cannot_enter_current_adapter(bundle):
    bundle["mode"] = "OFFLINE_REPLAY"
    admitted = build(bundle)
    class Transport:
        def request(self, method, path, body):
            if method == "GET":
                data = {"user_name":profile().username,"roles":[profile().role_name],"backend_roles":[],
                        "principal":None,"user_requested_tenant":None}
            else: data = search(bundle["hit"])
            return ReadResponse(200, encoded(data))
    adapter = LiveConsoleAdapter(profile(), Transport(), clock=lambda: NOW, fresh_for_seconds=60,
                                 admissions=(admitted.commitment,))
    adapter.refresh(QueryWindow(NOW-timedelta(minutes=15), NOW, NOW, 10))
    assert adapter.snapshot()["current"]["alerts"] == []
    assert adapter.snapshot()["current"]["query"]["withheld_count"] == 1
