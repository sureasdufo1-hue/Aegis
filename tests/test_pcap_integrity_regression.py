"""Deterministic synthetic Ethernet captures; no network packets are transmitted."""

import hashlib
import json
import socket
import struct

import pytest

from dashboard.pcap_carver import PcapCarverEngine, PcapIntegrityError


ATTACKER = "10.77.20.20"
VICTIM = "10.77.30.20"


def packet(src=ATTACKER, dst=VICTIM, sport=45100, dport=3000, proto=6, payload=b"GET / HTTP/1.1\r\n\r\n"):
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 1024, 0, 0)
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(payload), 0, 0,
                     64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + l4 + payload


def capture(packets, endian="<", nano=False):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
    records = [struct.pack(endian + "IIII", 1_700_000_000 + index, 0, len(data), len(data)) + data
               for index, data in enumerate(packets)]
    return header + b"".join(records), header, records


@pytest.fixture
def synthetic_capture(tmp_path):
    packets = [
        packet(),
        packet(VICTIM, ATTACKER, 3000, 45100, payload=b"HTTP/1.1 200 OK\r\n\r\n"),
        packet(sport=45101),
        packet(proto=17, payload=b"unrelated UDP with identical ports"),
        packet(VICTIM, ATTACKER, 53530, 53, proto=17, payload=b"DNS fixture"),
    ]
    data, header, records = capture(packets)
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(data)
    manifest_path = tmp_path / "manifest.json"
    entry = {"filename": path.name, "sha256": hashlib.sha256(data).hexdigest(),
             "size_bytes": len(data), "data_origin": "SYNTHETIC"}
    manifest_path.write_text(json.dumps([entry]), encoding="utf-8")
    return PcapCarverEngine(tmp_path, manifest_path), path, manifest_path, header, records


def full_query(**overrides):
    return {"filename": "synthetic.pcap", "src_ip": ATTACKER, "dest_ip": VICTIM,
            "src_port": 45100, "dest_port": 3000, "protocol": "TCP", **overrides}


def test_verified_snapshot_and_listing_preserve_synthetic_provenance(synthetic_capture):
    engine, path, _, _, _ = synthetic_capture
    data, metadata = engine.get_verified_capture(path.name)
    assert data == path.read_bytes()
    assert metadata["sha256"] == hashlib.sha256(data).hexdigest()
    assert metadata["integrity_verified"] is True
    assert metadata["data_origin"] == "SYNTHETIC"
    assert metadata["data_provenance"] == "SYNTHETIC"
    assert engine.list_scenarios()[0]["integrity_verified"] is True


def test_tampered_capture_is_never_verified_or_served(synthetic_capture):
    engine, path, _, _, _ = synthetic_capture
    path.write_bytes(path.read_bytes() + b"tampered")
    listed = engine.list_scenarios()[0]
    assert listed["integrity_verified"] is False
    assert listed["download_url"] is None
    assert listed["sha256"] != listed["manifest_sha256"]
    for request in (lambda: engine.get_verified_capture(path.name),
                    lambda: engine.inspect_pcap(path.name),
                    lambda: engine.carve_by_query(full_query())):
        with pytest.raises(PcapIntegrityError, match="SHA-256 mismatch"):
            request()


@pytest.mark.parametrize("manifest", [None, "bad json", "{}", "[]",
    '[{"filename":"synthetic.pcap"}]',
    '[{"filename":"synthetic.pcap","sha256":"bad"}]',
    '[{"filename":"synthetic.pcap"},{"filename":"synthetic.pcap"}]'])
def test_missing_invalid_or_duplicate_manifest_fails_closed(synthetic_capture, manifest):
    engine, path, manifest_path, _, _ = synthetic_capture
    if manifest is None:
        manifest_path.unlink()
    else:
        manifest_path.write_text(manifest, encoding="utf-8")
    assert engine.list_scenarios()[0]["integrity_verified"] is False
    with pytest.raises(PcapIntegrityError):
        engine.get_verified_capture(path.name)


@pytest.mark.parametrize("mutation", [lambda data: b"bad", lambda data: b"WRNG" + data[4:],
    lambda data: data[:-1], lambda data: data + b"partial record",
    lambda data: data[:20] + struct.pack("<I", 101) + data[24:]])
def test_even_matching_hash_cannot_validate_a_malformed_capture(synthetic_capture, mutation):
    engine, path, manifest_path, _, _ = synthetic_capture
    data = mutation(path.read_bytes())
    path.write_bytes(data)
    manifest_path.write_text(json.dumps([{"filename": path.name,
        "sha256": hashlib.sha256(data).hexdigest()}]), encoding="utf-8")
    assert engine.list_scenarios()[0]["integrity_verified"] is False
    with pytest.raises(PcapIntegrityError):
        engine.inspect_pcap(path.name, max_packets=1)


def test_exact_five_tuple_filters_transport_and_download_bytes(synthetic_capture):
    engine, _, _, header, records = synthetic_capture
    result = engine.carve_by_query(full_query())
    assert result["status"] == "success"
    assert result["operation"] == "packet_filter"
    assert result["packet_count"] == 1
    assert result["source_frame_numbers"] == [1]
    assert result["source_filename"] == "synthetic.pcap"
    assert result["data_origin"] == "SYNTHETIC"
    frame = result["frames"][0]
    assert (frame["src_ip"], frame["dst_ip"], frame["src_port"], frame["dst_port"],
            frame["transport_protocol"]) == (ATTACKER, VICTIM, 45100, 3000, "TCP")
    assert frame["protocol"] == "HTTP"  # App protocol does not break transport matching.
    download_bytes, metadata = engine.get_verified_capture(result["carved_file"])
    assert download_bytes == header + records[0]
    assert result["sha256"] == hashlib.sha256(download_bytes).hexdigest() == metadata["sha256"]


def test_bidirectional_session_only_includes_full_reverse_tuple(synthetic_capture):
    engine, _, _, header, records = synthetic_capture
    result = engine.carve_by_query(full_query(bidirectional=True))
    assert result["packet_count"] == 2
    assert result["source_frame_numbers"] == [1, 2]
    data, _ = engine.get_verified_capture(result["carved_file"])
    assert data == header + records[0] + records[1]


def test_nonexistent_ip_never_falls_back_to_an_unrelated_sample(synthetic_capture):
    engine, _, _, _, _ = synthetic_capture
    result = engine.carve_by_query(full_query(src_ip="203.0.113.99"))
    assert result["status"] == "no_match"
    assert result["frames"] == []
    assert result["packet_count"] == 0
    assert result["download_url"] is None
    assert result["carved_file"] is None


def test_udp_aliases_and_protocol_number(synthetic_capture):
    engine, _, _, _, _ = synthetic_capture
    result = engine.carve_by_query({"src_ip": VICTIM, "dst_ip": ATTACKER, "src_port": "53530",
                                    "dst_port": 53, "protocol": 17})
    assert result["packet_count"] == 1
    assert result["frames"][0]["protocol"] == "DNS"
    assert result["frames"][0]["transport_protocol"] == "UDP"


@pytest.mark.parametrize("query", [{}, full_query(src_ip="invalid"), full_query(src_port=-1),
    full_query(dest_port=65536), full_query(dest_port=True), full_query(protocol="ANY"),
    full_query(protocol="ICMP"), full_query(dst_ip="10.77.30.99"),
    full_query(dst_port=80), full_query(bidirectional="true")])
def test_invalid_or_conflicting_filters_are_rejected(synthetic_capture, query):
    engine, _, _, _, _ = synthetic_capture
    with pytest.raises(ValueError):
        engine.carve_by_query(query)


@pytest.mark.parametrize("filename", ["../synthetic.pcap", "..\\synthetic.pcap",
    "/tmp/synthetic.pcap", "x/synthetic.pcap", "synthetic.pcap:stream", "synthetic.txt"])
def test_capture_paths_cannot_be_normalized_into_valid_basenames(synthetic_capture, filename):
    engine, _, _, _, _ = synthetic_capture
    with pytest.raises(ValueError):
        engine.get_verified_capture(filename)


def test_scenario_inspection_is_explicitly_not_a_carved_session(synthetic_capture):
    engine, _, _, _, _ = synthetic_capture
    result = engine.carve_by_query({"filename": "synthetic.pcap"})
    assert result["operation"] == "scenario_inspection"
    assert result["is_carved"] is False
    assert result["packet_count"] == 5
    assert engine.carve_by_query({"scenario": "UNKNOWN"})["status"] == "no_match"


def test_filter_searches_records_after_the_old_thirty_packet_limit(synthetic_capture):
    engine, path, manifest_path, _, _ = synthetic_capture
    data, _, _ = capture([packet(sport=1)] * 40 + [packet()])
    path.write_bytes(data)
    manifest_path.write_text(json.dumps([{"filename": path.name,
        "sha256": hashlib.sha256(data).hexdigest()}]), encoding="utf-8")
    result = engine.carve_by_query(full_query())
    assert result["source_frame_numbers"] == [41]
    assert result["packet_count"] == 1


@pytest.mark.parametrize("endian,nano", [("<", True), (">", False), (">", True)])
def test_carving_preserves_pcap_endianness_and_timestamp_precision(synthetic_capture, endian, nano):
    engine, path, manifest_path, _, _ = synthetic_capture
    data, header, records = capture([packet(), packet(sport=1)], endian=endian, nano=nano)
    path.write_bytes(data)
    manifest_path.write_text(json.dumps([{"filename": path.name,
        "sha256": hashlib.sha256(data).hexdigest()}]), encoding="utf-8")
    result = engine.carve_by_query(full_query())
    carved, _ = engine.get_verified_capture(result["carved_file"])
    assert carved == header + records[0]


def test_derived_download_rechecks_parent_even_if_manifest_was_updated(synthetic_capture):
    engine, path, manifest_path, _, _ = synthetic_capture
    result = engine.carve_by_query(full_query())
    changed, _, _ = capture([packet(sport=2)])
    path.write_bytes(changed)
    manifest_path.write_text(json.dumps([{"filename": path.name,
        "sha256": hashlib.sha256(changed).hexdigest()}]), encoding="utf-8")
    with pytest.raises(PcapIntegrityError, match="source has changed"):
        engine.get_verified_capture(result["carved_file"])


def test_carved_cache_has_a_capture_count_bound(synthetic_capture):
    engine, _, _, _, _ = synthetic_capture
    engine.MAX_CARVED_CAPTURES = 1
    first = engine.carve_by_query(full_query())
    engine.carve_by_query(full_query(src_port=45101))
    with pytest.raises(FileNotFoundError):
        engine.get_verified_capture(first["carved_file"])


def test_empty_valid_capture_is_not_a_successful_session(synthetic_capture):
    engine, path, manifest_path, _, _ = synthetic_capture
    data, _, _ = capture([])
    path.write_bytes(data)
    manifest_path.write_text(json.dumps([{"filename": path.name,
        "sha256": hashlib.sha256(data).hexdigest()}]), encoding="utf-8")
    assert engine.list_scenarios()[0]["integrity_verified"] is True
    assert engine.carve_by_query({"filename": path.name})["status"] == "no_match"


def test_canonical_provenance_is_preserved_and_unknown_is_not_runtime(synthetic_capture):
    engine, path, manifest_path, _, _ = synthetic_capture
    entry = json.loads(manifest_path.read_text(encoding="utf-8"))[0]
    entry["data_provenance"] = "RUNTIME"
    entry["data_origin"] = "RUNTIME"
    manifest_path.write_text(json.dumps([entry]), encoding="utf-8")
    _, metadata = engine.get_verified_capture(path.name)
    assert metadata["data_provenance"] == "RUNTIME"
    del entry["data_provenance"]
    del entry["data_origin"]
    manifest_path.write_text(json.dumps([entry]), encoding="utf-8")
    assert engine.inspect_pcap(path.name)["data_provenance"] == "UNKNOWN"


@pytest.mark.parametrize('fields,expected', [
    ({'data_provenance': 'RUNTIME', 'data_origin': 'SYNTHETIC'}, 'SYNTHETIC'),
    ({'data_provenance': 'RUNTIME', 'data_origin': 'synthetic'}, 'SYNTHETIC'),
    ({'data_provenance': 'RUNTIME', 'data_origin': 'UNKNOWN'}, 'UNKNOWN'),
    ({'data_provenance': 'RUNTIME', 'data_origin': None}, 'UNKNOWN'),
    ({'data_provenance': 'RUNTIME', 'data_origin': 'invalid'}, 'UNKNOWN'),
])
def test_conflicting_capture_origin_cannot_be_promoted_to_runtime(synthetic_capture, fields, expected):
    engine, path, manifest_path, _, _ = synthetic_capture
    entry = json.loads(manifest_path.read_text(encoding='utf-8'))[0]
    entry.update(fields)
    manifest_path.write_text(json.dumps([entry]), encoding='utf-8')
    _, metadata = engine.get_verified_capture(path.name)
    assert metadata['data_provenance'] == metadata['data_origin'] == expected
    derived = engine.carve_by_query(full_query())
    assert derived['data_provenance'] == derived['data_origin'] == expected
