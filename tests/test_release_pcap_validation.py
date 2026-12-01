"""Offline synthetic bytes exercise capture evidence rejection; no traffic is sent."""
import hashlib
import io
import json
import struct
from pathlib import Path

import pytest

from scripts.verify_master_release_gate import _validate_artifact
from dashboard.pcap_carver import PcapCarverEngine


def capture(*, endian='<', nano=False, packets=(b'\x00' * 12 + b'\x08\x00' + b'payload',)):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(endian + 'IHHIIII', magic, 2, 4, 0, 0, 65535, 1)
    return header + b''.join(struct.pack(endian + 'IIII', 1700000000, 0, len(p), len(p)) + p for p in packets)


def validate(tmp_path, content, *, manifest=None):
    path = tmp_path / 'capture.pcap'
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    if manifest is not None:
        target = tmp_path / 'pcaps/metadata/pcap_manifest.json'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest(digest)), encoding='utf-8')
    return _validate_artifact({'kind': 'pcap', 'path': path.name, 'sha256': digest}, tmp_path)


@pytest.mark.parametrize('endian,nano', [('<', False), ('>', False), ('<', True), ('>', True)])
def test_complete_supported_capture_can_pass_structure_review(tmp_path, endian, nano):
    assert validate(tmp_path, capture(endian=endian, nano=nano))['status'] == 'PASS'


@pytest.mark.parametrize('content', [
    b'\xd4\xc3\xb2\xa1',  # magic is not a global header
    capture()[:24] + b'\x01',  # incomplete packet header
    capture()[:-1],  # truncated packet payload
    capture() + b'\x01',  # corrupt record beyond an earlier valid packet
    capture()[:24] + struct.pack('<IIII', 1, 1000000, 1, 1) + b'x',
    capture()[:24] + struct.pack('<IIII', 1, 0, 65536, 65536),
    capture()[:24] + struct.pack('<IIII', 1, 0, 2, 1) + b'xx',
    capture()[:16] + struct.pack('<II', 0, 1),  # invalid zero snaplen
])
def test_malformed_capture_never_passes_even_with_matching_hash(tmp_path, content):
    assert validate(tmp_path, content)['status'] == 'FAIL'


@pytest.mark.parametrize('content', [capture(packets=()), capture(packets=(b'',))])
def test_no_captured_packet_bytes_cannot_satisfy_runtime_evidence(tmp_path, content):
    result = validate(tmp_path, content)
    assert result['status'] == 'BLOCKED'
    assert 'packet' in result['reason'].lower()


@pytest.mark.parametrize('content', [
    b'\x0a\x0d\x0d\x0a' + b'pcapng fixture',
    capture()[:20] + struct.pack('<I', 101) + capture()[24:],
    capture()[:4] + struct.pack('<HH', 3, 0) + capture()[8:],
])
def test_unsupported_container_is_blocked_without_claiming_validation(tmp_path, content):
    assert validate(tmp_path, content)['status'] == 'BLOCKED'


@pytest.mark.parametrize('fields', [
    {'data_provenance': 'SYNTHETIC'},
    {'data_origin': 'synthetic'},
    {'data_provenance': 'RUNTIME', 'data_origin': 'SYNTHETIC'},
])
def test_known_synthetic_origin_cannot_be_hidden_by_hash_case_or_conflicting_tags(tmp_path, fields):
    result = validate(tmp_path, capture(), manifest=lambda digest: [
        {'filename': 'renamed.pcap', 'sha256': digest.upper(), **fields},
    ])
    assert result['status'] == 'BLOCKED'
    assert 'synthetic' in result['reason'].lower()


def test_oversized_capture_is_blocked_before_opening_payload(tmp_path, monkeypatch):
    content = capture()
    path = tmp_path / 'capture.pcap'
    path.write_bytes(content)
    monkeypatch.setattr(PcapCarverEngine, 'MAX_CAPTURE_BYTES', len(content) - 1)

    def no_open(*args, **kwargs):
        raise AssertionError('An oversized payload must not be opened')

    monkeypatch.setattr(Path, 'open', no_open)
    result = _validate_artifact({'kind': 'pcap', 'path': path.name,
                                 'sha256': hashlib.sha256(content).hexdigest()}, tmp_path)
    assert result['status'] == 'BLOCKED'


def test_capture_growth_after_stat_cannot_bypass_bounded_read(tmp_path, monkeypatch):
    content = capture()
    path = tmp_path / 'capture.pcap'
    path.write_bytes(content)
    grown = content + b'x'
    monkeypatch.setattr(PcapCarverEngine, 'MAX_CAPTURE_BYTES', len(content))
    real_open = Path.open

    def grow_on_open(candidate, *args, **kwargs):
        if candidate == path:
            return io.BytesIO(grown)
        return real_open(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, 'open', grow_on_open)
    result = _validate_artifact({'kind': 'pcap', 'path': path.name,
                                 'sha256': hashlib.sha256(grown).hexdigest()}, tmp_path)
    assert result['status'] == 'BLOCKED'
    assert 'bounded' in result['reason']
