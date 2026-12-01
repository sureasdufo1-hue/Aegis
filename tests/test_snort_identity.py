"""Local identity contracts; no native engine, traffic or SIEM execution.

Constructed records and mutations are SYNTHETIC. Preserved EV-SNORT-006 rows are
historical native output over a SYNTHETIC PCAP, not new live Lab observations.
"""

import copy
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from analyzer.models import DataProvenance
from analyzer.parsers.snort_parser import parse_snort_record, stream_snort_log

REPO = Path(__file__).resolve().parents[1]
MAX32 = (1 << 32) - 1


def record(**changes):
    value = {"timestamp": "2026-11-24T23:20:13.448538+0000",
             "src_addr": "10.77.20.20", "dst_addr": "10.77.30.20",
             "data_provenance": "SYNTHETIC", "proto": "TCP",
             "msg": "Synthetic rule identity", "rule": "1:9100010:3"}
    value.update(changes)
    return value


def parsed_id(source):
    alert = parse_snort_record(source)
    return alert.gid, alert.sid, alert.rev


def raw_line(source, ending=b"\n"):
    return json.dumps(source, ensure_ascii=False, separators=(",", ":")).encode() + ending


@pytest.mark.parametrize("rule,expected", [
    ("1:9100010:3", (1, 9100010, 3)),
    ("116:1:0", (116, 1, 0)),
    ("0:0:0", (0, 0, 0)),
    (f"{MAX32}:{MAX32}:{MAX32}", (MAX32, MAX32, MAX32)),
    ("01:0009100010:03", (1, 9100010, 3)),
])
def test_compound_identity_preserves_wire_values_without_custom_range_filter(rule, expected):
    source = record(rule=rule)
    before = copy.deepcopy(source)
    alert = parse_snort_record(source)
    assert (alert.gid, alert.sid, alert.rev) == expected
    assert source == before and alert.raw_data == before
    assert alert.data_provenance is DataProvenance.SYNTHETIC


@pytest.mark.parametrize("rule", [None, True, 191000103, [], {}, "", "1:9100010", "1:9100010:3:4",
                                   "1::3", "1:9100010:", " 1:9100010:3", "1:9100010:3\n",
                                   "1:9100010:3 ", "1:-1:3", "1:+1:3", "1:1.0:3",
                                   "1:1e3:3", "1:0x20:3", "１:9100010:3",
                                   "1:4294967296:3", "4294967296:1:3", "1:1:4294967296",
                                   "1:00000000001:3", "DO_NOT_ECHO_PRIVATE_RULE_CONTENT"])
def test_present_bad_compound_rule_cannot_be_hidden_by_valid_scalars(rule):
    with pytest.raises(ValueError) as caught:
        parse_snort_record(record(rule=rule, gid=1, sid=9100010, rev=3))
    assert "DO_NOT_ECHO_PRIVATE_RULE_CONTENT" not in str(caught.value)


@pytest.mark.parametrize("field", ["gid", "sid", "rev"])
@pytest.mark.parametrize("bad", [None, True, False, -1, MAX32 + 1, "1", 1.0, [], {}])
def test_present_scalar_component_must_independently_be_a_uint32(field, bad):
    with pytest.raises(ValueError):
        parse_snort_record(record(**{field: bad}))


@pytest.mark.parametrize("changes", [{"gid": 2}, {"sid": 9100011}, {"rev": 1},
                                    {"gid": 0}, {"sid": 0}, {"rev": 0}])
def test_conflicting_valid_scalar_is_not_silently_overridden(changes):
    with pytest.raises(ValueError, match="SNORT_RULE_ID_MISMATCH"):
        parse_snort_record(record(**changes))


@pytest.mark.parametrize("changes", [{"gid": 1}, {"sid": 9100010}, {"rev": 3},
                                    {"gid": 1, "sid": 9100010, "rev": 3}])
def test_present_matching_scalar_subset_agrees_with_compound_identity(changes):
    assert parsed_id(record(**changes)) == (1, 9100010, 3)


@pytest.mark.parametrize("values", [(1, 9100010, 3), (116, 1, 0), (0, 0, 0),
                                   (MAX32, MAX32, MAX32)])
def test_scalar_only_legacy_profile_preserves_explicit_wire_values(values):
    source = record(gid=values[0], sid=values[1], rev=values[2])
    del source["rule"]
    assert parsed_id(source) == values


def test_scalar_only_legacy_defaults_are_compatibility_only_and_sid_is_required():
    source = record(sid=9100010)
    del source["rule"]
    assert parsed_id(source) == (1, 9100010, 1)
    del source["sid"]
    with pytest.raises(ValueError, match="SNORT_RULE_ID_REQUIRED"):
        parse_snort_record(source)
    source.update(gid=1, rev=3)
    with pytest.raises(ValueError, match="SNORT_RULE_ID_REQUIRED"):
        parse_snort_record(source)


@pytest.mark.parametrize("field", ["gid", "sid", "rev"])
@pytest.mark.parametrize("bad", [None, True, -1, MAX32 + 1, "1", 1.0])
def test_scalar_only_present_invalid_value_never_uses_a_default(field, bad):
    source = record(gid=1, sid=9100010, rev=3)
    del source["rule"]
    source[field] = bad
    with pytest.raises(ValueError, match="INVALID_SNORT_ID_COMPONENT"):
        parse_snort_record(source)


def test_compound_only_stream_keeps_exact_raw_reference_and_default_dump_hides_envelope(tmp_path):
    source = record(timestamp="09/13-12:28:00.030000", seconds=1600000080)
    raw = b" \t" + raw_line(source, b"\r\n")
    path = tmp_path / "synthetic" / "native-shaped.ndjson"
    path.parent.mkdir()
    path.write_bytes(raw)
    errors = []
    alerts = list(stream_snort_log(path, on_error=errors.append))
    assert not errors and len(alerts) == 1
    alert = alerts[0]
    assert (alert.gid, alert.sid, alert.rev) == (1, 9100010, 3)
    assert alert.timestamp == datetime(2020, 9, 13, 12, 28, 0, 30000, UTC)
    assert alert.raw_evidence.original.encode() == raw
    assert alert.raw_evidence.sha256 == hashlib.sha256(raw).hexdigest()
    assert alert.raw_evidence.byte_offset == 0
    assert alert.data_provenance is DataProvenance.SYNTHETIC
    assert "raw_evidence" not in alert.model_dump()
    assert "original" not in alert.model_dump_json()
    assert path.read_bytes() == raw


def test_invalid_id_stream_records_retain_private_raw_diagnostics_then_recover(tmp_path, caplog):
    missing = record()
    del missing["rule"]
    malformed = record(rule="DO_NOT_LOG_PRIVATE_RULE_CONTENT", sid=9100010)
    conflicting = record(sid=9100011)
    rejected = [raw_line(missing, b"\r\n"), raw_line(malformed), raw_line(conflicting)]
    accepted = raw_line(record())
    raw = b"".join(rejected) + accepted
    path = tmp_path / "synthetic" / "identities.ndjson"
    path.parent.mkdir()
    path.write_bytes(raw)
    errors = []
    alerts = list(stream_snort_log(path, on_error=errors.append))
    assert len(alerts) == 1 and len(errors) == 3
    offset = 0
    for error, original in zip(errors, rejected):
        assert (error.raw_bytes, error.byte_offset, error.byte_length, error.sha256) == (
            original, offset, len(original), hashlib.sha256(original).hexdigest())
        assert error.reason == "NORMALIZATION_ValueError"
        offset += len(original)
    assert alerts[0].raw_evidence.byte_offset == offset
    assert parsed_id(alerts[0].raw_data) == (1, 9100010, 3)
    assert path.read_bytes() == raw
    assert len(list(stream_snort_log(path))) == 1
    assert "DO_NOT_LOG_PRIVATE_RULE_CONTENT" not in caplog.text


def test_historical_native_full_scalar_records_are_consistent_without_origin_promotion():
    path = REPO / "evidence/EV-SNORT-006/snort-r-alert-json.txt"
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "e5684e350817aa52ac43ec43f59f3f31c9f3bdc1260e46a43fc7f906c1536a78"
    errors = []
    alerts = list(stream_snort_log(path, on_error=errors.append))
    assert not errors and len(alerts) == 6
    expected = [(1, 9100010, 3), (1, 9100011, 2), (1, 9100012, 2),
                (1, 9100013, 2), (1, 9100012, 2), (1, 9100010, 3)]
    for alert, identity, original in zip(alerts, expected, raw.splitlines(keepends=True)):
        assert (alert.gid, alert.sid, alert.rev) == identity
        assert alert.raw_data["rule"] == ":".join(str(value) for value in identity)
        assert alert.raw_evidence.original.encode() == original
        assert alert.data_provenance is DataProvenance.UNKNOWN
    assert path.read_bytes() == raw
