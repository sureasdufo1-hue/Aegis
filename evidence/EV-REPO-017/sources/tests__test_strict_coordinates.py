"""Source-coordinate contracts; local parsing is not live IDS/SIEM acceptance.

Constructed temporary records are SYNTHETIC. Historical EV-E2E-005 is a preserved
actual Lab capture event. EV-SNORT-006 is original native Snort output over a frozen
SYNTHETIC PCAP. Reading either here does not run an engine or attest event origin.
"""

import copy
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from analyzer.models import DataProvenance
from analyzer.parsers.eve_parser import parse_eve_record, stream_eve_log
from analyzer.parsers.snort_parser import parse_snort_record, stream_snort_log

REPO = Path(__file__).resolve().parents[1]
PARSERS = (("eve", parse_eve_record, stream_eve_log),
           ("snort", parse_snort_record, stream_snort_log))


def record(kind, **changes):
    value = {"timestamp": "2026-11-24T23:20:13.448538+0000",
             "data_provenance": "SYNTHETIC", "proto": "TCP"}
    if kind == "eve":
        value.update(event_type="alert", src_ip="10.77.20.20", dest_ip="10.77.30.20",
                     alert={"signature_id": 9010001, "signature": "Synthetic coordinates",
                            "severity": 2})
    else:
        value.update(src_addr="10.77.20.20", dst_addr="10.77.30.20", sid=9110001,
                     msg="Synthetic coordinates")
    value.update(changes)
    return value


def raw_line(value, ending=b"\n"):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + ending


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
def test_missing_source_timestamp_never_creates_an_event(kind, parse, _stream):
    source = record(kind)
    del source["timestamp"]
    with pytest.raises(ValueError):
        parse(source)


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
@pytest.mark.parametrize("timestamp", [
    None, True, 1600000080, 1600000080.03, "", "2026-11-24",
    "2026-11-24T23:20:13", "2026-13-24T23:20:13Z",
    "2026-11-24T23:20:60Z", "DO_NOT_ECHO_PRIVATE_INPUT",
    "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59",
])
def test_invalid_or_naive_timestamp_is_rejected_without_echoing_input(kind, parse, _stream,
                                                                    timestamp):
    with pytest.raises(ValueError) as caught:
        parse(record(kind, timestamp=timestamp))
    assert "DO_NOT_ECHO_PRIVATE_INPUT" not in str(caught.value)


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
@pytest.mark.parametrize("timestamp", [
    "2026-11-24T23:20:13.1234567Z", "2026-11-24T23:20:13.1234560Z",
    "2026-11-24T23:20:13+00:00:30", "2026-11-24T23:20:13-00:00",
    "2026-11-24T23:20:13-0000",
])
def test_precision_loss_and_unknown_or_seconds_offset_are_not_silently_normalized(kind, parse,
                                                                                _stream, timestamp):
    with pytest.raises(ValueError):
        parse(record(kind, timestamp=timestamp))


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
@pytest.mark.parametrize("timestamp", [
    "2020-09-13T12:28:00.030000Z", "2020-09-13T21:28:00.030000+09:00",
    "2020-09-13T07:58:00.030000-0430", "2020-09-13T12:28:00.030000+0000",
])
def test_explicit_source_offset_normalizes_to_same_utc_without_rewriting_raw_dict(kind, parse,
                                                                                _stream, timestamp):
    source = record(kind, timestamp=timestamp)
    before = copy.deepcopy(source)
    alert = parse(source)
    assert alert.timestamp == datetime(2020, 9, 13, 12, 28, 0, 30000, tzinfo=UTC)
    assert alert.timestamp.tzinfo is UTC
    assert source == before and alert.raw_data == before
    assert alert.data_provenance is DataProvenance.SYNTHETIC
    assert alert.raw_evidence is None


@pytest.mark.parametrize("timestamp", ["09/13-12:28:00.030000", "09/13-21:28:00.030000",
                                       "09/14-00:28:00.030000"])
def test_native_snort_uses_epoch_and_fraction_not_yearless_local_calendar(timestamp):
    source = record("snort", timestamp=timestamp, seconds=1600000080)
    alert = parse_snort_record(source)
    assert alert.timestamp == datetime(2020, 9, 13, 12, 28, 0, 30000, tzinfo=UTC)
    assert alert.raw_data["timestamp"] == timestamp
    assert alert.raw_data["seconds"] == 1600000080
    assert alert.data_provenance is DataProvenance.SYNTHETIC


@pytest.mark.parametrize("timestamp,seconds,expected", [
    ("12/31-23:59:59.999999", 1609459199, datetime(2020, 12, 31, 23, 59, 59, 999999, UTC)),
    ("01/01-00:00:00.000001", 1609459200, datetime(2021, 1, 1, 0, 0, 0, 1, UTC)),
])
def test_native_snort_epoch_controls_year_across_boundary(timestamp, seconds, expected):
    assert parse_snort_record(record("snort", timestamp=timestamp, seconds=seconds)).timestamp == expected


@pytest.mark.parametrize("seconds", [None, True, False, "1600000080", 1600000080.0,
                                     1600000080.03, 10**40])
def test_native_snort_does_not_coerce_bad_packet_seconds(seconds):
    with pytest.raises(ValueError):
        parse_snort_record(record("snort", timestamp="09/13-12:28:00.030000", seconds=seconds))


def test_native_snort_missing_epoch_or_display_is_rejected_instead_of_guessing():
    for source in (record("snort", timestamp="09/13-12:28:00.030000"),
                   {key: value for key, value in record("snort", seconds=1600000080).items()
                    if key != "timestamp"}):
        with pytest.raises(ValueError):
            parse_snort_record(source)


@pytest.mark.parametrize("timestamp", ["13/13-12:28:00.030000", "02/30-12:28:00.030000",
                                       "09/13-24:28:00.030000", "09/13-12:60:00.030000",
                                       "09/13-12:28:60.030000", "09/13-12:28:00",
                                       "09/13-12:28:00.0300000"])
def test_native_snort_rejects_invalid_display_fields_or_unproven_fraction(timestamp):
    with pytest.raises(ValueError):
        parse_snort_record(record("snort", timestamp=timestamp, seconds=1600000080))


def test_snort_iso_offset_and_packet_epoch_must_describe_same_second():
    source = record("snort", timestamp="2020-09-13T21:28:00.030000+09:00", seconds=1600000080)
    assert parse_snort_record(source).timestamp == datetime(2020, 9, 13, 12, 28, 0, 30000, UTC)
    for invalid in (1600000081, True, "1600000080", 1600000080.0):
        with pytest.raises(ValueError):
            parse_snort_record({**source, "seconds": invalid})


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
def test_required_ip_fields_are_strict_and_reject_instead_of_fabricating_defaults(kind, parse, _stream):
    keys = ("src_ip", "dest_ip") if kind == "eve" else ("src_addr", "dst_addr")
    for key in keys:
        missing = record(kind)
        del missing[key]
        with pytest.raises(ValueError):
            parse(missing)
        for invalid in (None, True, 167772161, "", "999.77.20.20", "10.77.20.20/24",
                        "fe80::1%ens38", "DO_NOT_ECHO_PRIVATE_IP"):
            with pytest.raises(ValueError) as caught:
                parse(record(kind, **{key: invalid}))
            assert "DO_NOT_ECHO_PRIVATE_IP" not in str(caught.value)


@pytest.mark.parametrize("kind,parse,_stream", PARSERS)
def test_explicit_unspecified_ip_and_ipv6_are_observed_values_not_missing_defaults(kind, parse,
                                                                                _stream):
    source_keys = ("src_ip", "dest_ip") if kind == "eve" else ("src_addr", "dst_addr")
    for source_ip, destination_ip in (("0.0.0.0", "::"),
                                      ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::2")):
        source = record(kind, **dict(zip(source_keys, (source_ip, destination_ip))))
        alert = parse(source)
        assert (alert.src_ip, alert.dst_ip) == (source_ip, destination_ip)
        assert alert.raw_data == source


def test_eve_destination_alias_does_not_hide_explicit_invalid_or_conflicting_primary():
    for primary in (None, "", "999.77.30.20", "10.77.30.21"):
        with pytest.raises(ValueError):
            parse_eve_record(record("eve", dest_ip=primary, dst_ip="10.77.30.20"))
    for alias in (None, "", "999.77.30.20", "10.77.30.21"):
        with pytest.raises(ValueError):
            parse_eve_record(record("eve", dst_ip=alias))


def test_eve_destination_alias_accepts_missing_primary_and_semantically_same_ipv6():
    alias_only = record("eve", dst_ip="10.77.30.20")
    del alias_only["dest_ip"]
    assert parse_eve_record(alias_only).dst_ip == "10.77.30.20"
    expanded = "2001:0db8:0000:0000:0000:0000:0000:0002"
    source = record("eve", dest_ip=expanded, dst_ip="2001:db8::2")
    alert = parse_eve_record(source)
    assert alert.dst_ip == expanded and alert.raw_data == source


@pytest.mark.parametrize("kind,_parse,stream", PARSERS)
@pytest.mark.parametrize("bad_timestamp", ["DO_NOT_ECHO_PRIVATE_TIMESTAMP",
                                           "0001-01-01T00:00:00+23:59",
                                           "9999-12-31T23:59:59-23:59"])
def test_rejected_coordinate_records_retain_raw_reference_then_recover_next_valid_record(tmp_path,
                                                                                      kind, _parse, stream,
                                                                                      bad_timestamp):
    invalid_time = record(kind, timestamp=bad_timestamp)
    invalid_ip = record(kind)
    invalid_ip["src_ip" if kind == "eve" else "src_addr"] = "DO_NOT_ECHO_PRIVATE_IP"
    valid = record(kind)
    rejected = [raw_line(invalid_time, b"\r\n"), raw_line(invalid_ip)]
    if kind == "snort":
        rejected.append(raw_line(record(kind, timestamp="09/13-12:28:00.030000", seconds=10**40)))
    valid_raw = raw_line(valid)
    original = b"".join(rejected) + valid_raw
    path = tmp_path / "synthetic" / f"{kind}.ndjson"
    path.parent.mkdir()
    path.write_bytes(original)
    errors = []
    alerts = list(stream(path, on_error=errors.append))
    assert len(errors) == len(rejected) and len(alerts) == 1
    offset = 0
    for error, raw in zip(errors, rejected):
        assert error.reason == "NORMALIZATION_ValueError"
        assert (error.raw_bytes, error.byte_offset, error.byte_length, error.sha256) == (
            raw, offset, len(raw), hashlib.sha256(raw).hexdigest())
        offset += len(raw)
    alert = alerts[0]
    assert alert.data_provenance is DataProvenance.SYNTHETIC
    assert alert.raw_evidence.original.encode() == valid_raw
    assert alert.raw_evidence.byte_offset == offset
    assert alert.raw_evidence.sha256 == hashlib.sha256(valid_raw).hexdigest()
    assert "raw_evidence" not in alert.model_dump()
    assert "original" not in alert.model_dump_json()
    assert path.read_bytes() == original


@pytest.mark.parametrize("kind,_parse,stream", PARSERS)
def test_default_rejection_log_does_not_export_coordinate_contents(tmp_path, caplog, kind, _parse,
                                                                 stream):
    private_marker = "SYNTHETIC_COORDINATE_DO_NOT_LOG"
    path = tmp_path / f"{kind}.ndjson"
    path.write_bytes(raw_line(record(kind, timestamp=private_marker)))
    assert list(stream(path)) == []
    assert "NORMALIZATION_ValueError" in caplog.text
    assert private_marker not in caplog.text


def test_readonly_historical_live_eve_and_native_snort_over_synthetic_pcap_keep_source_time():
    eve_path = REPO / "evidence/EV-E2E-005/sql-eve.ndjson"
    snort_path = REPO / "evidence/EV-SNORT-006/snort-r-alert-json.txt"
    eve_raw, snort_raw = eve_path.read_bytes(), snort_path.read_bytes()
    assert hashlib.sha256(eve_raw).hexdigest() == "3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc"
    snort_manifest = json.loads((snort_path.parent / "artifact-manifest.json").read_bytes())
    commitment = next(row for row in snort_manifest["files"] if row["path"] == snort_path.relative_to(REPO).as_posix())
    assert len(snort_raw) == commitment["bytes"]
    assert hashlib.sha256(snort_raw).hexdigest() == commitment["sha256"]
    eve_errors, snort_errors = [], []
    eve_alerts = list(stream_eve_log(eve_path, on_error=eve_errors.append))
    snort_alerts = list(stream_snort_log(snort_path, on_error=snort_errors.append))
    assert not eve_errors and not snort_errors
    assert len(eve_alerts) == 1 and len(snort_alerts) == 6
    eve_alert, snort_alert = eve_alerts[0], snort_alerts[0]
    assert eve_alert.timestamp == datetime(2026, 11, 24, 23, 20, 13, 448538, UTC)
    assert snort_alert.timestamp == datetime(2020, 9, 13, 12, 28, 0, 30000, UTC)
    assert snort_alert.raw_data["timestamp"] == "09/13-12:28:00.030000"
    assert snort_alert.raw_data["seconds"] == 1600000080
    for alert in (eve_alert, snort_alert):
        assert alert.data_provenance is DataProvenance.UNKNOWN
        assert alert.raw_evidence.original.encode() in (eve_raw, *snort_raw.splitlines(keepends=True))
        assert alert.timestamp.tzinfo is UTC
    assert eve_path.read_bytes() == eve_raw and snort_path.read_bytes() == snort_raw
