"""Local raw-input contracts, not five-parser/storage or live-engine acceptance.

Constructed inputs and all temporary mutations are SYNTHETIC. Two sealed public
records are read-only RUNTIME capture artifacts processed locally; their guest
offsets/identities are not inferred from the local test filesystem.
"""

import hashlib
import json
import os
import stat
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from analyzer.detection.correlation_engine import Incident
from analyzer.evidence import RawEventEvidence, decode_json_object
from analyzer.models import DataProvenance
from analyzer.parsers import raw_json
from analyzer.parsers.eve_parser import parse_eve_record, stream_eve_log
from analyzer.parsers.raw_json import stream_raw_json
from analyzer.parsers.snort_parser import parse_snort_record, stream_snort_log


REPO = Path(__file__).resolve().parents[1]
PUBLIC = REPO / "evidence" / "EV-E2E-005"
EVE_SHA = "3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc"
MANAGER_SHA = "c929024e639cac8c2b1fdd67ba3c7b480a1ebbcbac40fae752c65c9654424bb3"
PARSERS = ((parse_eve_record, stream_eve_log), (parse_snort_record, stream_snort_log))


def record(kind="eve", **extra):
    common = {"timestamp": "2026-11-24T23:20:13.448538+0000", "proto": "TCP",
              "src_port": 45130, "dest_port": 80, "data_provenance": "SYNTHETIC"}
    if kind == "eve":
        common.update(event_type="alert", src_ip="10.77.20.20", dest_ip="10.77.30.20",
                      alert={"signature_id": 9010001, "rev": 3,
                             "signature": "Local fixture", "severity": 2})
    else:
        common.update(src_addr="10.77.20.20", dst_addr="10.77.30.20", dst_port=80,
                      sid=9110001, rev=1, msg="Local fixture")
    common.update(extra)
    return common


def line(value, ending=b"\n"):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + ending


def evidence(raw, **overrides):
    reference = {"source_path": "private-synthetic.json", "byte_offset": 17,
                 "source_device": 7, "source_inode": 9}
    reference.update(overrides)
    return RawEventEvidence.from_bytes(raw, **reference)


def assert_commitment(item, raw, offset):
    assert item.original.encode("utf-8") == raw
    assert item.sha256 == hashlib.sha256(raw).hexdigest()
    assert item.byte_length == len(raw)
    assert item.byte_offset == offset


def test_envelope_keeps_unicode_whitespace_line_endings_and_lexical_numbers():
    for raw in [b'{"value":1}\n', b' \t{"value":1}\r\n',
                ' {"value":"증적🙂", "large":9007199254740993, "n":1.2300e+02} \n'.encode(),
                b'{"value":1}']:
        item = evidence(raw)
        assert_commitment(item, raw, 17)
        assert item.export_evidence(include_original=True)["original"].encode() == raw
        assert "original" not in item.export_evidence()
        assert "original" not in item.model_dump()
        assert raw.decode() not in repr(item)


def test_model_revalidates_hash_length_and_strict_reference_types_without_raw_error_text():
    raw = b'{"private_marker":"DO_NOT_LOG_RAW_ORIGINAL"}\n'
    item = evidence(raw)
    fields = {**item.model_dump(), "original": item.original}
    mutations = [{"sha256": "0" * 64}, {"byte_length": len(raw) + 1},
                 {"sha256": "F" * 64}, {"original": item.original + " "},
                 {"byte_offset": True}, {"byte_offset": "17"}, {"byte_length": True},
                 {"source_device": True}, {"source_inode": 9.0}, {"source_path": 42},
                 {"source_device": None}, {"source_path": None}, {"byte_offset": -1}]
    for change in mutations:
        with pytest.raises(ValidationError) as caught:
            RawEventEvidence.model_validate({**fields, **change})
        assert "DO_NOT_LOG_RAW_ORIGINAL" not in str(caught.value)


def test_evidence_is_frozen_and_rejects_unrecognized_envelope_fields():
    item = evidence(b'{"v":1}\n')
    with pytest.raises(ValidationError):
        item.original = '{"v":2}\n'
    with pytest.raises(ValidationError):
        RawEventEvidence.model_validate({**item.model_dump(), "original": item.original,
                                         "runtime_attested": True})


def test_dict_only_parsers_do_not_invent_original_and_copy_nested_input():
    for kind, (parse, _) in zip(("eve", "snort"), PARSERS):
        source = record(kind, private_nested={"items": ["before"]})
        alert = parse(source, source_path="/var/log/suricata/eve.json")
        assert alert.raw_evidence is None
        assert alert.data_provenance is DataProvenance.SYNTHETIC
        source["private_nested"]["items"][0] = "after"
        assert alert.raw_data["private_nested"]["items"] == ["before"]
        unknown = source.copy()
        unknown.pop("data_provenance")
        assert parse(unknown, source_path="/var/log/suricata/eve.json").data_provenance is DataProvenance.UNKNOWN


def test_typed_parser_binding_rejects_changed_record_source_and_bool_integer_alias():
    for kind, (parse, _) in zip(("eve", "snort"), PARSERS):
        source = record(kind, nested={"number": 1, "values": [1, 2]})
        item = evidence(line(source))
        alert = parse(source, raw_evidence=item)
        assert alert.raw_evidence is item
        assert alert.source_path == item.source_path
        for changed in [{**source, "src_port": 1}, {**source, "nested": {"number": True, "values": [1, 2]}},
                        {**source, "nested": {"number": 1, "values": [2, 1]}}]:
            with pytest.raises(ValueError, match="ORIGINAL_AND_PARSED_RECORD_DIFFER"):
                parse(changed, raw_evidence=item)
        with pytest.raises(ValueError, match="SOURCE_PATH_AND_EVIDENCE_DIFFER"):
            parse(source, source_path="different.json", raw_evidence=item)


def test_mutating_normalized_raw_data_cannot_change_bound_original():
    source = record(nested={"items": [1, 2]})
    raw = line(source)
    alert = parse_eve_record(source, raw_evidence=evidence(raw))
    source["nested"]["items"].append(3)
    alert.raw_data["nested"]["items"].clear()
    assert_commitment(alert.raw_evidence, raw, 17)
    with pytest.raises(ValueError, match="ORIGINAL_AND_PARSED_RECORD_DIFFER"):
        alert.raw_evidence.assert_record(alert.raw_data)


def test_default_alert_and_incident_serialization_and_repr_do_not_expand_raw_envelope():
    raw = b'  ' + line(record()) + b' \t'
    alert = parse_eve_record(decode_json_object(raw), raw_evidence=evidence(raw))
    incident = Incident(incident_id="SYNTHETIC-local", src_ip=alert.src_ip,
                        target_ips=[alert.dst_ip], attack_stages=[], alerts=[alert],
                        start_time=alert.timestamp, last_seen=alert.timestamp,
                        highest_severity=alert.severity, verdict="BENIGN")
    for view in [alert.model_dump(), json.loads(alert.model_dump_json()),
                 incident.model_dump()["alerts"][0], json.loads(incident.model_dump_json())["alerts"][0]]:
        assert "raw_evidence" not in view
        assert "original" not in view
        assert "raw_data" in view  # Existing normalized/raw dict API is not removed by this change.
    assert "raw_evidence=" not in repr(alert)
    assert raw.decode() not in repr(incident)
    assert alert.raw_evidence.export_evidence(include_original=True)["original"].encode() == raw


def test_both_stream_parsers_keep_record_bytes_offsets_and_large_integer(tmp_path):
    for kind, (_, stream) in zip(("eve", "snort"), PARSERS):
        first = b' \t' + line(record(kind, unicode_value="증적🙂", flow_id=2**63 + 1), b"\r\n")
        second = line(record(kind, flow_id=2**63 + 3))
        path = tmp_path / f"synthetic-{kind}.json"
        path.write_bytes(first + second)
        alerts = list(stream(path))
        assert len(alerts) == 2
        for alert, raw, offset in zip(alerts, (first, second), (0, len(first))):
            assert_commitment(alert.raw_evidence, raw, offset)
            assert alert.raw_evidence.source_path == str(path)
            assert (alert.raw_evidence.source_device, alert.raw_evidence.source_inode) == (path.stat().st_dev, path.stat().st_ino)
            assert alert.data_provenance is DataProvenance.SYNTHETIC
        assert alerts[0].raw_data["flow_id"] == 2**63 + 1


def test_blank_and_empty_files_and_complete_unterminated_final_json(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"")
    assert list(stream_raw_json(path)) == []
    prefix = b"\n \t\r\n"
    final = b'{"value":"finite-file-final-record"}'
    path.write_bytes(prefix + final)
    errors = []
    records = list(stream_raw_json(path, on_error=errors.append))
    assert len(records) == 1 and errors == []
    assert_commitment(records[0].evidence, final, len(prefix))


def test_invalid_utf8_is_not_repaired_and_private_callback_retains_exact_input(tmp_path):
    bad = b'{"private":"DO_NOT_LOG_INVALID_\xff"}\n'
    good = b'{"ok":1}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(bad + good)
    errors = []
    records = list(stream_raw_json(path, on_error=errors.append))
    assert [r.data for r in records] == [{"ok": 1}]
    assert len(errors) == 1 and errors[0].reason == "INVALID_UTF8"
    assert errors[0].raw_bytes == bad
    assert errors[0].sha256 == hashlib.sha256(bad).hexdigest()
    assert (errors[0].byte_offset, errors[0].byte_length) == (0, len(bad))
    assert "DO_NOT_LOG_INVALID" not in repr(errors[0])
    assert_commitment(records[0].evidence, good, len(bad))


def test_duplicate_nested_keys_nonfinite_and_nonobject_json_are_rejected(tmp_path):
    rejected = [b'{"a":1,"a":2}\n', b'{"n":{"a":1,"a":2}}\n',
                b'{"n":NaN}\n', b'{"n":Infinity}\n', b'{"n":-Infinity}\n',
                b'{"n":1e999}\n', b'[]\n', b'null\n', b'{"broken":}\n']
    good = b'{"ok":9007199254740993}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"".join(rejected) + good)
    errors = []
    records = list(stream_raw_json(path, on_error=errors.append))
    assert [r.data for r in records] == [{"ok": 9007199254740993}]
    assert len(errors) == len(rejected)
    offset = 0
    for error, raw in zip(errors, rejected):
        assert error.reason == "INVALID_JSON_OBJECT"
        assert (error.byte_offset, error.byte_length, error.sha256) == (offset, len(raw), hashlib.sha256(raw).hexdigest())
        assert error.raw_bytes == raw
        offset += len(raw)


def test_incomplete_final_json_rejects_full_bytes_without_partial_alert(tmp_path):
    raw = b'{"event_type":"alert","private":"UNFINISHED'
    path = tmp_path / "synthetic.json"
    path.write_bytes(raw)
    errors = []
    assert list(stream_eve_log(path, on_error=errors.append)) == []
    assert len(errors) == 1
    assert errors[0].raw_bytes == raw
    assert errors[0].sha256 == hashlib.sha256(raw).hexdigest()


def test_normalization_rejection_preserves_input_and_recovers_next_record(tmp_path):
    for kind, (_, stream) in zip(("eve", "snort"), PARSERS):
        bad = line(record(kind, src_port={"private": "DO_NOT_LOG_NORMALIZATION"}))
        good = line(record(kind))
        path = tmp_path / f"synthetic-{kind}.json"
        path.write_bytes(bad + good)
        errors = []
        alerts = list(stream(path, on_error=errors.append))
        assert len(alerts) == 1 and len(errors) == 1
        assert errors[0].reason.startswith("NORMALIZATION_")
        assert errors[0].raw_bytes == bad
        assert "DO_NOT_LOG_NORMALIZATION" not in repr(errors[0])
        assert_commitment(alerts[0].raw_evidence, good, len(bad))


def test_default_error_logging_is_metadata_only(tmp_path, caplog):
    raw = b'{"secret":"DO_NOT_LOG_CONTENT_\xff"}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(raw)
    with caplog.at_level("WARNING", logger="analyzer.parsers.raw_json"):
        assert list(stream_raw_json(path)) == []
    assert "INVALID_UTF8" in caplog.text
    assert hashlib.sha256(raw).hexdigest() in caplog.text
    assert "DO_NOT_LOG_CONTENT" not in caplog.text


def test_oversized_record_drains_to_next_line_and_commits_full_rejected_hash(tmp_path):
    oversized = b'{"private":"' + b"x" * 131100 + b'"}\n'
    good = b'{"ok":1}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(oversized + good)
    errors = []
    records = list(stream_raw_json(path, on_error=errors.append, max_record_bytes=64))
    assert len(records) == 1 and len(errors) == 1
    assert errors[0].reason == "RECORD_BYTE_LIMIT_EXCEEDED"
    assert errors[0].raw_bytes is None
    assert errors[0].byte_length == len(oversized)
    assert errors[0].sha256 == hashlib.sha256(oversized).hexdigest()
    assert_commitment(records[0].evidence, good, len(oversized))


def test_record_limit_is_positive_strict_integer(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"{}\n")
    for invalid in (True, False, 0, -1, "64", 64.0):
        with pytest.raises(ValueError, match="POSITIVE_RECORD_BYTE_LIMIT_REQUIRED"):
            list(stream_raw_json(path, max_record_bytes=invalid))


def test_appends_are_left_for_later_snapshot_without_extending_existing_reader(tmp_path):
    first, second, appended = b'{"n":1}\n', b'{"n":2}\n', b'{"n":3}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(first + second)
    errors = []
    reader = stream_raw_json(path, on_error=errors.append)
    assert next(reader).data == {"n": 1}
    with path.open("ab") as output:
        output.write(appended)
    assert [r.data for r in reader] == [{"n": 2}]
    assert errors == []
    assert [r.data for r in stream_raw_json(path)] == [{"n": 1}, {"n": 2}, {"n": 3}]


def test_changed_observed_inode_stops_existing_reader_before_next_record(tmp_path, monkeypatch):
    """SYNTHETIC FD observation, portable even where open-file replacement is denied."""
    path = tmp_path / "synthetic.json"
    path.write_bytes(b'{"n":1}\n{"n":2}\n')
    errors = []
    reader = stream_raw_json(path, on_error=errors.append)
    first = next(reader)
    real_fstat = os.fstat

    def changed(fd):
        value = real_fstat(fd)
        return SimpleNamespace(st_mode=value.st_mode, st_dev=value.st_dev,
                               st_ino=value.st_ino + 1, st_size=value.st_size)

    monkeypatch.setattr(raw_json.os, "fstat", changed)
    assert list(reader) == []
    assert len(errors) == 1 and errors[0].reason == "SOURCE_REPLACED_OR_TRUNCATED"
    assert errors[0].byte_offset == first.evidence.byte_length
    assert errors[0].raw_bytes is None


def test_regular_to_fifo_observation_uses_nonblocking_open_and_rejects_before_read(tmp_path, monkeypatch):
    """SYNTHETIC FD type/flag boundary; never create or open an actual FIFO."""
    path = tmp_path / "synthetic.json"
    raw = b'{"untouched":1}\n'
    path.write_bytes(raw)
    real_open = os.open
    nonblock = getattr(os, "O_NONBLOCK", 1 << 28)
    opened = []
    monkeypatch.setattr(raw_json.os, "O_NONBLOCK", nonblock, raising=False)

    def open_regular_as_observed_fifo(name, flags):
        opened.append(flags)
        # The synthetic flag need not exist in the Windows CRT.
        return real_open(name, flags & ~nonblock)

    monkeypatch.setattr(raw_json.os, "open", open_regular_as_observed_fifo)
    monkeypatch.setattr(raw_json.os, "fstat", lambda _: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600))
    with pytest.raises(ValueError, match="REGULAR_JSON_SOURCE_REQUIRED"):
        list(stream_raw_json(path))
    assert len(opened) == 1 and opened[0] & nonblock
    assert path.read_bytes() == raw


def test_same_inode_symlink_observation_is_not_followed_or_accepted(tmp_path, monkeypatch):
    """SYNTHETIC lstat replacement; no symlink privilege or actual link is needed."""
    path = tmp_path / "synthetic.json"
    path.write_bytes(b'{"n":1}\n{"n":2}\n')
    errors = []
    reader = stream_raw_json(path, on_error=errors.append)
    observed = next(reader)
    original_lstat = Path.lstat

    def named_symlink(value, *args, **kwargs):
        metadata = original_lstat(value, *args, **kwargs)
        if value == path:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777,
                                   st_dev=metadata.st_dev, st_ino=metadata.st_ino)
        return metadata

    monkeypatch.setattr(Path, "lstat", named_symlink)
    assert list(reader) == []
    assert len(errors) == 1 and errors[0].reason == "SOURCE_REPLACED_OR_TRUNCATED"
    assert errors[0].byte_offset == observed.evidence.byte_length


def test_actual_same_inode_truncation_stops_reader_and_preserves_prior_envelope(tmp_path):
    first = b'{"n":1}\n'
    path = tmp_path / "synthetic.json"
    path.write_bytes(first + b'{"n":2}\n')
    errors = []
    reader = stream_raw_json(path, on_error=errors.append)
    observed = next(reader)
    path.write_bytes(b"")
    assert list(reader) == []
    assert len(errors) == 1 and errors[0].reason == "SOURCE_REPLACED_OR_TRUNCATED"
    assert_commitment(observed.evidence, first, 0)


def test_error_callback_failure_is_not_silently_reported_as_success(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b'{"bad":NaN}\n{"ok":1}\n')

    def failed_private_sink(_):
        raise RuntimeError("PRIVATE_SINK_UNAVAILABLE")

    with pytest.raises(RuntimeError, match="PRIVATE_SINK_UNAVAILABLE"):
        list(stream_raw_json(path, on_error=failed_private_sink))


def test_readonly_actual_eve_and_manager_remain_distinct_exact_originals():
    """Read preserved actual artifacts, not new engine/collector/store execution."""
    eve_path, manager_path = PUBLIC / "sql-eve.ndjson", PUBLIC / "sql-manager.ndjson"
    eve, manager = eve_path.read_bytes(), manager_path.read_bytes()
    assert (len(eve), hashlib.sha256(eve).hexdigest()) == (1301, EVE_SHA)
    assert (len(manager), hashlib.sha256(manager).hexdigest()) == (3435, MANAGER_SHA)
    assert eve.endswith(b"\n") and manager.endswith(b"\n")
    alert = next(stream_eve_log(eve_path))
    manager_record = next(stream_raw_json(manager_path))
    assert_commitment(alert.raw_evidence, eve, 0)
    assert_commitment(manager_record.evidence, manager, 0)
    assert alert.data_provenance is DataProvenance.UNKNOWN  # Reader hash is not runtime attestation.
    manager_log = manager_record.data["full_log"].encode()
    assert len(manager_log) == 1304 and manager_log != eve[:-1]
    assert json.loads(manager_log, parse_float=Decimal) == json.loads(eve, parse_float=Decimal)
    assert b'"flow_id":1632104176930560' in eve
    assert b'"flow_id":1.63210417693056e+15' in manager_log
    assert eve_path.read_bytes() == eve and manager_path.read_bytes() == manager


def test_mutated_actual_fixture_is_only_synthetic_and_does_not_rewrite_sealed_source(tmp_path):
    original_path = PUBLIC / "sql-eve.ndjson"
    original = original_path.read_bytes()
    changed = json.loads(original)
    changed.update(data_provenance="RUNTIME", synthetic=True)
    path = tmp_path / "synthetic" / "copied-eve.json"
    path.parent.mkdir()
    raw = line(changed)
    path.write_bytes(raw)
    alert = next(stream_eve_log(path))
    assert alert.data_provenance is DataProvenance.SYNTHETIC
    assert_commitment(alert.raw_evidence, raw, 0)
    assert alert.raw_evidence.sha256 != EVE_SHA
    assert original_path.read_bytes() == original
    assert hashlib.sha256(original).hexdigest() == EVE_SHA


def test_copy_validation_and_explicit_export_reject_bypassed_byte_commitments():
    """Exercise public boundaries, not protection against arbitrary Python code."""
    raw = line(record())
    item = evidence(raw)
    for copied in (item.model_copy(), item.model_copy(deep=True)):
        assert copied is not item
        assert_commitment(copied, raw, 17)
        assert copied.original == item.original
        copied.assert_record(decode_json_object(raw))
    for update in ({"sha256": "0" * 64}, {"original": item.original + " "},
                   {"byte_offset": True}):
        with pytest.raises(ValidationError):
            item.model_copy(update=update)
    validated_values = {**item.model_dump(), "original": item.original}
    # model_construct is deliberately trusted/unvalidated in Pydantic. The
    # evidence-consuming boundaries must still refuse these forged commitments.
    for update in ({"sha256": "0" * 64}, {"original": item.original + " "},
                   {"byte_length": len(raw) + 1}):
        forged = RawEventEvidence.model_construct(**{**validated_values, **update})
        for include_original in (False, True):
            with pytest.raises(ValueError, match="ORIGINAL_BYTE_COMMITMENT_DIFFERS"):
                forged.export_evidence(include_original=include_original)
        with pytest.raises(ValueError, match="ORIGINAL_BYTE_COMMITMENT_DIFFERS"):
            forged.assert_record(decode_json_object(raw))
