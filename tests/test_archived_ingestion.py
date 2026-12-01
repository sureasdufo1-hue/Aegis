"""SYNTHETIC offline adapter contracts; not runtime/NTFS/ECS acceptance.

Temporary test archives use fake policy/permission guards. This file does not
claim those callbacks enforce a real deployment's classification or Windows ACLs.
"""
import hashlib
import json
import traceback
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzer import ingestion
from analyzer.ingestion import ArchivedIngestionError, IngestionSource, ingest_archived_batch
from analyzer.models import DataProvenance, EngineType
from analyzer.parsers.eve_parser import stream_eve_log
from analyzer.raw_archive import ArchivePolicy, RawArchive


def record(kind="eve", **changes):
    value = {"timestamp": "2026-11-24T23:20:13.448538+0000", "proto": "TCP",
             "data_provenance": "SYNTHETIC"}
    if kind == "eve":
        value.update(event_type="alert", src_ip="10.77.20.20", dest_ip="10.77.30.20",
                     alert={"signature_id": 9010001, "signature": "Synthetic SQL marker", "severity": 2})
    else:
        value.update(src_addr="10.77.20.20", dst_addr="10.77.30.20",
                     rule="1:9100010:5", msg="Synthetic SQL marker")
    value.update(changes)
    return value


def line(value, ending=b"\n"):
    return b" " + json.dumps(value, ensure_ascii=False).encode() + b" " + ending


@pytest.fixture
def archive(tmp_path):
    root = tmp_path / "synthetic-private"
    root.mkdir(mode=0o700)
    return RawArchive.create(
        root, "synthetic-ingestion",
        policy=ArchivePolicy("INTERNAL", "SYNTHETIC-TEST-ONLY", True, True),
        policy_guard=lambda *_: True, permission_guard=lambda *_: True,
    )


def source(tmp_path, raw, kind="eve"):
    path = tmp_path / ("eve.json" if kind == "eve" else "snort.json")
    path.write_bytes(raw)
    return IngestionSource(path, "suricata_eve" if kind == "eve" else "snort_alert")


def test_mixed_sources_retain_exact_framing_and_safe_receipt(tmp_path, archive):
    first = line(record(text="PRIVATE_ORIGINAL_증적🙂"), b"\r\n")
    second = line(record("snort"), b"")
    sources = [source(tmp_path, first), source(tmp_path, second, "snort")]
    batch = ingest_archived_batch(sources, archive=archive)
    assert [a.engine for a in batch.alerts] == [EngineType.SURICATA, EngineType.SNORT]
    assert all(a.data_provenance == DataProvenance.SYNTHETIC for a in batch.alerts)
    for original, selected, binding, alert in zip((first, second), sources, batch.bindings, batch.alerts):
        assert binding.alert_id == alert.id
        assert binding.raw_event_ref == "sha256:" + hashlib.sha256(original).hexdigest()
        assert alert.source_path == str(selected.path)
        assert archive.resolve(binding.raw_event_ref, binding.observation_id,
                               expected_seal=batch.seal) == original
    receipt = batch.metadata_receipt()
    assert receipt["alert_count"] == 2
    assert receipt["archive_seal"]["manifest_sha256"] == batch.seal.manifest_sha256
    assert "PRIVATE_ORIGINAL" not in json.dumps(receipt)
    assert "raw_data" not in json.dumps(receipt)
    assert "source_path" not in json.dumps(receipt)
    assert "PRIVATE_ORIGINAL" not in repr(batch)


def test_duplicate_content_keeps_distinct_observations(tmp_path, archive):
    raw = line(record())
    batch = ingest_archived_batch([source(tmp_path, raw + raw)], archive=archive)
    a, b = batch.bindings
    assert a.raw_event_ref == b.raw_event_ref
    assert a.observation_id != b.observation_id
    assert a.alert_id != b.alert_id
    manifest = json.loads((archive.run / "manifest.json").read_bytes())
    assert len(manifest["records"][a.raw_event_ref]) == 2


def test_unmarked_input_stays_unknown(tmp_path, archive):
    value = record()
    del value["data_provenance"]
    batch = ingest_archived_batch([source(tmp_path, line(value))], archive=archive)
    assert batch.alerts[0].data_provenance == DataProvenance.UNKNOWN
    assert batch.bindings[0].data_provenance == DataProvenance.UNKNOWN


@pytest.mark.parametrize("bad", [b'{"secret":"DO_NOT_ECHO"\n',
                                 line(record(timestamp="DO_NOT_ECHO"))])
def test_bad_tail_aborts_and_preserves_unsealed_partial(tmp_path, archive, bad):
    selected = source(tmp_path, line(record()) + bad)
    with pytest.raises(ArchivedIngestionError, match="SOURCE_RECORD_REJECTED") as caught:
        ingest_archived_batch([selected], archive=archive)
    assert "DO_NOT_ECHO" not in str(caught.value)
    assert (archive.records / "r-000001.raw").read_bytes() == line(record())
    assert not (archive.run / "manifest.json").exists()
    assert not (archive.run / "seal.json").exists()
    with pytest.raises(ArchivedIngestionError, match="FRESH_EMPTY_ARCHIVE_REQUIRED"):
        ingest_archived_batch([selected], archive=archive)


@pytest.mark.parametrize("limit", ["records", "bytes"])
def test_batch_budget_preserves_only_first_record_without_sealing(tmp_path, archive, limit):
    raw = line(record())
    options = {"max_records": 1} if limit == "records" else {"max_total_bytes": len(raw)}
    with pytest.raises(ArchivedIngestionError, match="BATCH_RECORD_BUDGET"):
        ingest_archived_batch([source(tmp_path, raw + raw)], archive=archive, **options)
    assert [p.name for p in archive.records.iterdir()] == ["r-000001.raw"]
    assert not (archive.run / "seal.json").exists()


@pytest.mark.parametrize("sources", [[], [IngestionSource("missing-input.json", "suricata_eve")],
                                     [IngestionSource("anything.json", "unapproved_type")]])
def test_missing_empty_or_unsupported_sources_refused_without_seal(archive, sources):
    with pytest.raises(ArchivedIngestionError):
        ingest_archived_batch(sources, archive=archive)
    assert not list(archive.records.iterdir())
    assert not (archive.run / "seal.json").exists()


def test_empty_and_filtered_inputs_cannot_claim_retained_alerts(tmp_path, archive):
    with pytest.raises(ArchivedIngestionError, match="NONEMPTY_ALERT_BATCH_REQUIRED"):
        ingest_archived_batch([source(tmp_path, line({"event_type": "flow"}))], archive=archive)
    assert not list(archive.records.iterdir())
    assert not (archive.run / "seal.json").exists()


def test_source_generator_exhausted_before_one_finalize(tmp_path, archive, monkeypatch):
    selected = source(tmp_path, line(record()))
    order = []
    original = archive.finalize

    def finish():
        order.append("finalize")
        return original()

    def sources():
        yield selected
        order.append("source_exhausted")

    monkeypatch.setattr(archive, "finalize", finish)
    ingest_archived_batch(sources(), archive=archive)
    assert order == ["source_exhausted", "finalize"]


def test_interrupted_reader_does_not_seal_a_successful_prefix(tmp_path, archive, monkeypatch):
    selected = source(tmp_path, line(record()))
    first = next(stream_eve_log(selected.path))

    def reader(_path, *, on_error):
        yield first
        raise RuntimeError("PRIVATE_ITERATOR_FAILURE")

    monkeypatch.setattr(ingestion, "stream_eve_log", reader)
    with pytest.raises(ArchivedIngestionError) as caught:
        ingest_archived_batch([selected], archive=archive)
    assert "PRIVATE_ITERATOR_FAILURE" not in str(caught.value)
    assert (archive.records / "r-000001.raw").exists()
    assert not (archive.run / "seal.json").exists()


@pytest.mark.parametrize("mutation", ["id", "raw_data", "source_path", "engine", "evidence"])
def test_ambiguous_or_mismatched_bindings_cannot_seal(tmp_path, archive, monkeypatch, mutation):
    selected = source(tmp_path, line(record()) + line(record()))
    values = list(stream_eve_log(selected.path))
    if mutation == "id":
        values[1].id = values[0].id
    elif mutation == "raw_data":
        values[1].raw_data["src_ip"] = "10.77.20.21"
    elif mutation == "source_path":
        values[1].source_path = "different.json"
    elif mutation == "engine":
        values[1].engine = EngineType.SNORT
    else:
        values[1].raw_evidence = None

    def reader(_path, *, on_error):
        yield from values

    monkeypatch.setattr(ingestion, "stream_eve_log", reader)
    with pytest.raises(ArchivedIngestionError):
        ingest_archived_batch([selected], archive=archive)
    assert len(list(archive.records.iterdir())) == 1
    assert not (archive.run / "seal.json").exists()


def test_archive_policy_denial_is_not_bypassed_or_exposed(tmp_path, archive):
    def denied(*_):
        raise RuntimeError("DO_NOT_ECHO_PRIVATE_GUARD_CONTENT")

    archive.policy_guard = denied
    with pytest.raises(ArchivedIngestionError) as caught:
        ingest_archived_batch([source(tmp_path, line(record()))], archive=archive)
    assert "DO_NOT_ECHO" not in str(caught.value)
    assert not list(archive.records.iterdir())
    assert not (archive.run / "seal.json").exists()


def test_metadata_snapshot_cannot_be_changed_through_returned_receipt(tmp_path, archive):
    batch = ingest_archived_batch([source(tmp_path, line(record()))], archive=archive)
    receipt = batch.metadata_receipt()
    receipt["bindings"][0]["raw_event_ref"] = "changed"
    receipt["archive_seal"]["manifest_sha256"] = "changed"
    assert batch.metadata_receipt()["bindings"][0]["raw_event_ref"] == batch.bindings[0].raw_event_ref
    assert batch.metadata_receipt()["archive_seal"]["manifest_sha256"] == batch.seal.manifest_sha256


@pytest.mark.parametrize("path", [r"\\server\share\input.json", r"\\?\C:\input.json",
                                 r"\\.\C:\input.json", "//server/share/input.json",
                                 r"C:input.json", r"\input.json", r"C:\file.json:stream",
                                 r"folder\..\input.json"])
def test_windows_nonlocal_or_device_syntax_refused_before_path_io(monkeypatch, path):
    monkeypatch.setattr(ingestion, "os", SimpleNamespace(name="nt"))

    def unexpected_io(*_args, **_kwargs):
        raise AssertionError("PATH_IO_BEFORE_LEXICAL_REJECTION")

    monkeypatch.setattr(Path, "lstat", unexpected_io)
    with pytest.raises(ArchivedIngestionError, match="WINDOWS_"):
        ingestion._checked_path(path, "file")


def test_parent_segment_refused_before_path_inspection(monkeypatch):
    def unexpected_io(*_args, **_kwargs):
        raise AssertionError("PATH_IO_BEFORE_PARENT_REJECTION")

    monkeypatch.setattr(Path, "lstat", unexpected_io)
    with pytest.raises(ArchivedIngestionError, match="PARENT_PATH_SEGMENT_REFUSED"):
        ingestion._checked_path(Path("folder") / ".." / "input.json", "file")


def test_windows_relative_local_spelling_is_allowed(tmp_path, monkeypatch):
    (tmp_path / "eve.json").write_bytes(line(record()))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ingestion, "os", SimpleNamespace(name="nt"))
    assert ingestion._checked_path("eve.json", "file") == Path("eve.json")


@pytest.mark.parametrize("kind", ["leaf", "parent"])
def test_source_symlink_ancestry_refused_before_reader_or_archive_add(tmp_path, archive, monkeypatch, kind):
    real = tmp_path / "real"
    real.mkdir()
    target = real / "eve.json"
    target.write_bytes(line(record()))
    link = tmp_path / "linked"
    try:
        link.symlink_to(real if kind == "parent" else target, target_is_directory=kind == "parent")
    except OSError:
        pytest.skip("Symlink creation unavailable in this test environment")
    selected = link / "eve.json" if kind == "parent" else link

    def never_read(*_args, **_kwargs):
        raise AssertionError("READER_MUST_NOT_OPEN_LINKED_SOURCE")

    monkeypatch.setattr(ingestion, "stream_eve_log", never_read)
    with pytest.raises(ArchivedIngestionError, match="SYMLINK_OR_REPARSE_PATH_REFUSED"):
        ingest_archived_batch([IngestionSource(selected, "suricata_eve")], archive=archive)
    assert not list(archive.records.iterdir())


@pytest.mark.parametrize("attribute", ["run", "records"])
def test_archive_paths_checked_before_fresh_layout_enumeration(tmp_path, archive, monkeypatch, attribute):
    enumerated = []
    original_stat, original_iterdir = Path.lstat, Path.iterdir

    def inspected(path, *args, **kwargs):
        observed = original_stat(path, *args, **kwargs)
        if path == getattr(archive, attribute):
            return SimpleNamespace(st_mode=observed.st_mode, st_file_attributes=0x400)
        return observed

    def enumerating(path):
        enumerated.append(path)
        return original_iterdir(path)

    monkeypatch.setattr(Path, "lstat", inspected)
    monkeypatch.setattr(Path, "iterdir", enumerating)
    with pytest.raises(ArchivedIngestionError, match="SYMLINK_OR_REPARSE_PATH_REFUSED"):
        ingest_archived_batch([source(tmp_path, line(record()))], archive=archive)
    assert enumerated == []
    assert not list(original_iterdir(archive.records))


def test_source_reparse_parent_refused_before_leaf_lstat(tmp_path, archive, monkeypatch):
    folder = tmp_path / "inputs"
    folder.mkdir()
    target = folder / "eve.json"
    target.write_bytes(line(record()))
    checked = []
    original = Path.lstat

    def inspected(path, *args, **kwargs):
        checked.append(path)
        observed = original(path, *args, **kwargs)
        if path == folder:
            return SimpleNamespace(st_mode=observed.st_mode, st_file_attributes=0x400)
        return observed

    monkeypatch.setattr(Path, "lstat", inspected)
    with pytest.raises(ArchivedIngestionError, match="SYMLINK_OR_REPARSE_PATH_REFUSED"):
        ingest_archived_batch([IngestionSource(target, "suricata_eve")], archive=archive)
    assert folder in checked
    assert target not in checked


def test_normalization_private_input_is_absent_from_formatted_exception_chain(tmp_path, archive):
    selected = source(tmp_path, line(record(src_port="DO_NOT_ECHO_PRIVATE_INPUT")))
    with pytest.raises(ArchivedIngestionError, match="SOURCE_RECORD_REJECTED") as caught:
        ingest_archived_batch([selected], archive=archive)
    rendered = "".join(traceback.format_exception(caught.value))
    assert "DO_NOT_ECHO_PRIVATE_INPUT" not in rendered
    assert "ValidationError" not in rendered
    assert not (archive.run / "seal.json").exists()
