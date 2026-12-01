"""Deferred offline integration contracts; fake objects are not runtime proof."""
from types import SimpleNamespace

import pytest

from analyzer import main
from analyzer.ingestion import ArchivedIngestionError


def forbid_legacy_reader(*_args, **_kwargs):
    raise AssertionError("Opt-in retention must not read a second unbound input")


def test_opt_in_batch_analyzes_the_retained_objects_and_returns_the_commitment(monkeypatch, tmp_path):
    eve, snort = tmp_path / "eve.json", tmp_path / "snort.json"
    # No input reads: the fake ingester represents the boundary under test.
    alert = SimpleNamespace(timestamp=1, src_ip="10.77.20.20", data_provenance="UNKNOWN")
    batch = SimpleNamespace(alerts=(alert,), seal="SYNTHETIC-COMMITMENT")
    archive, captured, processed, displayed = object(), [], [], []

    def ingest(sources, *, archive):
        captured.append((sources, archive))
        return batch

    monkeypatch.setattr(main, "ingest_archived_batch", ingest)
    monkeypatch.setattr(main, "stream_eve_log", forbid_legacy_reader)
    monkeypatch.setattr(main, "stream_snort_log", forbid_legacy_reader)
    monkeypatch.setattr(main, "CorrelationEngine", lambda **_kw: SimpleNamespace(
        process_alert=lambda value: processed.append(value)))
    monkeypatch.setattr(main.ThreatIntelEngine, "check_ip", lambda _ip: None)
    monkeypatch.setattr(main, "print_alert_rich", displayed.append)

    assert main.run_batch_analysis(eve, snort, archive=archive) is batch
    sources, used_archive = captured[0]
    assert used_archive is archive
    assert [(s.path, s.source_type) for s in sources] == [
        (eve, "suricata_eve"), (snort, "snort_alert")]
    assert processed == displayed == [alert]


def test_archive_failure_aborts_before_any_alert_analysis(monkeypatch, tmp_path):
    expected = ArchivedIngestionError("SOURCE_RECORD_REJECTED")
    processed = []

    def reject(sources, *, archive):
        # Missing inputs are passed to the strict adapter instead of discarded.
        assert len(sources) == 1
        assert sources[0].path == tmp_path / "missing.json"
        raise expected

    monkeypatch.setattr(main, "ingest_archived_batch", reject)
    monkeypatch.setattr(main, "print_alert_rich", processed.append)
    monkeypatch.setattr(main, "stream_eve_log", forbid_legacy_reader)
    monkeypatch.setattr(main, "stream_snort_log", forbid_legacy_reader)
    with pytest.raises(ArchivedIngestionError) as caught:
        main.run_batch_analysis(tmp_path / "missing.json", None, archive=object())
    assert caught.value is expected
    assert processed == []
