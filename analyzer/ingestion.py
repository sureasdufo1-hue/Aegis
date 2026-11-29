"""Explicit offline alert retention; not a live ECS writer or runtime gate.

The caller supplies a fresh, reviewed RawArchive with its real policy/permission
guards. No implicit archive, credential, network client or original export is
created. EVE/Snort readers retain their existing non-alert filtering semantics.
Windows UNC/device/drive-relative spellings and observed symlink/reparse ancestry
are refused before that path is enumerated/opened. This is not a race-free path
snapshot or proof that drive letters/mounts use local storage: the caller must
review actual volume mappings for both inputs and the private archive root.
Bounds below limit retained alerts/bytes, not CPU time or every scanned log byte.
On failure preserve the partial package and retry with a NEW archive; no seal or
successful receipt is returned. This adapter does not implement a durable DLQ.
"""
from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from itertools import islice
from pathlib import Path, PureWindowsPath
from typing import Any

from analyzer.models import DataProvenance, EngineType, NormalizedAlert
from analyzer.parsers.eve_parser import stream_eve_log
from analyzer.parsers.raw_json import RawJSONError
from analyzer.parsers.snort_parser import stream_snort_log
from analyzer.raw_archive import ArchiveSeal, RawArchive


class ArchivedIngestionError(ValueError):
    """Fixed, content-free failure codes. Partial output is never deleted."""


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise ArchivedIngestionError(code)


@dataclass(frozen=True)
class IngestionSource:
    path: Path | str
    source_type: str


@dataclass(frozen=True)
class ArchivedAlertBinding:
    alert_id: str
    engine: EngineType
    data_provenance: DataProvenance
    raw_event_ref: str
    observation_id: str


@dataclass(frozen=True)
class ArchivedBatch:
    # Analysis objects remain private; default receipts/repr never expand raw_data.
    alerts: tuple[NormalizedAlert, ...] = field(repr=False)
    bindings: tuple[ArchivedAlertBinding, ...]
    seal: ArchiveSeal

    def metadata_receipt(self) -> dict[str, Any]:
        """Caller-retained commitment; no raw content or automatic API exposure."""
        return {
            "scope": "OFFLINE_READER_ALERT_RETENTION_NOT_ECS_OR_RUNTIME_ACCEPTANCE",
            "alert_count": len(self.bindings),
            "bindings": [{
                "alert_id": row.alert_id,
                "engine": row.engine.value,
                "data_provenance": row.data_provenance.value,
                "raw_event_ref": row.raw_event_ref,
                "observation_id": row.observation_id,
            } for row in self.bindings],
            "archive_seal": asdict(self.seal),
        }


def _reject_record(_error: RawJSONError) -> None:
    # The error envelope may contain private bytes: never interpolate it.
    # Suppress the parser's active exception, which may expose Pydantic inputs.
    raise ArchivedIngestionError("SOURCE_RECORD_REJECTED") from None


def _checked_path(value: Path | str, kind: str) -> Path:
    """Lexical Windows checks, then top-down lstat before listing/opening a path."""
    _need(isinstance(value, (str, Path)), "EXPLICIT_INPUT_PATH_REQUIRED")
    if os.name == "nt":
        lexical = PureWindowsPath(value)
        _need((not lexical.drive and not lexical.root) or
              (re.fullmatch(r"[A-Za-z]:", lexical.drive) is not None and lexical.root == "\\"),
              "WINDOWS_LOCAL_PATH_SYNTAX_REQUIRED")
        components = lexical.parts[1:] if lexical.drive else lexical.parts
        _need(not any(":" in part for part in components),
              "WINDOWS_ALTERNATE_STREAM_PATH_REFUSED")
        _need(".." not in lexical.parts, "WINDOWS_PARENT_PATH_SEGMENT_REFUSED")
    path = Path(value)
    _need(".." not in path.parts, "PARENT_PATH_SEGMENT_REFUSED")
    absolute = path.absolute()  # No resolve(): inspect literal ancestors first.
    for current in (*reversed(absolute.parents), absolute):
        observed = current.lstat()
        _need(not stat.S_ISLNK(observed.st_mode) and
              not (getattr(observed, "st_file_attributes", 0) & 0x400),
              "SYMLINK_OR_REPARSE_PATH_REFUSED")
        expected = stat.S_ISREG if current == absolute and kind == "file" else stat.S_ISDIR
        _need(expected(observed.st_mode), "EXPECTED_REGULAR_PATH_REQUIRED")
    return path


def ingest_archived_batch(
    sources: Iterable[IngestionSource], *, archive: RawArchive,
    max_records: int = 128, max_total_bytes: int = 8 * 1024 * 1024,
) -> ArchivedBatch:
    """Consume all selected readers, retain alerts, then finalize exactly once.

    source_type is exactly suricata_eve or snort_alert. Supplied paths are local
    input choices, not upstream attestations. Duplicate content is retained as
    separate observations; duplicate alert IDs are rejected as ambiguous.
    A known non-alert record may be ignored by the existing parser. Malformed
    JSON/normalization errors abort instead of silently sealing a partial batch.
    An all-filtered/empty batch is rejected without creating a manifest/seal.

    Source objects, private archive creation and subsequent receipt persistence
    are caller responsibilities. This eager API exposes no partial iterator.
    """
    try:
        _need(isinstance(archive, RawArchive), "EXPLICIT_RAW_ARCHIVE_REQUIRED")
        _need(type(max_records) is int and 0 < max_records <= 4096 and
              type(max_total_bytes) is int and 0 < max_total_bytes <= 64 * 1024 * 1024 and
              max_records <= archive.limits["records"] and
              max_total_bytes <= archive.limits["total_bytes"], "BOUNDED_BATCH_LIMITS_REQUIRED")

        # Public package paths establish an empty layout; add/finalize still do
        # their own FD, policy and permission checks. Never adopt a partial run.
        _checked_path(archive.run, "directory")
        _checked_path(archive.records, "directory")
        children = list(islice(archive.run.iterdir(), 2))
        _need(children == [archive.records] and
              next(archive.records.iterdir(), None) is None,
              "FRESH_EMPTY_ARCHIVE_REQUIRED")

        selected = list(islice(iter(sources), 17))
        _need(0 < len(selected) <= 16, "BOUNDED_NONEMPTY_SOURCES_REQUIRED")
        readers = {
            "suricata_eve": (EngineType.SURICATA, stream_eve_log),
            "snort_alert": (EngineType.SNORT, stream_snort_log),
        }
        prepared = []
        for source in selected:
            _need(isinstance(source, IngestionSource) and
                  source.source_type in readers and
                  isinstance(source.path, (str, Path)), "SUPPORTED_LOCAL_SOURCE_REQUIRED")
            path = _checked_path(source.path, "file")
            prepared.append((source.source_type, path, *readers[source.source_type]))

        alerts, bindings, seen_ids = [], [], set()
        total = 0
        for source_type, path, engine, reader in prepared:
            _checked_path(path, "file")  # Fresh observation; not an atomic path lock.
            for alert in reader(path, on_error=_reject_record):
                _need(isinstance(alert, NormalizedAlert) and
                      isinstance(alert.engine, EngineType) and alert.engine == engine and
                      isinstance(alert.data_provenance, DataProvenance),
                      "SOURCE_ENGINE_BINDING_DIFFERS")
                _need(type(alert.id) is str and bool(alert.id) and alert.id not in seen_ids,
                      "UNIQUE_ALERT_ID_REQUIRED")
                evidence = alert.raw_evidence
                _need(evidence is not None and alert.source_path == evidence.source_path == str(path),
                      "EXACT_READER_EVIDENCE_REQUIRED")
                evidence.assert_record(alert.raw_data)
                _need(len(alerts) < max_records and total + evidence.byte_length <= max_total_bytes,
                      "BATCH_RECORD_BUDGET")
                retained = archive.add(evidence, source_type=source_type)
                _need(retained["raw_event_ref"] == "sha256:" + evidence.sha256 and
                      retained["observation_id"] == f"{archive.run_id}:{len(alerts) + 1:06d}",
                      "ARCHIVE_OBSERVATION_BINDING_DIFFERS")
                alerts.append(alert)
                bindings.append(ArchivedAlertBinding(alert.id, alert.engine, alert.data_provenance,
                                                     retained["raw_event_ref"], retained["observation_id"]))
                seen_ids.add(alert.id)
                total += evidence.byte_length

        _need(bool(alerts), "NONEMPTY_ALERT_BATCH_REQUIRED")
        seal = archive.finalize()
        return ArchivedBatch(tuple(alerts), tuple(bindings), seal)
    except ArchivedIngestionError:
        raise
    except Exception:  # noqa: BLE001 - Hide source/guard/OS error content.
        raise ArchivedIngestionError("ARCHIVED_INGESTION_FAILED") from None
