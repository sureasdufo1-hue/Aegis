"""Supplemental, read-only package evidence from an existing pinned assessment.

Nothing is appended to the original registry projection or its context hash.
These are producer-recorded facts, not a current inventory, a vulnerability
verdict, an exploit test, or a replacement for the producer's own assessment.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime
from pathlib import PurePosixPath

from dashboard.integrated_assets import (
    MAX_DATABASE_BYTES,
    MAX_ROWS,
    AssessmentSQLiteSource,
    IntegratedAssetError,
    _json,
    _need,
    _read,
    _synthetic,
    _text,
    _unknown,
)

TARGET_CVE = "CVE-2014-0160"
_ERROR = "ASSET_IMPACT_SOURCE_UNAVAILABLE"
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_TABLES = ("asset", "run", "run_target", "assessment", "finding", "observation", "import_file",
           "advisory_entry", "advisory_snapshot")


def _optional_text(value, maximum=256):
    if value is None:
        return None
    try:
        return _text(value, maximum)
    except IntegratedAssetError:
        return None


def _timestamp(value):
    text = _optional_text(value, 80)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text)
        return text if parsed.tzinfo is not None and parsed.utcoffset() is not None else None
    except ValueError:
        return None


def _identity(value):
    if type(value) is int and 0 <= value <= 2 ** 63 - 1:
        return str(value)
    return _optional_text(value, 160)


def _select(columns, names, prefix=""):
    # Names and prefixes come only from the fixed schema lists in this module.
    return ",".join(f'{prefix}"{name}" AS "{name}"' if name in columns else f'NULL AS "{name}"'
                    for name in names)


def _package(value):
    return {"binary_name": _optional_text(value.get("binary_name")),
            "binary_version": _optional_text(value.get("binary_version")),
            "source_name": _optional_text(value.get("source_name")),
            "source_version": _optional_text(value.get("source_version")),
            "architecture": _optional_text(value.get("architecture"), 80),
            "distribution": _optional_text(value.get("release"), 80)}


def _empty_advisory():
    return dict.fromkeys(("snapshot_id", "as_of", "source_url", "source_sha256", "release",
                          "source_package", "cve_id", "fixed_version", "tracker_status"))


def _advisory(db, schema, assessment, package):
    result = _empty_advisory()
    if assessment["entry_id"] is None or not {"advisory_entry", "advisory_snapshot"} <= schema.keys():
        return result
    entry_columns = schema["advisory_entry"]
    _need({"entry_id", "snapshot_id", "vulnerability_key"} <= entry_columns, _ERROR)
    names = ("entry_id", "snapshot_id", "vulnerability_key", "release", "source_name", "fixed_version", "rule_json")
    entries = db.execute("SELECT " + _select(entry_columns, names) +
                         " FROM advisory_entry WHERE entry_id=? LIMIT 2", (assessment["entry_id"],)).fetchall()
    _need(len(entries) == 1, _ERROR)
    entry = entries[0]
    _need(entry["vulnerability_key"] == TARGET_CVE and
          (assessment["snapshot_id"] is None or assessment["snapshot_id"] == entry["snapshot_id"]), _ERROR)
    for field, package_key in (("release", "distribution"), ("source_name", "source_name")):
        if package[package_key] is not None and entry[field] is not None:
            _need(entry[field] == package[package_key], _ERROR)
    snapshot_columns = schema["advisory_snapshot"]
    _need("snapshot_id" in snapshot_columns, _ERROR)
    names = ("snapshot_id", "as_of_utc", "source_ref", "sha256")
    snapshots = db.execute("SELECT " + _select(snapshot_columns, names) +
                          " FROM advisory_snapshot WHERE snapshot_id=? LIMIT 2", (entry["snapshot_id"],)).fetchall()
    _need(len(snapshots) == 1, _ERROR)
    snapshot = snapshots[0]
    rules = _json(entry["rule_json"].encode("utf-8")) if type(entry["rule_json"]) is str else {}
    sha = snapshot["sha256"]
    return {"snapshot_id": _identity(entry["snapshot_id"]), "as_of": _timestamp(snapshot["as_of_utc"]),
            "source_url": snapshot["source_ref"] if snapshot["source_ref"] ==
                "https://security-tracker.debian.org/tracker/data/json" else None,
            "source_sha256": sha if type(sha) is str and _SHA.fullmatch(sha) else None,
            "release": _optional_text(entry["release"], 80),
            "source_package": _optional_text(entry["source_name"]), "cve_id": TARGET_CVE,
            "fixed_version": _optional_text(entry["fixed_version"]),
            "tracker_status": _optional_text(rules.get("tracker_status"), 80)}


def _schema(db):
    definitions = {row[0]: row[1] for row in db.execute("SELECT name,sql FROM sqlite_master WHERE type='table'")}
    core = {"asset", "run", "run_target", "assessment", "finding", "observation", "import_file"}
    _need(core <= definitions.keys(), _ERROR)
    result = {}
    for table in _TABLES:
        if table in definitions:
            _need(type(definitions[table]) is str and "VIRTUAL" not in definitions[table].upper(), _ERROR)
            result[table] = {row[1] for row in db.execute("PRAGMA table_info(" + table + ")")}
    required = {"run": {"run_id"}, "run_target": {"run_id", "asset_id"},
        "finding": {"finding_id", "asset_id", "location_key", "vulnerability_key"},
        "assessment": {"finding_id", "run_id", "asset_id", "revision_no"},
        "observation": {"file_id", "run_id", "asset_id", "binding_state", "kind", "normalized_json"},
        "import_file": {"file_id", "input_kind"}}
    _need(all(columns <= result[table] for table, columns in required.items()), _ERROR)
    return result


def _query(db, schema, source):
    targets = db.execute("SELECT " + _select(schema["run_target"], ("run_target_id",)) +
        " FROM run_target WHERE run_id=? AND asset_id=? LIMIT 2", (source.run_id, source.source_asset_id)).fetchall()
    _need(len(targets) == 1, _ERROR)
    target_id = targets[0]["run_target_id"]
    run_rows = db.execute("SELECT " + _select(schema["run"], ("started_at_utc", "ended_at_utc")) +
                         " FROM run WHERE run_id=? LIMIT 2", (source.run_id,)).fetchall()
    _need(len(run_rows) == 1, _ERROR)
    names = ("assessment_id", "decision", "reason", "rule_version", "comparator_version", "decided_at_utc",
             "snapshot_id", "entry_id", "run_target_id")
    findings = db.execute("SELECT f.finding_id,f.location_key," + _select(schema["assessment"], names, "a.") +
        """ FROM assessment a JOIN finding f ON f.finding_id=a.finding_id AND f.asset_id=a.asset_id
        WHERE a.run_id=? AND a.asset_id=? AND f.vulnerability_key=? AND a.revision_no=(
        SELECT MAX(n.revision_no) FROM assessment n
        WHERE n.run_id=a.run_id AND n.asset_id=a.asset_id AND n.finding_id=a.finding_id)
        ORDER BY f.finding_id LIMIT ?""", (source.run_id, source.source_asset_id, TARGET_CVE, MAX_ROWS + 1)).fetchall()
    _need(len(findings) <= MAX_ROWS and len({row["finding_id"] for row in findings}) == len(findings), _ERROR)
    observations = db.execute("SELECT " + _select(schema["observation"], ("observation_id", "record_ref", "run_target_id",
        "observed_at_raw", "observed_at_utc", "kind", "normalized_json"), "o.") + "," +
        _select(schema["import_file"], ("input_kind", "imported_at_utc"), "i.") + "," +
        ('i.run_id AS import_run_id' if "run_id" in schema["import_file"] else 'NULL AS import_run_id') +
        """ FROM observation o JOIN import_file i ON i.file_id=o.file_id
        WHERE o.run_id=? AND o.asset_id=? AND o.binding_state='matched' LIMIT ?""",
        (source.run_id, source.source_asset_id, MAX_ROWS + 1)).fetchall()
    _need(len(observations) <= MAX_ROWS, _ERROR)
    parsed, marked_synthetic, marked_unknown = [], False, False
    for row in observations:
        _need(row["input_kind"] in {"debian_inventory", "nmap_xml", "greenbone_xml"}, _ERROR)
        _need(row["import_run_id"] is None or row["import_run_id"] == source.run_id, _ERROR)
        value = _json(row["normalized_json"].encode("utf-8"))
        marked_synthetic = marked_synthetic or _synthetic(value)
        marked_unknown = marked_unknown or _unknown(value)
        if target_id is not None and row["run_target_id"] is not None:
            _need(target_id == row["run_target_id"], _ERROR)
        if row["input_kind"] == "debian_inventory" and row["kind"] == "package":
            parsed.append((row, _package(value)))
    origin = "SYNTHETIC" if marked_synthetic or source.origin == "SYNTHETIC" else (
        "NOT_VERIFIED" if marked_unknown else source.origin)
    return findings, parsed, origin, target_id, run_rows[0]


def read_assessment_impact(source, cve_id):
    """Return exact source facts; missing optional facts remain null, never inferred."""
    _need(type(source) is AssessmentSQLiteSource and type(cve_id) is str and cve_id == TARGET_CVE, _ERROR)
    source.__post_init__()
    try:
        raw = _read(source.root, source.pin, maximum=MAX_DATABASE_BYTES)
        _need(raw.startswith(b"SQLite format 3\0"), _ERROR)
        path = source.root.joinpath(*source.pin.relative_path.split("/"))
        _need(not path.with_name(PurePosixPath(source.pin.relative_path).name + "-wal").exists(), _ERROR)
    except (OSError, ValueError, TypeError, AttributeError):
        raise IntegratedAssetError(_ERROR) from None
    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(raw)
        db.row_factory = sqlite3.Row
        db.enable_load_extension(False)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        _need(2 <= db.execute("PRAGMA user_version").fetchone()[0] <= 13, _ERROR)
        schema = _schema(db)
        ticks = [0]
        def progress():
            ticks[0] += 1
            return int(ticks[0] > 10000)
        db.set_progress_handler(progress, 1000)
        allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
        db.set_authorizer(lambda action, a, b, c, d: sqlite3.SQLITE_OK if action in allowed and
            (action != sqlite3.SQLITE_FUNCTION or b in {"max", "count"}) else sqlite3.SQLITE_DENY)
        findings, observations, origin, target_id, run = _query(db, schema, source)
        results = []
        for finding in findings:
            if target_id is not None and finding["run_target_id"] is not None:
                _need(target_id == finding["run_target_id"], _ERROR)
            try:
                location = json.loads(finding["location_key"])
            except (TypeError, ValueError):
                location = None
            matches = []
            if type(location) is list and len(location) == 2 and all(type(value) is str for value in location):
                matches = [(row, package) for row, package in observations if
                           package["binary_name"] == location[0] and package["architecture"] == location[1]]
            for observation, package in matches or [(None, _package({}))]:
                results.append({"finding_id": _identity(finding["finding_id"]),
                    "source_asset_id": source.source_asset_id, "run_id": source.run_id,
                    "source_sha256": source.pin.sha256, "origin": origin, "package": package,
                    "observation": {"observation_id": _identity(observation["observation_id"]) if observation else None,
                        "record_locator": _optional_text(observation["record_ref"]) if observation else None,
                        "observed_at_raw": _optional_text(observation["observed_at_raw"], 80) if observation else None,
                        "observed_at_utc": _timestamp(observation["observed_at_utc"]) if observation else None},
                    "ingestion": {"imported_at_utc": _timestamp(observation["imported_at_utc"]) if observation else None,
                        "run_started_at_utc": _timestamp(run["started_at_utc"]),
                        "run_finished_at_utc": _timestamp(run["ended_at_utc"])},
                    "producer_assessment": {"decision": _optional_text(finding["decision"], 80),
                        "decided_at_utc": _timestamp(finding["decided_at_utc"]),
                        "reason": _optional_text(finding["reason"], 1024),
                        "rule_version": _optional_text(finding["rule_version"], 128),
                        "comparator": _optional_text(finding["comparator_version"], 128)},
                    "vendor_advisory": _advisory(db, schema, finding, package)})
                _need(len(results) <= MAX_ROWS, _ERROR)
        return results
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, sqlite3.Error, AttributeError):
        raise IntegratedAssetError(_ERROR) from None
    finally:
        db.close()


def _comparison_advisory(db, schema, assessment, package, cve_id):
    """Separate generic join; leave the sealed TARGET_CVE extraction unchanged."""
    result = _empty_advisory()
    if assessment["entry_id"] is None or not {"advisory_entry", "advisory_snapshot"} <= schema.keys():
        return result
    columns = schema["advisory_entry"]
    _need({"entry_id", "snapshot_id", "vulnerability_key"} <= columns, _ERROR)
    names = ("entry_id", "snapshot_id", "vulnerability_key", "release", "source_name", "fixed_version", "rule_json")
    entries = db.execute("SELECT " + _select(columns, names) +
                         " FROM advisory_entry WHERE entry_id=? LIMIT 2", (assessment["entry_id"],)).fetchall()
    _need(len(entries) == 1, _ERROR)
    entry = entries[0]
    _need(entry["vulnerability_key"] == cve_id and
          (assessment["snapshot_id"] is None or assessment["snapshot_id"] == entry["snapshot_id"]), _ERROR)
    # A missing package identity cannot be joined by a plausible source name.
    if package["distribution"] is None or package["source_name"] is None:
        return result
    _need(entry["release"] == package["distribution"] and entry["source_name"] == package["source_name"], _ERROR)
    columns = schema["advisory_snapshot"]
    _need("snapshot_id" in columns, _ERROR)
    snapshots = db.execute("SELECT " + _select(columns, ("snapshot_id", "as_of_utc", "source_ref", "sha256")) +
                          " FROM advisory_snapshot WHERE snapshot_id=? LIMIT 2", (entry["snapshot_id"],)).fetchall()
    _need(len(snapshots) == 1, _ERROR)
    snapshot = snapshots[0]
    rules = _json(entry["rule_json"].encode()) if type(entry["rule_json"]) is str else {}
    _need(type(rules) is dict, _ERROR)
    digest = snapshot["sha256"]
    return {"snapshot_id": _identity(entry["snapshot_id"]), "as_of": _timestamp(snapshot["as_of_utc"]),
            "source_url": snapshot["source_ref"] if snapshot["source_ref"] ==
                "https://security-tracker.debian.org/tracker/data/json" else None,
            "source_sha256": digest if type(digest) is str and _SHA.fullmatch(digest) else None,
            "release": _optional_text(entry["release"], 80), "source_package": _optional_text(entry["source_name"]),
            "cve_id": cve_id, "fixed_version": _optional_text(entry["fixed_version"]),
            "tracker_status": _optional_text(rules.get("tracker_status"), 80)}


def read_assessment_comparison(source, selections):
    """Read up to sixteen exact finding bindings in one pinned in-memory database."""
    _need(type(source) is AssessmentSQLiteSource and type(selections) is list and 0 < len(selections) <= 16, _ERROR)
    source.__post_init__()
    expected = {}
    for item in selections:
        _need(type(item) is dict and set(item) ==
              {"finding_id", "source_asset_id", "run_id", "source_sha256", "cve_id"}, _ERROR)
        _need(item["source_asset_id"] == source.source_asset_id and item["run_id"] == source.run_id and
              item["source_sha256"] == source.pin.sha256 and type(item["finding_id"]) is str and
              re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@+\-]{0,159}", item["finding_id"]) and
              type(item["cve_id"]) is str and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", item["cve_id"]) and
              item["finding_id"] not in expected, _ERROR)
        expected[item["finding_id"]] = item["cve_id"]
    try:
        raw = _read(source.root, source.pin, maximum=MAX_DATABASE_BYTES)
        _need(raw.startswith(b"SQLite format 3\0"), _ERROR)
        path = source.root.joinpath(*source.pin.relative_path.split("/"))
        _need(not path.with_name(PurePosixPath(source.pin.relative_path).name + "-wal").exists(), _ERROR)
        db = sqlite3.connect(":memory:")
        try:
            db.deserialize(raw)
            db.row_factory = sqlite3.Row
            db.enable_load_extension(False)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            _need(2 <= db.execute("PRAGMA user_version").fetchone()[0] <= 13, _ERROR)
            schema = _schema(db)
            _need("asset_id" in schema["asset"], _ERROR)
            ticks = [0]
            def progress():
                ticks[0] += 1
                return int(ticks[0] > 10000)
            db.set_progress_handler(progress, 1000)
            allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
            db.set_authorizer(lambda action, a, b, c, d: sqlite3.SQLITE_OK if action in allowed and
                (action != sqlite3.SQLITE_FUNCTION or b in {"max", "count"}) else sqlite3.SQLITE_DENY)
            _need(len(db.execute("SELECT asset_id FROM asset WHERE asset_id=? LIMIT 2",
                                 (source.source_asset_id,)).fetchall()) == 1, _ERROR)
            targets = db.execute("SELECT " + _select(schema["run_target"], ("run_target_id",)) +
                " FROM run_target WHERE run_id=? AND asset_id=? LIMIT 2", (source.run_id, source.source_asset_id)).fetchall()
            _need(len(targets) == 1, _ERROR)
            target = targets[0]["run_target_id"]
            runs = db.execute("SELECT " + _select(schema["run"], ("started_at_utc", "ended_at_utc")) +
                              " FROM run WHERE run_id=? LIMIT 2", (source.run_id,)).fetchall()
            _need(len(runs) == 1, _ERROR)
            names = ("assessment_id", "decision", "reason", "rule_version", "comparator_version", "decided_at_utc",
                     "snapshot_id", "entry_id", "run_target_id")
            placeholders = ",".join("?" for _ in expected)
            findings = db.execute("SELECT f.finding_id,f.location_key,f.vulnerability_key," +
                _select(schema["assessment"], names, "a.") +
                " FROM assessment a JOIN finding f ON f.finding_id=a.finding_id AND f.asset_id=a.asset_id"
                " WHERE a.run_id=? AND a.asset_id=? AND f.finding_id IN (" + placeholders + ") AND a.revision_no=("
                "SELECT MAX(n.revision_no) FROM assessment n WHERE n.run_id=a.run_id AND n.asset_id=a.asset_id"
                " AND n.finding_id=a.finding_id) ORDER BY f.finding_id LIMIT 17",
                (source.run_id, source.source_asset_id, *expected)).fetchall()
            _need(len(findings) == len(expected) and len({str(row["finding_id"]) for row in findings}) == len(expected), _ERROR)
            observation_names = ("observation_id", "record_ref", "run_target_id", "observed_at_raw", "observed_at_utc", "kind", "normalized_json")
            observations = db.execute("SELECT " + _select(schema["observation"], observation_names, "o.") + "," +
                _select(schema["import_file"], ("input_kind", "imported_at_utc"), "i.") + "," +
                ("i.run_id AS import_run_id" if "run_id" in schema["import_file"] else "NULL AS import_run_id") +
                " FROM observation o JOIN import_file i ON i.file_id=o.file_id"
                " WHERE o.run_id=? AND o.asset_id=? AND o.binding_state='matched' LIMIT ?",
                (source.run_id, source.source_asset_id, MAX_ROWS + 1)).fetchall()
            _need(len(observations) <= MAX_ROWS, _ERROR)
            parsed, synthetic, unknown = [], source.origin == "SYNTHETIC", False
            for row in observations:
                _need(row["input_kind"] in {"debian_inventory", "nmap_xml", "greenbone_xml"} and
                      row["import_run_id"] in (None, source.run_id), _ERROR)
                _need(target is None or row["run_target_id"] is None or target == row["run_target_id"], _ERROR)
                value = _json(row["normalized_json"].encode())
                synthetic = synthetic or _synthetic(value)
                unknown = unknown or _unknown(value)
                if row["input_kind"] == "debian_inventory" and row["kind"] == "package":
                    _need(type(value) is dict, _ERROR)
                    parsed.append((row, _package(value)))
            origin = "SYNTHETIC" if synthetic else "NOT_VERIFIED" if unknown else source.origin
            results = []
            for finding in findings:
                identity = str(finding["finding_id"])
                cve = expected[identity]
                _need(finding["vulnerability_key"] == cve and
                      (target is None or finding["run_target_id"] is None or target == finding["run_target_id"]), _ERROR)
                try:
                    location = json.loads(finding["location_key"])
                except (TypeError, ValueError):
                    location = None
                matches = [(row, package) for row, package in parsed if type(location) is list and len(location) == 2 and
                           all(type(part) is str for part in location) and
                           package["binary_name"] == location[0] and package["architecture"] == location[1]]
                for observation, package in matches or [(None, _package({}))]:
                    results.append({"finding_id": identity, "cve_id": cve, "source_asset_id": source.source_asset_id,
                        "run_id": source.run_id, "source_sha256": source.pin.sha256, "origin": origin, "package": package,
                        "observation": {"observation_id": _identity(observation["observation_id"]) if observation else None,
                            "record_locator": _optional_text(observation["record_ref"]) if observation else None,
                            "observed_at_raw": _optional_text(observation["observed_at_raw"], 80) if observation else None,
                            "observed_at_utc": _timestamp(observation["observed_at_utc"]) if observation else None},
                        "ingestion": {"imported_at_utc": _timestamp(observation["imported_at_utc"]) if observation else None,
                            "run_started_at_utc": _timestamp(runs[0]["started_at_utc"]),
                            "run_finished_at_utc": _timestamp(runs[0]["ended_at_utc"])},
                        "producer_assessment": {"decision": _optional_text(finding["decision"], 80),
                            "decided_at_utc": _timestamp(finding["decided_at_utc"]),
                            "reason": _optional_text(finding["reason"], 1024),
                            "rule_version": _optional_text(finding["rule_version"], 128),
                            "comparator": _optional_text(finding["comparator_version"], 128)},
                        "vendor_advisory": _comparison_advisory(db, schema, finding, package, cve)})
                    _need(len(results) <= MAX_ROWS, _ERROR)
            return results
        finally:
            db.close()
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, sqlite3.Error, AttributeError):
        raise IntegratedAssetError("ASSET_COMPARISON_SOURCE_UNAVAILABLE") from None
