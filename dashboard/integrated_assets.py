"""Read-only asset views over explicitly registered, pinned local results.

This is a presentation adapter, not a collector or a common event store. Local
registration and provenance review are trusted inputs. A matching SHA authenticates
bytes against that registration; it does not authenticate the producer or prove
measurement. Producer IDs, judgments, and approval state remain separate. Nothing
in this module starts a process, opens a network connection, or writes a source.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import dataclass, field
from hashlib import sha256
from html import escape
from pathlib import Path, PurePosixPath
from typing import Any

SCOPE = "REGISTERED_LOCAL_READ_ONLY_ASSETS"
HISTORY = "HISTORICAL_MEASURED"
ORIGINS = frozenset({HISTORY, "SYNTHETIC", "NOT_VERIFIED"})
PRODUCERS = frozenset({"soc", "assessment", "patch"})
MAX_ROWS = 512
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_DATABASE_BYTES = 64 * 1024 * 1024
_HASH = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[a-z][a-z0-9-]{0,79}")
_SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+\-/]{0,159}")
_PRIVATE = re.compile(
    r"(?:[A-Za-z]:[\\/]|\\\\|(?:https?|file)://|/(?:var|etc|home|tmp|root|Users|usr|opt|mnt)/|"
    r"\b(?:password|passwd|secret|api[_-]?key|private[_-]?key|credential|authorization|bearer|token)\b)", re.IGNORECASE)
_DECISIONS = frozenset({"needs_confirmation", "affected_confirmed", "package_patch_confirmed",
                        "undetermined", "advisory_unaffected"})
_PHASES = frozenset({"detected", "waiting_fix", "fix_unknown", "preparing", "ready", "deploying",
    "rolling_back", "rolled_back", "rollback_failed", "resolved", "reopened", "review", "withdrawn",
    "evidence_unknown", "unaffected", "sandbox_hold", "compatibility_failed", "security_failed"})
_VEX = frozenset({"affected", "fixed", "not_affected", "under_investigation"})


class IntegratedAssetError(ValueError):
    """Content-free errors suitable for the HTTP boundary."""


class IntegratedAssetNotFound(IntegratedAssetError):
    pass


def _need(condition: bool, code: str = "ASSET_CONFIGURATION_REJECTED") -> None:
    if not condition:
        raise IntegratedAssetError(code) from None


def validate_asset_id(value: Any) -> str:
    _need(type(value) is str and _ID.fullmatch(value) is not None, "ASSET_INVALID_ID")
    return value


def _source_id(value: Any) -> str:
    _need(type(value) is str and _SOURCE_ID.fullmatch(value) is not None and
          ".." not in value and _PRIVATE.search(value) is None, "ASSET_INVALID_SOURCE_ID")
    return value


def _text(value: Any, limit: int = 256) -> str:
    _need(type(value) is str and 0 < len(value) <= limit and value.strip() == value and
          not any(ord(c) < 32 or ord(c) == 127 for c in value) and _PRIVATE.search(value) is None,
          "ASSET_UNSAFE_TEXT")
    return value


def _display(value: Any, limit: int = 256) -> str:
    """Producer narratives are optional. Private or oversized text is omitted."""
    if value is None:
        return "NOT VERIFIED"
    try:
        return _text(value, limit)
    except IntegratedAssetError:
        return "SOURCE_TEXT_WITHHELD"


def _hash(value: Any) -> str:
    _need(type(value) is str and _HASH.fullmatch(value) is not None, "ASSET_INVALID_SHA256")
    return value


def canonical_sha256(value: Any) -> str:
    try:
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                         separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise IntegratedAssetError("ASSET_CONTEXT_INVALID") from None
    return sha256(raw).hexdigest()


def _rows(value: Any, limit: int = MAX_ROWS) -> list:
    _need(type(value) is list and len(value) <= limit, "ASSET_ROWS_OUT_OF_BOUNDS")
    return value


def _origin(value: str, basis: str) -> str:
    _need(value in ORIGINS and type(basis) is str, "ASSET_ORIGIN_REQUIRED")
    if value != "NOT_VERIFIED":
        _need(_text(basis, 512) != "UNATTESTED", "ASSET_PROVENANCE_REVIEW_REQUIRED")
    return value


def _synthetic(value: Any, depth: int = 0) -> bool:
    _need(depth <= 24, "ASSET_JSON_DEPTH_EXCEEDED")
    if type(value) is dict:
        if (value.get("synthetic") is True or value.get("simulation") is True or
                value.get("is_mock") is True or value.get("data_provenance") == "SYNTHETIC" or
                value.get("origin") == "SYNTHETIC"):
            return True
        return any(_synthetic(v, depth + 1) for v in value.values())
    if type(value) is list:
        return any(_synthetic(v, depth + 1) for v in value)
    return False


def _unknown(value: Any, depth: int = 0) -> bool:
    _need(depth <= 24, "ASSET_JSON_DEPTH_EXCEEDED")
    if type(value) is dict:
        if (value.get("origin") == "UNKNOWN" or value.get("origin") == "NOT_VERIFIED" or
                value.get("data_provenance") == "UNKNOWN"):
            return True
        return any(_unknown(v, depth + 1) for v in value.values())
    if type(value) is list:
        return any(_unknown(v, depth + 1) for v in value)
    return False


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "ASSET_DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def _json(raw: bytes) -> dict:
    _need(0 < len(raw) <= MAX_JSON_BYTES, "ASSET_JSON_SIZE_EXCEEDED")
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_object_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        _need(type(value) is dict, "ASSET_JSON_OBJECT_REQUIRED")
        _synthetic(value)
        return value
    except (ValueError, UnicodeError, RecursionError):
        raise IntegratedAssetError("ASSET_JSON_REJECTED") from None


def _file_identity(value: os.stat_result) -> tuple:
    return tuple(getattr(value, key, None) for key in
                 ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns", "st_nlink",
                  "st_birthtime_ns", "st_file_attributes", "st_uid", "st_gid"))


def _same_named_fd(descriptor: os.stat_result, named: os.stat_result) -> bool:
    fd_identity, named_identity = list(_file_identity(descriptor)), list(_file_identity(named))
    if os.name == "nt":
        # Windows fstat/lstat expose different ctime semantics. Keep ctime in
        # both same-API before/after comparisons; only the cross-API comparison
        # omits it. Device/inode, size, mtime, link count and birthtime still match.
        fd_identity[5] = named_identity[5] = None
    return fd_identity == named_identity


def _checked(path: Path, *, directory: bool = False) -> None:
    _need(path.is_absolute() and ".." not in path.parts, "ASSET_LOCAL_PATH_REQUIRED")
    for current in (path, *path.parents):
        value = current.lstat()
        _need(not stat.S_ISLNK(value.st_mode) and not
              (getattr(value, "st_file_attributes", 0) & 0x400), "ASSET_LINK_REJECTED")
    value = path.lstat()
    _need(stat.S_ISDIR(value.st_mode) if directory else
          stat.S_ISREG(value.st_mode) and value.st_nlink == 1, "ASSET_REGULAR_FILE_REQUIRED")


@dataclass(frozen=True)
class SourcePin:
    relative_path: str
    byte_length: int
    sha256: str

    def __post_init__(self):
        _need(type(self.relative_path) is str and 0 < len(self.relative_path) <= 256 and
              re.fullmatch(r"[A-Za-z0-9_.\-/]+", self.relative_path) is not None and
              not PurePosixPath(self.relative_path).is_absolute() and
              all(p not in {"", ".", ".."} for p in self.relative_path.split("/")),
              "ASSET_RELATIVE_PIN_REQUIRED")
        _need(type(self.byte_length) is int and 0 < self.byte_length <= MAX_DATABASE_BYTES,
              "ASSET_PIN_SIZE_EXCEEDED")
        _hash(self.sha256)


def _read(root: Path, pin: SourcePin, *, maximum: int = MAX_JSON_BYTES) -> bytes:
    """Pinned regular-file read; reject replacement, traversal and links."""
    _need(type(pin) is SourcePin and isinstance(root, Path), "ASSET_TYPED_SOURCE_REQUIRED")
    SourcePin(pin.relative_path, pin.byte_length, pin.sha256)
    _need(pin.byte_length <= maximum, "ASSET_SOURCE_SIZE_EXCEEDED")
    _checked(root, directory=True)
    path = root.joinpath(*pin.relative_path.split("/"))
    _need(path.is_relative_to(root), "ASSET_SOURCE_OUTSIDE_ROOT")
    _checked(path)
    named_before = path.lstat()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              before.st_size == pin.byte_length, "ASSET_SOURCE_SIZE_CHANGED")
        raw = stream.read(pin.byte_length + 1)
        after, named = os.fstat(stream.fileno()), path.lstat()
        _need(_file_identity(before) == _file_identity(after) and
              _file_identity(named_before) == _file_identity(named) and _same_named_fd(after, named) and
              len(raw) == pin.byte_length and sha256(raw).hexdigest() == pin.sha256,
              "ASSET_SOURCE_BYTES_CHANGED")
    _checked(path)
    return raw


def _read_manifest(path: Path) -> bytes:
    """The launcher owns the manifest path, but reads still reject file swaps."""
    _checked(path)
    named_before = path.lstat()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              0 < before.st_size <= MAX_JSON_BYTES, "ASSET_MANIFEST_SIZE_EXCEEDED")
        raw = stream.read(MAX_JSON_BYTES + 1)
        after, named = os.fstat(stream.fileno()), path.lstat()
        _need(_file_identity(before) == _file_identity(after) and
              _file_identity(named_before) == _file_identity(named) and _same_named_fd(after, named) and
              len(raw) == before.st_size, "ASSET_MANIFEST_CHANGED")
    _checked(path)
    return raw


def _reference(producer: str, kind: str, digest: str, text: str, origin: str) -> dict:
    key = canonical_sha256([producer, kind, digest, text, origin])
    return {"id": "asset-ref-" + key[:24], "producer": producer, "kind": kind,
            "sha256": _hash(digest), "text": _text(text, 1024), "origin": origin}


def _result(*, origin: str, references: list, **values) -> dict:
    return {"origin": origin, "references": references, "soc_cases": [],
            "vulnerability_findings": [], "response_cases": [], **values}


@dataclass(frozen=True, repr=False)
class SOCAssetSource:
    source_asset_id: str
    case_ids: tuple[str, ...]
    detail_loader: Callable = field(repr=False)
    evidence_sha256: str
    origin: str = "NOT_VERIFIED"
    provenance_basis: str = "UNATTESTED"
    producer: str = field(default="soc", init=False)

    def __post_init__(self):
        _source_id(self.source_asset_id)
        _hash(self.evidence_sha256)
        _origin(self.origin, self.provenance_basis)
        _need(type(self.case_ids) is tuple and 0 < len(self.case_ids) <= MAX_ROWS and
              len(set(self.case_ids)) == len(self.case_ids) and callable(self.detail_loader))
        for case_id in self.case_ids:
            validate_asset_id(case_id)

    def read(self) -> dict:
        self.__post_init__()
        cases, references, origins = [], [], []
        for case_id in self.case_ids:
            detail = self.detail_loader(case_id)
            _need(type(detail) is dict and type(detail.get("case")) is dict)
            case, alerts = detail["case"], _rows(detail.get("alerts", []))
            _need(case.get("id") == case_id, "ASSET_SOC_CASE_ID_MISMATCH")
            origin = "SYNTHETIC" if _synthetic({"case": case, "alerts": alerts}) else self.origin
            # A source-declared unknown origin cannot be promoted by a caller's
            # label; known measured cases still need the explicit local review.
            if origin != "SYNTHETIC" and (case.get("origin") != HISTORY or
                    _unknown({"case": case, "alerts": alerts})):
                origin = "NOT_VERIFIED"
            origins.append(origin)
            def ips(key, selected_alerts=alerts):
                values = []
                for alert in selected_alerts:
                    _need(type(alert) is dict)
                    if alert.get(key) is not None:
                        try:
                            address = str(ipaddress.ip_address(alert[key]))
                        except (TypeError, ValueError):
                            raise IntegratedAssetError("ASSET_SOC_ADDRESS_INVALID") from None
                        if address not in values:
                            values.append(address)
                return values
            behavior = []
            for alert in alerts:
                if type(alert.get("sid")) is int and 0 < alert["sid"] <= 2**32 - 1:
                    item = _display(alert.get("engine"), 32) + ":" + str(alert["sid"])
                    if item not in behavior:
                        behavior.append(item)
            row = {"case_id": case_id, "title": _display(case.get("title")),
                "incident_verdict": _display(case.get("verdict"), 64),
                "classification_verdict": _display(case.get("classification_verdict"), 64),
                "observed_at": _display(case.get("observed_at"), 64),
                "source_ips": ips("src_ip"), "destination_ips": ips("dst_ip"),
                "behavior_ids": behavior, "alert_count": len(alerts), "origin": origin}
            ref = _reference("soc", "SOC_CASE_CONTEXT", canonical_sha256(row),
                             "Retained SOC case " + case_id + "; selected alerts " + str(len(alerts)), origin)
            row["reference_ids"] = [ref["id"]]
            cases.append(row)
            references.append(ref)
        return _result(origin=_summary(origins), references=references, soc_cases=cases)


@dataclass(frozen=True, repr=False)
class AssessmentSQLiteSource:
    """The producer's native assessment/finding schema, read from pinned bytes.

    Deserialize into an in-memory SQLite connection. No producer code, migration,
    extension, source DB connection, WAL replay, or producer write is performed.
    """
    root: Path
    pin: SourcePin
    source_asset_id: str
    run_id: str
    origin: str = "NOT_VERIFIED"
    provenance_basis: str = "UNATTESTED"
    producer: str = field(default="assessment", init=False)

    @property
    def evidence_sha256(self):
        return self.pin.sha256

    def __post_init__(self):
        _source_id(self.source_asset_id)
        _source_id(self.run_id)
        _need(isinstance(self.root, Path) and self.root.is_absolute() and ".." not in self.root.parts and
              type(self.pin) is SourcePin)
        _origin(self.origin, self.provenance_basis)

    def read(self) -> dict:
        self.__post_init__()
        raw = _read(self.root, self.pin, maximum=MAX_DATABASE_BYTES)
        _need(raw.startswith(b"SQLite format 3\0"), "ASSET_NATIVE_DATABASE_REQUIRED")
        # A live WAL is outside this immutable retained snapshot contract.
        wal = self.root.joinpath(*self.pin.relative_path.split("/")).with_name(
            PurePosixPath(self.pin.relative_path).name + "-wal")
        _need(not wal.exists(), "ASSET_DATABASE_WAL_NOT_ADMITTED")
        db = sqlite3.connect(":memory:")
        try:
            db.deserialize(raw)
            db.row_factory = sqlite3.Row
            db.enable_load_extension(False)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            _need(type(version) is int and 2 <= version <= 13, "ASSET_ASSESSMENT_SCHEMA_UNSUPPORTED")
            tables = {r[0]: r[1] for r in db.execute("SELECT name,sql FROM sqlite_master WHERE type='table'")}
            required = {"asset", "run", "run_target", "assessment", "finding", "observation", "import_file"}
            _need(required <= tables.keys() and all("VIRTUAL" not in tables[t].upper() for t in required),
                  "ASSET_ASSESSMENT_TABLES_REQUIRED")
            count = [0]
            def progress():
                count[0] += 1
                return int(count[0] > 10000)
            db.set_progress_handler(progress, 1000)
            allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
            db.set_authorizer(lambda action, a, b, c, d: sqlite3.SQLITE_OK if
                action in allowed and (action != sqlite3.SQLITE_FUNCTION or b in {"max", "count"})
                else sqlite3.SQLITE_DENY)
            targets = db.execute("SELECT asset_id FROM run_target WHERE run_id=? AND asset_id=? LIMIT 2",
                                 (self.run_id, self.source_asset_id)).fetchall()
            _need(len(targets) == 1, "ASSET_ASSESSMENT_ID_MISMATCH")
            observations = db.execute("""SELECT i.input_kind,o.kind,o.normalized_json
                FROM observation o JOIN import_file i ON i.file_id=o.file_id
                WHERE o.run_id=? AND o.asset_id=? AND o.binding_state='matched' LIMIT ?""",
                (self.run_id, self.source_asset_id, MAX_ROWS + 1)).fetchall()
            _need(len(observations) <= MAX_ROWS, "ASSET_ROWS_OUT_OF_BOUNDS")
            origin = self.origin
            marked_synthetic, marked_unknown = False, False
            observation_counts = {}
            for observation in observations:
                _need(observation["input_kind"] in {"nmap_xml", "greenbone_xml", "debian_inventory"})
                observation_counts[observation["input_kind"]] = observation_counts.get(observation["input_kind"], 0) + 1
                normalized = _json(observation["normalized_json"].encode("utf-8"))
                marked_synthetic = marked_synthetic or _synthetic(normalized)
                marked_unknown = marked_unknown or _unknown(normalized)
            if marked_synthetic or self.origin == "SYNTHETIC":
                origin = "SYNTHETIC"
            elif marked_unknown:
                origin = "NOT_VERIFIED"
            rows = db.execute("""SELECT a.finding_id,a.assessment_id,a.decision,a.reason,a.rule_version,
                a.severity_raw,f.location_key,f.vulnerability_key
                FROM assessment a JOIN finding f ON f.finding_id=a.finding_id AND f.asset_id=a.asset_id
                WHERE a.run_id=? AND a.asset_id=? AND a.revision_no=(
                    SELECT MAX(n.revision_no) FROM assessment n
                    WHERE n.run_id=a.run_id AND n.finding_id=a.finding_id)
                ORDER BY a.finding_id LIMIT ?""", (self.run_id, self.source_asset_id, MAX_ROWS + 1)).fetchall()
            _need(len(rows) <= MAX_ROWS, "ASSET_ROWS_OUT_OF_BOUNDS")
            refs = [_reference("assessment", "NATIVE_ASSESSMENT_SNAPSHOT", self.pin.sha256,
                              "Registered native assessment snapshot; run " + self.run_id, origin)]
            findings = []
            for row in rows:
                _need(row["decision"] in _DECISIONS, "ASSET_ASSESSMENT_VERDICT_INVALID")
                manual = "NOT VERIFIED"
                if "manual_review" in tables:
                    reviews = db.execute("SELECT outcome FROM manual_review WHERE assessment_id=? ORDER BY review_id DESC LIMIT 1",
                                         (row["assessment_id"],)).fetchall()
                    if reviews:
                        manual = _display(reviews[0]["outcome"], 64)
                findings.append({"finding_id": str(row["finding_id"]), "producer": "assessment",
                    "source_asset_id": self.source_asset_id, "vulnerability_id": _source_id(row["vulnerability_key"]),
                    "location": _display(row["location_key"]), "severity": _display(row["severity_raw"], 64),
                    "vulnerability_verdict": row["decision"], "manual_verdict": manual,
                    "reason": _display(row["reason"], 1024), "rule_version": _display(row["rule_version"], 128),
                    "origin": origin, "reference_ids": [refs[0]["id"]]})
            return _result(origin=origin, references=refs, vulnerability_findings=findings,
                           observation_counts=observation_counts, run_id=self.run_id)
        finally:
            db.close()


@dataclass(frozen=True, repr=False)
class PatchAssetSource:
    """Native patch state and optional existing OpenVEX, without engine imports."""
    root: Path
    state_pin: SourcePin
    source_asset_id: str
    vex_pin: SourcePin | None = None
    origin: str = "NOT_VERIFIED"
    provenance_basis: str = "UNATTESTED"
    producer: str = field(default="patch", init=False)

    @property
    def evidence_sha256(self):
        return self.state_pin.sha256

    def __post_init__(self):
        _source_id(self.source_asset_id)
        _need(isinstance(self.root, Path) and self.root.is_absolute() and ".." not in self.root.parts and
              type(self.state_pin) is SourcePin and
              (self.vex_pin is None or type(self.vex_pin) is SourcePin))
        _origin(self.origin, self.provenance_basis)

    def read(self) -> dict:
        self.__post_init__()
        state = _json(_read(self.root, self.state_pin))
        _need(state.get("schema") == 1 and type(state.get("active")) is dict and
              state["active"].get("targetEngineId") == self.source_asset_id, "ASSET_PATCH_ID_MISMATCH")
        origin = "SYNTHETIC" if self.origin == "SYNTHETIC" or _synthetic(state) else \
            "NOT_VERIFIED" if _unknown(state) else self.origin
        refs = [_reference("patch", "NATIVE_PATCH_CASE_SNAPSHOT", self.state_pin.sha256,
                           "Registered retained patch case snapshot", origin)]
        cases = []
        seen = set()
        known_vulnerabilities = set()
        known_products = set()
        active_product = state["active"].get("manifestDigest")
        if type(active_product) is str and active_product.startswith("sha256:"):
            known_products.add(_hash(active_product[7:]))
        artifacts = state.get("artifacts", {})
        _need(type(artifacts) is dict and len(artifacts) <= MAX_ROWS)
        records = state.get("records", {})
        _need(type(records) is dict and len(records) <= MAX_ROWS)
        for artifact in artifacts.values():
            _need(type(artifact) is dict)
            digest = artifact.get("manifestDigest")
            if type(digest) is str and digest.startswith("sha256:"):
                known_products.add(_hash(digest[7:]))
        for item in _rows(state.get("cases")):
            _need(type(item) is dict and item.get("phase") in _PHASES, "ASSET_PATCH_CASE_INVALID")
            case_id = _source_id(item.get("id"))
            _need(case_id not in seen, "ASSET_PATCH_DUPLICATE_CASE")
            seen.add(case_id)
            aliases = _rows(item.get("aliases", []), 64)
            vulnerabilities = list(dict.fromkeys([case_id, *[_source_id(v) for v in aliases]]))
            known_vulnerabilities.update(vulnerabilities)
            matches = _rows(item.get("matches", []), 64)
            case_packages, matched_versions = set(), []
            for match in matches:
                _need(type(match) is dict)
                if match.get("name") is not None:
                    name = _text(match["name"], 128)
                    case_packages.add(name)
                    if match.get("version") is not None:
                        matched_versions.append({"package": name, "version": _text(match["version"], 128)})
            # A resolved native case can have no current affected matches. Its
            # explicitly linked OSV records still identify the case's npm
            # components, without treating an older affected version as installed.
            for record_id in _rows(item.get("recordIds", []), 64):
                record = records.get(_source_id(record_id))
                if record is None:
                    continue
                _need(type(record) is dict and type(record.get("record")) is dict)
                advisory = record["record"]
                _need(advisory.get("id") == record_id, "ASSET_PATCH_RECORD_ID_MISMATCH")
                for affected in _rows(advisory.get("affected", []), 64):
                    _need(type(affected) is dict)
                    package = affected.get("package")
                    if type(package) is dict and package.get("ecosystem") == "npm" and package.get("name") is not None:
                        case_packages.add(_text(package["name"], 128))
            _need(len(case_packages) <= 64, "ASSET_PATCH_COMPONENTS_EXCEEDED")
            active_image = state["active"].get("image")
            active_artifact = artifacts.get(active_image, {}) if type(active_image) is str else {}
            installed_components = []
            recorded_active_digest = None
            if (active_artifact and type(active_product) is str and active_product.startswith("sha256:") and
                    active_artifact.get("manifestDigest") == active_product):
                for package in _rows(active_artifact.get("packages", []), 64):
                    _need(type(package) is dict)
                    if package.get("name") in case_packages and package.get("version") is not None:
                        installed_components.append({"package": _text(package["name"], 128),
                                                     "version": _text(package["version"], 128)})
                if installed_components:
                    recorded_active_digest = _hash(active_product[7:])
            installed_components = list({(p["package"], p["version"]): p for p in installed_components}.values())
            # Conflicting package versions cannot be represented as one installed
            # version. Preserve the case, leaving this projection unverified.
            if len({p["package"] for p in installed_components}) != len(installed_components):
                installed_components, recorded_active_digest = [], None
            packages = [p["package"] for p in installed_components] or sorted(case_packages)
            versions = [p["version"] for p in installed_components]
            package_text = _text(", ".join(dict.fromkeys(packages)), 1024) if packages else "NOT VERIFIED"
            version_text = _text(", ".join(dict.fromkeys(versions)), 1024) if versions else "NOT VERIFIED"
            approval = item.get("approval")
            # Presence/consumption is historical metadata, never validity or
            # permission. In particular an expired record is never 'approved'.
            approval_state = "NOT_RECORDED" if approval is None else "RECORDED_NOT_VALIDATED"
            if type(approval) is dict and approval.get("usedBy"):
                approval_state = "CONSUMED_RECORD_NOT_REUSABLE"
            cases.append({"case_id": case_id, "source_asset_id": self.source_asset_id,
                "vulnerability_ids": vulnerabilities, "package": package_text,
                "installed_version": version_text,
                "matched_versions": matched_versions, "recorded_active_product_sha256": recorded_active_digest,
                "response_phase": item["phase"], "vulnerability_verdict": _display(item.get("impact"), 64),
                "approval_status": approval_state, "origin": origin, "reference_ids": [refs[0]["id"]]})
        vex_rows = []
        if self.vex_pin is not None:
            vex = _json(_read(self.root, self.vex_pin))
            _need(vex.get("@context") == "https://openvex.dev/ns/v0.2.0" and
                  type(vex.get("version")) is int and vex["version"] >= 1, "ASSET_OPENVEX_SCHEMA_INVALID")
            vex_origin = "SYNTHETIC" if origin == "SYNTHETIC" or _synthetic(vex) else \
                "NOT_VERIFIED" if _unknown(vex) else origin
            ref = _reference("patch", "OPENVEX_SNAPSHOT", self.vex_pin.sha256,
                             "Registered retained OpenVEX product statements", vex_origin)
            refs.append(ref)
            for statement in _rows(vex.get("statements")):
                _need(type(statement) is dict and statement.get("status") in _VEX and
                      type(statement.get("vulnerability")) is dict, "ASSET_OPENVEX_STATEMENT_INVALID")
                vulnerability = _source_id(statement["vulnerability"].get("name"))
                _need(vulnerability in known_vulnerabilities, "ASSET_OPENVEX_VULNERABILITY_MISMATCH")
                for product in _rows(statement.get("products"), 64):
                    _need(type(product) is dict and type(product.get("hashes")) is dict,
                          "ASSET_OPENVEX_PRODUCT_HASH_REQUIRED")
                    digest = _hash(product["hashes"].get("sha-256"))
                    _need(digest in known_products, "ASSET_OPENVEX_PRODUCT_MISMATCH")
                    # Product identity is a digest, never a URL fetched by us.
                    vex_rows.append({"vulnerability_id": vulnerability, "product_sha256": digest,
                        "vulnerability_verdict": statement["status"], "origin": vex_origin,
                        "reference_ids": [ref["id"]]})
            _need(len(vex_rows) <= MAX_ROWS, "ASSET_ROWS_OUT_OF_BOUNDS")
        return _result(origin=origin, references=refs, response_cases=cases, product_assessments=vex_rows)


def _summary(origins: Iterable[str]) -> str:
    values = set(origins)
    return next(iter(values)) if len(values) == 1 else "MIXED" if values else "NOT_VERIFIED"


def _filter(origin: str) -> frozenset[str]:
    _need(type(origin) is str and origin in {"measured", "synthetic", "unverified", "all"}, "ASSET_ORIGIN_FILTER_INVALID")
    if origin == "all":
        return ORIGINS
    selected = {"measured": HISTORY, "synthetic": "SYNTHETIC", "unverified": "NOT_VERIFIED"}[origin]
    return frozenset({selected})


def _md(value: Any) -> str:
    text = escape(str(value), quote=False).replace("\\", "\\\\")
    for char in "`*_{}[]()#+.!|~-":
        text = text.replace(char, "\\" + char)
    return text


def _report(detail: dict) -> str:
    lines = ["# " + _md(detail["asset"]["label"]), "", "Scope: registered local read-only results.",
             "Origin: " + detail["origin"], "Context SHA-256: " + detail["context_sha256"],
             "", "Measurement, vulnerability judgment, incident verdict, response phase, and approval remain separate.", ""]
    for binding in detail["bindings"]:
        lines.append("- Binding: " + _md(binding["producer"] + " / " + binding["source_asset_id"]) +
                     " · " + _md(binding["mapping_basis"]) + " · SHA-256 " + binding["evidence_sha256"] +
                     " · " + binding["origin"])
    for row in detail["soc_cases"]:
        lines.append("- SOC " + _md(row["case_id"]) + ": incident verdict " + _md(row["incident_verdict"]) +
                     "; classification " + _md(row["classification_verdict"]) + " · " + row["origin"])
    for row in detail["vulnerability_findings"]:
        lines.append("- Finding " + _md(row["finding_id"] + " / " + row["vulnerability_id"]) + ": " +
                     _md(row["vulnerability_verdict"]) + "; manual review " + _md(row["manual_verdict"]) +
                     " · " + row["origin"])
    for row in detail["response_cases"]:
        lines.append("- Response " + _md(row["case_id"]) + ": phase " + _md(row["response_phase"]) +
                     "; vulnerability judgment " + _md(row["vulnerability_verdict"]) +
                     "; approval record " + _md(row["approval_status"]) + " · " + row["origin"])
        lines.append("  - Recorded active artifact component: " + _md(row["package"]) + "; version " +
                     _md(row["installed_version"]) + "; product SHA-256 " +
                     (row["recorded_active_product_sha256"] or "NOT VERIFIED") +
                     ". This retained snapshot does not establish a current deployment.")
    for row in detail["product_assessments"]:
        lines.append("- OpenVEX " + _md(row["vulnerability_id"]) + " / " + row["product_sha256"] +
                     ": " + _md(row["vulnerability_verdict"]) + " · " + row["origin"])
    lines.extend(["", "Source references:", ""])
    for ref in detail["references"]:
        lines.append("- " + ref["id"] + " · " + _md(ref["producer"] + " / " + ref["kind"]) +
                     " · " + ref["origin"] + " · SHA-256 " + ref["sha256"])
    lines.extend(["", "The read-only source adapter created no actions or approval requests and executed no model.",
                  "Any AI draft and its review appear separately.", ""])
    return "\n".join(lines)


class IntegratedAssetRegistry:
    """Explicit stable asset IDs and source bindings; no address auto-join.

    Calling code may configure this from a trusted local launcher only. Missing
    bindings stay visible as registered assets with no imported rows. All reads
    recheck pinned bytes and produce an exact safe-context commitment.
    """
    def __init__(self, *, assets: Iterable[dict], bindings: Iterable[dict], sources: Iterable = ()):
        self._assets = {}
        for asset in _rows(list(assets), 256):
            _need(type(asset) is dict and set(asset) == {"id", "label", "kind", "registration_basis"})
            identity = validate_asset_id(asset["id"])
            _need(identity not in self._assets, "ASSET_DUPLICATE_REGISTRATION")
            self._assets[identity] = {"id": identity, "label": _text(asset["label"]),
                "kind": _text(asset["kind"], 64), "registration_basis": _text(asset["registration_basis"], 512)}
        self.asset_ids = frozenset(self._assets)
        self._sources = {}
        for source in _rows(list(sources), MAX_ROWS):
            _need(type(source) in {SOCAssetSource, AssessmentSQLiteSource, PatchAssetSource}, "ASSET_NATIVE_ADAPTER_REQUIRED")
            source.__post_init__()
            key = (source.producer, source.source_asset_id)
            _need(key not in self._sources, "ASSET_DUPLICATE_SOURCE")
            self._sources[key] = source
        self._bindings = []
        identities = set()
        for binding in _rows(list(bindings), MAX_ROWS):
            _need(type(binding) is dict and set(binding) ==
                  {"asset_id", "producer", "source_asset_id", "mapping_basis", "evidence_sha256"})
            _need(validate_asset_id(binding["asset_id"]) in self.asset_ids and binding["producer"] in PRODUCERS)
            key = (binding["producer"], _source_id(binding["source_asset_id"]))
            _need(key not in identities, "ASSET_SOURCE_BOUND_MORE_THAN_ONCE")
            identities.add(key)
            _hash(binding["evidence_sha256"])
            _text(binding["mapping_basis"], 512)
            if key in self._sources:
                _need(self._sources[key].evidence_sha256 == binding["evidence_sha256"], "ASSET_BINDING_EVIDENCE_MISMATCH")
            self._bindings.append(deepcopy(binding))
        _need(set(self._sources) <= identities, "ASSET_SOURCE_REQUIRES_EXPLICIT_BINDING")

    def detail(self, asset_id: str, origin: str = "measured") -> dict:
        validate_asset_id(asset_id)
        if asset_id not in self.asset_ids:
            raise IntegratedAssetNotFound("ASSET_NOT_REGISTERED") from None
        accepted = _filter(origin)
        result = {"schema_version": 1, "scope": SCOPE, "asset": deepcopy(self._assets[asset_id]),
            "origin_filter": origin, "bindings": [], "soc_cases": [], "vulnerability_findings": [],
            "response_cases": [], "product_assessments": [], "references": [], "source_status": [],
            "actions_created": 0, "approval_requests": [], "model_executed": False}
        for binding in self._bindings:
            if binding["asset_id"] != asset_id:
                continue
            source = self._sources.get((binding["producer"], binding["source_asset_id"]))
            source_origin = source.origin if source else "NOT_VERIFIED"
            status = {"producer": binding["producer"], "source_asset_id": binding["source_asset_id"],
                      "status": "UNAVAILABLE", "origin": source_origin, "reason": "SOURCE_NOT_CONFIGURED"}
            public_binding = {k: v for k, v in binding.items() if k != "asset_id"}
            try:
                if source is not None:
                    payload = source.read()
                    source_origin = payload["origin"]
                    status.update(origin=source_origin, status="AVAILABLE", reason="PINNED_SOURCE_READ")
                    imported = 0
                    staged = {key: [] for key in ("soc_cases", "vulnerability_findings", "response_cases",
                              "product_assessments", "references")}
                    for key in ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"):
                        for row in _rows(payload.get(key, [])):
                            _need(type(row) is dict and row.get("origin") in ORIGINS, "ASSET_ROW_ORIGIN_REQUIRED")
                            if row["origin"] in accepted:
                                staged[key].append(deepcopy(row))
                                imported += 1
                    if source_origin not in accepted and imported == 0:
                        status.update(status="FILTERED", reason="ORIGIN_FILTERED")
                    if "observation_counts" in payload and source_origin in accepted:
                        status["observation_counts"] = deepcopy(payload["observation_counts"])
                        status["run_id"] = payload["run_id"]
                    _need(all(len(result[key]) + len(values) <= MAX_ROWS for key, values in staged.items()),
                          "ASSET_AGGREGATE_ROWS_EXCEEDED")
                    for key, values in staged.items():
                        result[key].extend(values)
            except Exception:  # noqa: BLE001 - Never export source paths, DB errors or partial rows.
                status.update(status="UNAVAILABLE", reason="SOURCE_UNAVAILABLE_OR_CHANGED")
            public_binding["origin"] = source_origin
            result["bindings"].append(public_binding)
            result["source_status"].append(status)
        result["references"] = list({r["id"]: r for r in result["references"]}.values())
        result["counts"] = {key: len(result[key]) for key in
                            ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references")}
        result["origin"] = _summary(r["origin"] for key in
            ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references") for r in result[key])
        result["context_sha256"] = canonical_sha256(result)
        result["report_markdown"] = _report(result)
        return result

    def impact_evidence(self, asset_id: str, cve_id: str, origin: str = "measured") -> list[dict]:
        """Supplemental source facts; leave the original detail/context unchanged."""
        from dashboard.assessment_impact_source import TARGET_CVE, read_assessment_impact

        validate_asset_id(asset_id)
        if asset_id not in self.asset_ids:
            raise IntegratedAssetNotFound("ASSET_NOT_REGISTERED") from None
        accepted = _filter(origin)
        _need(type(cve_id) is str and cve_id == TARGET_CVE, "ASSET_IMPACT_CVE_NOT_SUPPORTED")
        results = []
        for binding in self._bindings:
            if binding["asset_id"] != asset_id or binding["producer"] != "assessment":
                continue
            source = self._sources.get(("assessment", binding["source_asset_id"]))
            _need(type(source) is AssessmentSQLiteSource, "ASSET_IMPACT_SOURCE_UNAVAILABLE")
            rows = read_assessment_impact(source, cve_id)
            results.extend(row for row in rows if row["origin"] in accepted)
            _need(len(results) <= MAX_ROWS, "ASSET_IMPACT_SOURCE_UNAVAILABLE")
        return results

    def comparison_evidence(self, asset_id: str, selected_finding_ids: list, origin: str = "measured") -> list[dict]:
        """Server-selected exact identities; one source read per registered binding."""
        from dashboard.assessment_impact_source import read_assessment_comparison

        validate_asset_id(asset_id)
        if asset_id not in self.asset_ids:
            raise IntegratedAssetNotFound("ASSET_NOT_REGISTERED") from None
        accepted = _filter(origin)
        _need(type(selected_finding_ids) is list and len(selected_finding_ids) <= 16,
              "ASSET_COMPARISON_SELECTION_INVALID")
        if not selected_finding_ids:
            return []
        fields = {"finding_id", "source_asset_id", "run_id", "source_sha256", "cve_id"}
        _need(all(type(item) is dict and set(item) == fields and all(type(value) is str and 0 < len(value) <= 160
                  for value in item.values()) for item in selected_finding_ids),
              "ASSET_COMPARISON_SELECTION_INVALID")
        _need(len({tuple(item[key] for key in sorted(fields)) for item in selected_finding_ids}) == len(selected_finding_ids),
              "ASSET_COMPARISON_SELECTION_INVALID")
        pending, result = list(selected_finding_ids), []
        for binding in self._bindings:
            if binding["asset_id"] != asset_id or binding["producer"] != "assessment":
                continue
            selected = [item for item in pending if item["source_asset_id"] == binding["source_asset_id"] and
                        item["source_sha256"] == binding["evidence_sha256"]]
            if not selected:
                continue
            source = self._sources.get(("assessment", binding["source_asset_id"]))
            _need(type(source) is AssessmentSQLiteSource and all(item["run_id"] == source.run_id for item in selected),
                  "ASSET_COMPARISON_SOURCE_UNAVAILABLE")
            rows = read_assessment_comparison(source, selected)
            result.extend(row for row in rows if row["origin"] in accepted)
            _need(len(result) <= MAX_ROWS, "ASSET_COMPARISON_SOURCE_UNAVAILABLE")
            pending = [item for item in pending if item not in selected]
        _need(not pending, "ASSET_COMPARISON_SOURCE_UNAVAILABLE")
        return result

    def overview(self, origin: str = "measured") -> dict:
        _filter(origin)
        details = [self.detail(identity, origin) for identity in sorted(self.asset_ids)]
        assets = [{**{k: v for k, v in d["asset"].items() if k != "registration_basis"},
                   "origin": d["origin"], "counts": d["counts"], "source_status": d["source_status"]} for d in details]
        return {"schema_version": 1, "scope": SCOPE, "origin_filter": origin, "assets": assets,
            "origin": _summary(d["origin"] for d in details if sum(d["counts"].values()) > 0),
            "counts": {"assets": len(assets), **{key: sum(d["counts"][key] for d in details) for key in
                ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references")}},
            "source_status": [row for d in details for row in d["source_status"]],
            "actions_created": 0, "approval_requests": [], "model_executed": False}


def export_curated_manifest(*, assets: Iterable[dict], bindings: Iterable[dict], source_configs: Iterable[dict]) -> dict:
    """Return a manifest value for trusted local storage; this function writes nothing."""
    result = {"schema_version": 1, "scope": SCOPE, "assets": deepcopy(list(assets)),
              "bindings": deepcopy(list(bindings)), "sources": deepcopy(list(source_configs))}
    _need(len(json.dumps(result, ensure_ascii=False).encode("utf-8")) <= MAX_JSON_BYTES)
    return result


def load_trusted_registry(manifest_path: Path, *, roots: dict[str, Path],
                          soc_sources: Iterable[SOCAssetSource] = ()) -> IntegratedAssetRegistry:
    """Load one explicit local manifest; producer roots are launcher-owned.

    The path and roots must never be accepted from an HTTP request. This loader
    does not discover files, choose a 'latest' run, or infer measurement origin.
    SOC details must come from the existing source admission via soc_sources.
    """
    try:
        _need(isinstance(manifest_path, Path) and type(roots) is dict and set(roots) <= PRODUCERS)
        raw = _read_manifest(manifest_path)
        manifest = _json(raw)
        _need(set(manifest) == {"schema_version", "scope", "assets", "bindings", "sources"} and
              manifest["schema_version"] == 1 and manifest["scope"] == SCOPE)
        sources = list(soc_sources)
        for config in _rows(manifest["sources"]):
            _need(type(config) is dict and config.get("producer") in {"assessment", "patch"})
            producer = config["producer"]
            common = {"producer", "format", "source_asset_id", "origin", "provenance_basis", "pin"}
            allowed = common | ({"run_id"} if producer == "assessment" else {"vex_pin"})
            _need(set(config) <= allowed and common <= set(config) and producer in roots)
            pin = SourcePin(**config["pin"])
            values = {"root": roots[producer], "source_asset_id": config["source_asset_id"],
                      "origin": config["origin"], "provenance_basis": config["provenance_basis"]}
            if producer == "assessment":
                _need(config["format"] == "assessment_sqlite" and "run_id" in config)
                sources.append(AssessmentSQLiteSource(pin=pin, run_id=config["run_id"], **values))
            else:
                _need(config["format"] == "patch_state")
                vex_pin = SourcePin(**config["vex_pin"]) if config.get("vex_pin") is not None else None
                sources.append(PatchAssetSource(state_pin=pin, vex_pin=vex_pin, **values))
        return IntegratedAssetRegistry(assets=_rows(manifest["assets"], 256),
                                       bindings=_rows(manifest["bindings"]), sources=sources)
    except Exception:  # noqa: BLE001 - Configuration failures must not reflect private source data.
        raise IntegratedAssetError("ASSET_TRUSTED_REGISTRY_REJECTED") from None
