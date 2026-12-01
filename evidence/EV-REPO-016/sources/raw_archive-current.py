"""ADR-015 filesystem packages for exact reader inputs, not a live ECS store.

create() makes a NEW writable run; its add()/finalize() methods write new files.
Finalized/open_sealed packages are read-only through this API, not filesystem WORM.
No explicit network clients, source-file writes or chmod. Windows drive-letter
syntax does not prove a drive is unmapped; actual root inspection is still required.
On Windows a caller must actually verify NTFS ACLs through permission_guard;
0600/0700 mode arguments alone are never treated as ACL verification.
Policy guards are trusted, local verification callbacks, not implemented DLP/RBAC.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analyzer.evidence import RawEventEvidence

PermissionGuard = Callable[[Path, str, int], bool]
PolicyGuard = Callable[[str, Mapping[str, Any], bytes | None], bool]


class ArchiveError(ValueError):
    """Fixed error codes; never include original content in errors."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise ArchiveError(code)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(raw: bytes) -> dict[str, Any]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "DUPLICATE_MANIFEST_KEY")
            result[key] = value
        return result
    def invalid(_):
        raise ArchiveError("NONFINITE_MANIFEST_VALUE")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                       parse_constant=invalid)
    _need(type(value) is dict, "MANIFEST_OBJECT_REQUIRED")
    return value


def _encode(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=True, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _meta(s: os.stat_result) -> dict[str, int]:
    metadata = {"device": s.st_dev, "inode": s.st_ino, "byte_length": s.st_size,
                "uid": s.st_uid, "gid": s.st_gid, "mode": stat.S_IMODE(s.st_mode),
                "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns,
                "link_count": s.st_nlink}
    if hasattr(s, "st_birthtime_ns"):
        metadata["birthtime_ns"] = s.st_birthtime_ns
    return metadata


def _plain(s: os.stat_result) -> bool:
    return not stat.S_ISLNK(s.st_mode) and not (
        getattr(s, "st_file_attributes", 0) & 0x400)  # Windows reparse point.


def _same_named_fd(fd_stat: os.stat_result, named_stat: os.stat_result) -> bool:
    if not (_plain(fd_stat) and _plain(named_stat) and
            stat.S_ISREG(fd_stat.st_mode) and stat.S_ISREG(named_stat.st_mode)):
        return False
    descriptor, named = _meta(fd_stat), _meta(named_stat)
    if os.name == "nt":
        # Observed Windows fstat/lstat ctime semantics differ; retain both below.
        # Same-API comparisons still include ctime, as do all POSIX comparisons.
        descriptor.pop("ctime_ns")
        named.pop("ctime_ns")
    return descriptor == named


@dataclass(frozen=True)
class ArchivePolicy:
    """Explicit caller decision for these committed bytes, not a DLP result.

    This module accepts PUBLIC/INTERNAL only. CONFIDENTIAL/RESTRICTED or unknown
    inputs need their approved policy handling elsewhere; they are not retained.
    Guards must validate metadata too, including caller-supplied source references.
    """
    classification: str
    review_reference: str
    allow_store_original: bool = False
    allow_export_original: bool = False


@dataclass(frozen=True)
class ArchiveSeal:
    """Keep this receipt outside the package as the trusted manifest commitment."""
    run_id: str
    run_device: int
    run_inode: int
    records_device: int
    records_inode: int
    manifest_sha256: str
    manifest_bytes: int
    seal_sha256: str
    seal_bytes: int


class RawArchive:
    """One local package; no automatic upstream or runtime-origin attestation.

    STORE guards receive metadata and bytes before persistence. RESOLVE guards
    authorize before raw reads; RELEASE guards receive verified bytes before any
    resolve/export returns them. Returning True is an external caller attestation,
    not evidence this module performed classification, DLP, masking or RBAC.
    """

    @classmethod
    def _setup(cls, root: Path | str, run_id: str, *, policy: ArchivePolicy | None,
               policy_guard: PolicyGuard | None,
               permission_guard: PermissionGuard | None,
               max_record_bytes: int = 1024 * 1024,
               max_total_bytes: int = 8 * 1024 * 1024,
               max_records: int = 128, max_manifest_bytes: int = 1024 * 1024):
        _need(isinstance(policy, ArchivePolicy) and
              policy.classification in {"PUBLIC", "INTERNAL"} and
              type(policy.allow_store_original) is bool and
              type(policy.allow_export_original) is bool and
              isinstance(policy.review_reference, str) and
              1 <= len(policy.review_reference) <= 256 and
              callable(policy_guard), "EXPLICIT_REVIEWED_POLICY_REQUIRED")
        _need(os.name != "nt" or callable(permission_guard),
              "ACTUAL_WINDOWS_ACL_GUARD_REQUIRED")
        _need(type(run_id) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", run_id)
              is not None, "SAFE_NEW_RUN_ID_REQUIRED")
        limits = (max_record_bytes, max_total_bytes, max_records, max_manifest_bytes)
        _need(all(type(v) is int and v > 0 for v in limits) and
              max_record_bytes <= max_total_bytes <= 64 * 1024 * 1024 and
              max_records <= 4096 and max_manifest_bytes <= 4 * 1024 * 1024,
              "BOUNDED_ARCHIVE_LIMITS_REQUIRED")
        self = cls.__new__(cls)
        self.root = Path(root)
        _need(self.root.is_absolute() and ".." not in self.root.parts,
              "EXPLICIT_ABSOLUTE_PRIVATE_ROOT_REQUIRED")
        if os.name == "nt":
            # Reject UNC/device namespaces before the first lstat or ACL callback.
            # This lexical guard alone is not a mapped-drive/local-volume proof.
            _need(re.fullmatch(r"[A-Za-z]:", self.root.drive) is not None and
                  self.root.root == "\\" and self.root.anchor == self.root.drive + "\\",
                  "NORMAL_ABSOLUTE_WINDOWS_DRIVE_ROOT_REQUIRED")
        self.run_id, self.run = run_id, self.root / run_id
        self.records = self.run / "records"
        self.policy, self.policy_guard = policy, policy_guard
        self.permission_guard = permission_guard
        self.limits = dict(zip(("record_bytes", "total_bytes", "records", "manifest_bytes"), limits))
        self._ids: dict[Path, tuple[int, int]] = {}
        self._entries: dict[str, list[dict[str, Any]]] = {}
        self._count = self._total = 0
        self._seal: ArchiveSeal | None = None
        self._failed = False
        self._lock = threading.RLock()
        self._directory(self.root)
        return self

    @classmethod
    def create(cls, root: Path | str, run_id: str, **options) -> RawArchive:
        self = cls._setup(root, run_id, **options)
        _need(self.policy.allow_store_original is True, "ORIGINAL_STORAGE_NOT_APPROVED")
        # No reuse or adoption of old/partial runs. Preserve partial output on failure.
        os.mkdir(self.run, 0o700)
        created = self.run.lstat()
        _need(_plain(created) and stat.S_ISDIR(created.st_mode), "NEW_RUN_DIRECTORY_REQUIRED")
        self._ids[self.run] = (created.st_dev, created.st_ino)
        self._directory(self.run)
        os.mkdir(self.records, 0o700)
        created = self.records.lstat()
        _need(_plain(created) and stat.S_ISDIR(created.st_mode), "NEW_RECORD_DIRECTORY_REQUIRED")
        self._ids[self.records] = (created.st_dev, created.st_ino)
        self._directory(self.records)
        self._check_dirs()
        return self

    @classmethod
    def open_sealed(cls, root: Path | str, run_id: str, seal: ArchiveSeal,
                    **options) -> RawArchive:
        self = cls._setup(root, run_id, **options)
        self._directory(self.run)
        self._directory(self.records)
        self._seal = seal
        self._manifest(seal)
        return self

    def _permission(self, path: Path, kind: str, mode: int) -> None:
        s = path.lstat()
        if os.name != "nt":
            _need(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == mode,
                  "PRIVATE_POSIX_OWNER_MODE_REQUIRED")
        if self.permission_guard is not None:
            try:
                accepted = self.permission_guard(path, kind, mode)
            except Exception:  # noqa: BLE001 - Hide arbitrary details from trusted callbacks.
                raise ArchiveError("PERMISSION_GUARD_DID_NOT_VERIFY") from None
            _need(accepted is True, "PERMISSIONS_NOT_VERIFIED")

    def _directory(self, path: Path) -> None:
        for ancestor in [*reversed(path.parents), path]:
            s = ancestor.lstat()
            _need(_plain(s) and stat.S_ISDIR(s.st_mode), "UNSAFE_DIRECTORY_ANCESTOR")
        s = path.lstat()
        identity = (s.st_dev, s.st_ino)
        _need(s.st_ino > 0 and self._ids.get(path, identity) == identity,
              "ARCHIVE_DIRECTORY_IDENTITY_CHANGED")
        self._permission(path, "directory", 0o700)
        after = path.lstat()
        _need(_plain(after) and stat.S_ISDIR(after.st_mode) and
              (after.st_dev, after.st_ino) == identity, "DIRECTORY_GUARD_RACE")
        self._ids[path] = identity

    def _check_dirs(self) -> None:
        for path in (self.root, self.run, self.records):
            self._directory(path)

    def _path(self, relative: str) -> Path:
        _need(type(relative) is str and
              re.fullmatch(r"(?:records/r-[0-9]{6}\.raw|manifest\.json|seal\.json)", relative)
              is not None, "OWNED_RELATIVE_ARTIFACT_REQUIRED")
        path = self.run / relative
        _need(path.is_relative_to(self.run), "ARTIFACT_OUTSIDE_PACKAGE")
        return path

    def _guard(self, action: str, descriptor: Mapping[str, Any], raw: bytes | None) -> None:
        context = {"classification": self.policy.classification,
                   "review_reference": self.policy.review_reference,
                   "record": copy.deepcopy(dict(descriptor))}
        try:
            accepted = self.policy_guard(action, context, raw)
        except Exception:  # noqa: BLE001 - Hide arbitrary details from trusted callbacks.
            raise ArchiveError("POLICY_GUARD_DID_NOT_VERIFY") from None
        _need(accepted is True, "POLICY_NOT_VERIFIED")

    def _write(self, relative: str, raw: bytes) -> dict[str, Any]:
        self._check_dirs()
        path = self._path(relative)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            before = os.fstat(stream.fileno())
            named_before = path.lstat()
            _need(_plain(before) and stat.S_ISREG(before.st_mode) and
                  before.st_nlink == 1 and before.st_ino > 0 and before.st_size == 0 and
                  _same_named_fd(before, named_before),
                  "NEW_REGULAR_ARTIFACT_REQUIRED")
            # On Windows this must verify inherited ACLs while the file is EMPTY.
            self._permission(path, "file", 0o600)
            guarded = os.fstat(stream.fileno())
            named_guarded = path.lstat()
            _need(_meta(before) == _meta(guarded) and
                  _meta(named_before) == _meta(named_guarded) and
                  _same_named_fd(guarded, named_guarded),
                  "EMPTY_FILE_GUARD_RACE")
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            after = os.fstat(stream.fileno())
            created_identity = {key: value for key, value in _meta(before).items()
                                if key not in {"byte_length", "mtime_ns", "ctime_ns"}}
            _need(after.st_size == len(raw) and
                  all(_meta(after).get(key) == value for key, value in created_identity.items()) and
                  _same_named_fd(after, path.lstat()),
                  "ARTIFACT_WRITE_IDENTITY_CHANGED")
        self._permission(path, "file", 0o600)
        self._check_dirs()
        stored, metadata = self._read(relative, len(raw))
        _need(stored == raw and
              all(metadata.get(key) == value for key, value in _meta(after).items()),
              "EXACT_ARTIFACT_READBACK_FAILED")
        return {"relative_path": relative, "byte_length": len(raw),
                "sha256": _sha(raw), "hash_scope": "WHOLE_ARTIFACT_FILE",
                "metadata": metadata}

    def _read(self, relative: str, limit: int) -> tuple[bytes, dict[str, int]]:
        self._check_dirs()
        path = self._path(relative)
        s = path.lstat()
        _need(_plain(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_ino > 0 and
              0 <= s.st_size <= limit, "BOUNDED_REGULAR_ARTIFACT_REQUIRED")
        self._permission(path, "file", 0o600)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            _need(_same_named_fd(before, s),
                  "ARTIFACT_OPEN_RACE")
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            named_after = path.lstat()
            _need(_meta(before) == _meta(after) and _meta(s) == _meta(named_after) and
                  _same_named_fd(after, named_after) and
                  len(raw) == before.st_size <= limit, "ARTIFACT_READ_RACE_OR_BOUND")
        self._check_dirs()
        return raw, {**_meta(after), "path_ctime_ns": named_after.st_ctime_ns}

    def add(self, evidence: RawEventEvidence, *, source_type: str,
            upstream_reference: Mapping[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            _need(not self._failed and self._seal is None, "PACKAGE_NOT_OPEN_FOR_NEW_RECORDS")
            _need(self.policy.allow_store_original is True and
                  isinstance(evidence, RawEventEvidence), "REVIEWED_RAW_EVIDENCE_REQUIRED")
            evidence.validate_bytes_and_reference()
            raw = evidence.original.encode("utf-8", errors="strict")
            _need(0 < len(raw) <= self.limits["record_bytes"] and
                  self._total + len(raw) <= self.limits["total_bytes"] and
                  self._count < self.limits["records"], "ARCHIVE_RECORD_BUDGET")
            _need(type(source_type) is str and
                  re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", source_type) is not None,
                  "EXPLICIT_SOURCE_TYPE_REQUIRED")
            ref = "sha256:" + evidence.sha256
            observation = {"observation_id": f"{self.run_id}:{self._count + 1:06d}",
                           "record_sha256": evidence.sha256,
                           "record_byte_length": len(raw),
                           "record_hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING",
                           "source_type": source_type,
                           "input_reference": {"basis": "READER_SUPPLIED_NOT_REOBSERVED_BY_ARCHIVE",
                                               "hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING",
                                               "whole_source_file_sha256": None,
                                               **evidence.model_dump(exclude_none=False)},
                           "upstream_reference": {"verification_status": "NOT VERIFIED",
                                                  "caller_supplied": dict(upstream_reference or {})}}
            # Make an independent, finite JSON metadata copy before policy review.
            encoded = _encode(observation)
            _need(len(encoded) <= 16384, "RECORD_REFERENCE_METADATA_BOUND")
            observation = _json(encoded)
            self._guard("STORE", observation, raw)
            try:
                artifact = self._write(f"records/r-{self._count + 1:06d}.raw", raw)
                observation["retained_artifact"] = artifact
                observation["retained_reference_basis"] = "LOCAL_ARCHIVE_STABLE_FD_READBACK"
                # One record per artifact: scopes remain separate even when hashes equal.
                _need(artifact["sha256"] == evidence.sha256, "RETAINED_RECORD_HASH_DIFFERS")
                self._entries.setdefault(ref, []).append(observation)
                self._count += 1
                self._total += len(raw)
            except BaseException:
                self._failed = True
                raise
            return {"raw_event_ref": ref, "observation_id": observation["observation_id"],
                    "retained_artifact": copy.deepcopy(artifact),
                    "scope": "LOCAL_INPUT_BYTES_AND_RETAINED_COPY_ONLY"}

    def finalize(self) -> ArchiveSeal:
        with self._lock:
            _need(not self._failed and self._seal is None and self._count > 0,
                  "NONEMPTY_UNSEALED_PACKAGE_REQUIRED")
            manifest = {"manifest_version": 1, "run_id": self.run_id,
                        "scope": "LOCAL_INPUT_BYTES_AND_RETAINED_COPY_ONLY",
                        "classification": self.policy.classification,
                        "policy_review_reference": self.policy.review_reference,
                        "record_count": self._count, "total_record_bytes": self._total,
                        "limits": self.limits, "records": self._entries,
                        "upstream_identity_or_runtime_gate_verified": False}
            raw = _encode(manifest)
            _need(len(raw) <= self.limits["manifest_bytes"], "MANIFEST_BYTE_BOUND")
            try:
                for observations in self._entries.values():
                    for observation in observations:
                        artifact = observation["retained_artifact"]
                        retained, metadata = self._read(artifact["relative_path"],
                                                        observation["record_byte_length"])
                        _need(metadata == artifact["metadata"] and
                              _sha(retained) == observation["record_sha256"],
                              "PRESEAL_RECORD_COMMITMENT_DIFFERS")
                m = self._write("manifest.json", raw)
                seal_raw = _encode({"seal_version": 1, "run_id": self.run_id,
                                    "manifest": m})
                _need(len(seal_raw) <= self.limits["manifest_bytes"], "SEAL_BYTE_BOUND")
                s = self._write("seal.json", seal_raw)
                rid, did = self._ids[self.run], self._ids[self.records]
                self._seal = ArchiveSeal(self.run_id, *rid, *did, m["sha256"],
                                         len(raw), s["sha256"], len(seal_raw))
                self._manifest(self._seal)
            except BaseException:
                self._failed = True
                raise
            return self._seal

    def _manifest(self, expected: ArchiveSeal) -> dict[str, Any]:
        _need(isinstance(expected, ArchiveSeal) and expected == self._seal and
              expected.run_id == self.run_id and
              all(type(v) is int and v >= 0 for v in
                  (expected.run_device, expected.records_device)) and
              all(type(v) is int and v > 0 for v in
                  (expected.run_inode, expected.records_inode,
                   expected.manifest_bytes, expected.seal_bytes)) and
              expected.manifest_bytes <= self.limits["manifest_bytes"] and
              expected.seal_bytes <= self.limits["manifest_bytes"] and
              all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v)
                  for v in (expected.manifest_sha256, expected.seal_sha256)),
              "TRUSTED_EXTERNAL_SEAL_REQUIRED")
        self._check_dirs()
        _need(self._ids[self.run] == (expected.run_device, expected.run_inode) and
              self._ids[self.records] == (expected.records_device, expected.records_inode),
              "SEALED_PACKAGE_DIRECTORY_CHANGED")
        raw, _ = self._read("seal.json", expected.seal_bytes)
        _need(len(raw) == expected.seal_bytes and _sha(raw) == expected.seal_sha256,
              "SEAL_COMMITMENT_DIFFERS")
        seal = _json(raw)
        _need(seal.get("seal_version") == 1 and seal.get("run_id") == self.run_id and
              seal["manifest"]["relative_path"] == "manifest.json" and
              seal["manifest"]["sha256"] == expected.manifest_sha256 and
              seal["manifest"]["byte_length"] == expected.manifest_bytes,
              "SEALED_MANIFEST_DESCRIPTOR_DIFFERS")
        raw, metadata = self._read("manifest.json", expected.manifest_bytes)
        _need(len(raw) == expected.manifest_bytes and _sha(raw) == expected.manifest_sha256
              and metadata == seal["manifest"]["metadata"], "MANIFEST_COMMITMENT_DIFFERS")
        manifest = _json(raw)
        _need(manifest.get("manifest_version") == 1 and
              manifest.get("run_id") == self.run_id and
              manifest.get("classification") == self.policy.classification and
              type(manifest.get("record_count")) is int and
              0 < manifest["record_count"] <= self.limits["records"] and
              type(manifest.get("total_record_bytes")) is int and
              0 < manifest["total_record_bytes"] <= self.limits["total_bytes"] and
              type(manifest.get("records")) is dict, "BOUNDED_SEALED_MANIFEST_REQUIRED")
        observations = [o for rows in manifest["records"].values() for o in rows]
        _need(len(observations) == manifest["record_count"] and
              len({o["observation_id"] for o in observations}) == len(observations) and
              sum(o["record_byte_length"] for o in observations) == manifest["total_record_bytes"],
              "MANIFEST_OBSERVATION_COUNTS_DIFFER")
        return manifest

    def _observation(self, ref: str, observation_id: str,
                     expected_seal: ArchiveSeal) -> dict[str, Any]:
        _need(not self._failed, "FAILED_PARTIAL_PACKAGE_NOT_ADOPTED")
        _need(type(ref) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", ref) is not None,
              "ADR015_DIGEST_KEYWORD_REQUIRED")
        manifest = self._manifest(expected_seal)
        rows = [o for o in manifest["records"].get(ref, [])
                if o["observation_id"] == observation_id]
        _need(len(rows) == 1, "EXACT_OBSERVATION_REQUIRED")
        row = rows[0]
        _need(row["record_sha256"] == ref[7:] and
              type(row["record_byte_length"]) is int and
              0 < row["record_byte_length"] <= self.limits["record_bytes"] and
              row["retained_artifact"]["sha256"] == ref[7:] and
              row["retained_artifact"]["byte_length"] == row["record_byte_length"],
              "SEALED_RECORD_COMMITMENT_DIFFERS")
        return row

    def resolve(self, ref: str, observation_id: str, *,
                expected_seal: ArchiveSeal) -> bytes:
        with self._lock:
            _need(not self._failed and self.policy.allow_export_original is True,
                  "ORIGINAL_RELEASE_NOT_APPROVED")
            row = self._observation(ref, observation_id, expected_seal)
            self._guard("RESOLVE", row, None)
            artifact = row["retained_artifact"]
            raw, metadata = self._read(artifact["relative_path"], row["record_byte_length"])
            _need(metadata == artifact["metadata"] and len(raw) == row["record_byte_length"]
                  and _sha(raw) == row["record_sha256"] == artifact["sha256"],
                  "ORIGINAL_RECORD_BYTES_OR_METADATA_DIFFER")
            raw.decode("utf-8", errors="strict")
            self._guard("RELEASE", row, raw)
            return raw

    def export_event(self, ref: str, observation_id: str, *,
                     expected_seal: ArchiveSeal,
                     include_original: bool = False) -> dict[str, Any]:
        """Explicit field fragment + receipt; not a complete UnifiedSecurityEvent.

        No default raw exposure. include_original is not authorization; guards and
        allow_export_original must also approve before original bytes are read.
        """
        with self._lock:
            _need(type(include_original) is bool, "EXPLICIT_EXPORT_CHOICE_REQUIRED")
            row = self._observation(ref, observation_id, expected_seal)
            self._guard("EXPORT_METADATA", row, None)
            fields: dict[str, Any] = {"aegis": {"raw_event_ref": ref}}
            if include_original:
                raw = self.resolve(ref, observation_id, expected_seal=expected_seal)
                fields["event"] = {"original": raw.decode("utf-8", errors="strict")}
            return {"ecs_field_fragment": fields,
                    "retained_evidence_receipt": {"run_id": self.run_id,
                        "manifest_sha256": expected_seal.manifest_sha256,
                        "seal_sha256": expected_seal.seal_sha256,
                        "observation_id": observation_id,
                        "retained_artifact": copy.deepcopy(row["retained_artifact"])},
                    "scope": "EXPLICIT_RAW_FIELD_EXPORT_NOT_UNIFIED_EVENT_OR_ELK_ACCEPTANCE"}
