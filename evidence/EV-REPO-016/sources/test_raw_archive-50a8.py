"""SYNTHETIC local archive contracts; fake permission guards are NOT NTFS proof.

Only pytest temporary packages are written. No guest/API/engine/provider is used,
and no five-parser, production ingest, WORM or complete ECS acceptance is claimed.
"""

import dataclasses
import hashlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzer.evidence import RawEventEvidence
from analyzer.raw_archive import ArchiveError, ArchivePolicy, RawArchive
from analyzer import raw_archive


RAW = ' {"synthetic":true,"text":"증적🙂"} \r\n'.encode("utf-8")


@pytest.fixture
def private_root(tmp_path):
    root = tmp_path / "synthetic-private-root"
    root.mkdir(mode=0o700)
    return root


def approved_policy(**changes):
    values = dict(classification="INTERNAL", review_reference="SYNTHETIC-TEST-POLICY",
                  allow_store_original=True, allow_export_original=True)
    values.update(changes)
    return ArchivePolicy(**values)


def fake_permissions(_path, _kind, _mode):
    """A test double only; never label this callback actual ACL verification."""
    return True


def fake_policy(_action, _context, _raw):
    return True


def create(root, run="synthetic-run", **changes):
    options = dict(policy=approved_policy(), policy_guard=fake_policy,
                   permission_guard=fake_permissions)
    options.update(changes)
    return RawArchive.create(root, run, **options)


def input_evidence(raw=RAW, offset=17):
    return RawEventEvidence.from_bytes(raw, source_path="synthetic-input.json",
                                       byte_offset=offset, source_device=7, source_inode=9)


def stat_proxy(value, **changes):
    keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_uid", "st_gid", "st_nlink",
            "st_mtime_ns", "st_ctime_ns", "st_birthtime_ns", "st_file_attributes")
    fields = {key: getattr(value, key) for key in keys if hasattr(value, key)}
    return SimpleNamespace(**{**fields, **changes})


def sealed(root, **changes):
    archive = create(root, **changes)
    receipt = archive.add(input_evidence(), source_type="suricata_eve")
    return archive, receipt, archive.finalize()


def test_windows_cross_api_ctime_difference_is_narrow_and_posix_ctime_stays_strict(monkeypatch):
    observed = SimpleNamespace(st_dev=7, st_ino=11, st_mode=stat.S_IFREG | 0o600,
                               st_size=30, st_uid=0, st_gid=0, st_nlink=1,
                               st_mtime_ns=1000, st_ctime_ns=2000, st_birthtime_ns=500,
                               st_file_attributes=0)
    named = stat_proxy(observed, st_ctime_ns=500)
    monkeypatch.setattr(raw_archive, "os", SimpleNamespace(name="nt"))
    assert raw_archive._same_named_fd(observed, named)
    for field in ("st_dev", "st_ino", "st_size", "st_uid", "st_gid", "st_nlink",
                  "st_mtime_ns", "st_birthtime_ns"):
        assert not raw_archive._same_named_fd(observed, stat_proxy(named, **{field: getattr(named, field) + 1}))
    assert not raw_archive._same_named_fd(observed, stat_proxy(named, st_mode=stat.S_IFREG | 0o644))
    assert not raw_archive._same_named_fd(observed, stat_proxy(named, st_file_attributes=0x400))
    monkeypatch.setattr(raw_archive, "os", SimpleNamespace(name="posix"))
    assert not raw_archive._same_named_fd(observed, named)


def test_same_fd_ctime_change_during_read_is_still_refused(private_root, monkeypatch):
    archive, receipt, _ = sealed(private_root)
    relative = receipt["retained_artifact"]["relative_path"]
    inode = (archive.run / relative).stat().st_ino
    original = os.fstat
    observations = []

    def changed_after_read(fd):
        value = original(fd)
        if value.st_ino == inode:
            observations.append(value)
            if len(observations) >= 2:
                return stat_proxy(value, st_ctime_ns=value.st_ctime_ns + 1)
        return value

    monkeypatch.setattr(raw_archive.os, "fstat", changed_after_read)
    with pytest.raises(ArchiveError, match="ARTIFACT_READ_RACE_OR_BOUND"):
        archive._read(relative, len(RAW))
    assert len(observations) == 2


def test_same_path_ctime_change_during_read_is_still_refused(private_root, monkeypatch):
    archive, receipt, _ = sealed(private_root)
    relative = receipt["retained_artifact"]["relative_path"]
    target = archive.run / relative
    original = Path.lstat
    observations = []

    def changed_after_read(path, *args, **kwargs):
        value = original(path, *args, **kwargs)
        if path == target:
            observations.append(value)
            if len(observations) >= 3:
                return stat_proxy(value, st_ctime_ns=value.st_ctime_ns + 1)
        return value

    monkeypatch.setattr(Path, "lstat", changed_after_read)
    with pytest.raises(ArchiveError, match="ARTIFACT_READ_RACE_OR_BOUND"):
        archive._read(relative, len(RAW))
    assert len(observations) == 3


def test_same_fd_ctime_change_across_empty_file_guard_is_refused(private_root, monkeypatch):
    guarded = False

    def file_guard(_path, kind, _mode):
        nonlocal guarded
        if kind == "file":
            guarded = True
        return True

    archive = create(private_root, permission_guard=file_guard)
    original = os.fstat

    def changed_after_guard(fd):
        value = original(fd)
        return stat_proxy(value, st_ctime_ns=value.st_ctime_ns + 1) if guarded else value

    monkeypatch.setattr(raw_archive.os, "fstat", changed_after_guard)
    with pytest.raises(ArchiveError, match="EMPTY_FILE_GUARD_RACE"):
        archive.add(input_evidence(), source_type="test_record")
    assert (archive.records / "r-000001.raw").read_bytes() == b""


def test_same_path_ctime_change_across_empty_file_guard_is_refused(private_root, monkeypatch):
    guarded = False

    def file_guard(_path, kind, _mode):
        nonlocal guarded
        if kind == "file":
            guarded = True
        return True

    archive = create(private_root, permission_guard=file_guard)
    target = archive.records / "r-000001.raw"
    original = Path.lstat

    def changed_after_guard(path, *args, **kwargs):
        value = original(path, *args, **kwargs)
        return stat_proxy(value, st_ctime_ns=value.st_ctime_ns + 1) if guarded and path == target else value

    monkeypatch.setattr(Path, "lstat", changed_after_guard)
    with pytest.raises(ArchiveError, match="EMPTY_FILE_GUARD_RACE"):
        archive.add(input_evidence(), source_type="test_record")
    assert target.read_bytes() == b""


@pytest.mark.parametrize("policy", [None, approved_policy(classification="UNKNOWN"),
                                    approved_policy(classification="CONFIDENTIAL"),
                                    approved_policy(classification="RESTRICTED"),
                                    approved_policy(allow_store_original=1),
                                    approved_policy(review_reference="")])
def test_unreviewed_or_unknown_policy_rejects_before_new_run(private_root, policy):
    with pytest.raises(ArchiveError, match="EXPLICIT_REVIEWED_POLICY_REQUIRED"):
        create(private_root, policy=policy)
    assert list(private_root.iterdir()) == []


def test_explicit_storage_denial_and_missing_policy_guard_do_not_create_run(private_root):
    for changes, reason in [({"policy": approved_policy(allow_store_original=False)}, "ORIGINAL_STORAGE_NOT_APPROVED"),
                            ({"policy_guard": None}, "EXPLICIT_REVIEWED_POLICY_REQUIRED")]:
        with pytest.raises(ArchiveError, match=reason):
            create(private_root, **changes)
        assert list(private_root.iterdir()) == []


def test_windows_requires_explicit_permission_callback_before_io(private_root, monkeypatch):
    monkeypatch.setattr(raw_archive, "os", SimpleNamespace(name="nt"))
    with pytest.raises(ArchiveError, match="ACTUAL_WINDOWS_ACL_GUARD_REQUIRED"):
        create(private_root, permission_guard=None)
    assert list(private_root.iterdir()) == []


def test_windows_unc_and_device_paths_are_refused_before_filesystem_observation(monkeypatch):
    """Use only pathname parsing; never probe an actual UNC/device target."""
    observations = []

    def no_filesystem_observation(*_args, **_kwargs):
        observations.append(True)
        raise AssertionError("UNAPPROVED_PATH_WAS_OBSERVED")

    monkeypatch.setattr(raw_archive, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(Path, "lstat", no_filesystem_observation)
    for root in (r"\\server\share\root", r"\\?\C:\private", r"\\.\C:\private", "//server/share/root"):
        with pytest.raises(ArchiveError):
            create(root)
    assert observations == []


def test_root_permission_guard_denies_before_run_creation_and_hides_exception(private_root):
    for guard in (lambda *_: False, lambda *_: 1):
        with pytest.raises(ArchiveError, match="PERMISSIONS_NOT_VERIFIED"):
            create(private_root, permission_guard=guard)
        assert list(private_root.iterdir()) == []

    def unavailable(*_):
        raise RuntimeError("PRIVATE_PERMISSION_DIAGNOSTIC")

    with pytest.raises(ArchiveError, match="PERMISSION_GUARD_DID_NOT_VERIFY") as caught:
        create(private_root, permission_guard=unavailable)
    assert "PRIVATE_PERMISSION_DIAGNOSTIC" not in str(caught.value)
    assert list(private_root.iterdir()) == []


def test_store_guard_sees_exact_bytes_and_denies_before_record_creation(private_root):
    seen = []

    def deny(action, context, raw):
        seen.append((action, context, raw))
        return False

    archive = create(private_root, policy_guard=deny)
    with pytest.raises(ArchiveError, match="POLICY_NOT_VERIFIED"):
        archive.add(input_evidence(), source_type="suricata_eve")
    assert len(seen) == 1 and seen[0][0] == "STORE" and seen[0][2] == RAW
    assert seen[0][1]["classification"] == "INTERNAL"
    assert list(archive.records.iterdir()) == []


def test_permission_guard_checks_empty_file_before_any_original_write(private_root):
    observed = []

    def empty_file_denied(path, kind, mode):
        observed.append((kind, mode, path.stat().st_size))
        return kind != "file"

    archive = create(private_root, permission_guard=empty_file_denied)
    with pytest.raises(ArchiveError, match="PERMISSIONS_NOT_VERIFIED"):
        archive.add(input_evidence(), source_type="suricata_eve")
    partial = archive.records / "r-000001.raw"
    assert partial.exists() and partial.read_bytes() == b""
    assert ("file", 0o600, 0) in observed
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
    with pytest.raises(ArchiveError, match="PACKAGE_NOT_OPEN_FOR_NEW_RECORDS"):
        archive.add(input_evidence(), source_type="suricata_eve")


def test_store_guard_exception_is_fixed_error_and_original_is_not_persisted(private_root):
    def broken(*_):
        raise RuntimeError("DO_NOT_LOG_PRIVATE_ORIGINAL")

    archive = create(private_root, policy_guard=broken)
    with pytest.raises(ArchiveError, match="POLICY_GUARD_DID_NOT_VERIFY") as caught:
        archive.add(input_evidence(), source_type="suricata_eve")
    assert "DO_NOT_LOG_PRIVATE_ORIGINAL" not in str(caught.value)
    assert list(archive.records.iterdir()) == []


def test_exact_utf8_framing_roundtrip_and_reopen_read_only(private_root):
    archive, receipt, seal = sealed(private_root)
    assert archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal) == RAW
    assert seal.manifest_sha256 == hashlib.sha256((archive.run / "manifest.json").read_bytes()).hexdigest()
    assert seal.seal_sha256 == hashlib.sha256((archive.run / "seal.json").read_bytes()).hexdigest()
    reopened = RawArchive.open_sealed(private_root, archive.run_id, seal,
                                     policy=approved_policy(), policy_guard=fake_policy,
                                     permission_guard=fake_permissions)
    assert reopened.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal) == RAW
    with pytest.raises(ArchiveError, match="PACKAGE_NOT_OPEN_FOR_NEW_RECORDS"):
        reopened.add(input_evidence(), source_type="suricata_eve")


def test_export_defaults_to_digest_keyword_and_original_requires_opt_in(private_root):
    archive, receipt, seal = sealed(private_root)
    ref, oid = receipt["raw_event_ref"], receipt["observation_id"]
    default = archive.export_event(ref, oid, expected_seal=seal)
    assert default["ecs_field_fragment"] == {"aegis": {"raw_event_ref": "sha256:" + hashlib.sha256(RAW).hexdigest()}}
    assert "event" not in default["ecs_field_fragment"]
    exported = archive.export_event(ref, oid, expected_seal=seal, include_original=True)
    assert exported["ecs_field_fragment"]["event"]["original"].encode("utf-8") == RAW
    assert exported["scope"] == "EXPLICIT_RAW_FIELD_EXPORT_NOT_UNIFIED_EVENT_OR_ELK_ACCEPTANCE"
    with pytest.raises(ArchiveError, match="EXPLICIT_EXPORT_CHOICE_REQUIRED"):
        archive.export_event(ref, oid, expected_seal=seal, include_original=1)


def test_original_export_denial_still_allows_guarded_metadata_only(private_root):
    archive, receipt, seal = sealed(private_root, policy=approved_policy(allow_export_original=False))
    assert "event" not in archive.export_event(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal)["ecs_field_fragment"]
    with pytest.raises(ArchiveError, match="ORIGINAL_RELEASE_NOT_APPROVED"):
        archive.export_event(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal, include_original=True)


def test_resolve_policy_denial_precedes_reading_original_record(private_root, monkeypatch):
    archive, receipt, seal = sealed(private_root)
    original_read = archive._read
    read_records = []

    def observed_read(relative, limit):
        if relative.startswith("records/"):
            read_records.append(relative)
        return original_read(relative, limit)

    monkeypatch.setattr(archive, "_read", observed_read)
    archive.policy_guard = lambda action, *_: action != "RESOLVE"
    with pytest.raises(ArchiveError, match="POLICY_NOT_VERIFIED"):
        archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal)
    assert read_records == []


def test_release_guard_can_refuse_verified_bytes_before_return(private_root):
    archive, receipt, seal = sealed(private_root)
    observed = []

    def decision(action, context, raw):
        observed.append((action, raw))
        return action != "RELEASE"

    archive.policy_guard = decision
    with pytest.raises(ArchiveError, match="POLICY_NOT_VERIFIED"):
        archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal)
    assert observed == [("RESOLVE", None), ("RELEASE", RAW)]


def test_duplicate_record_bytes_retain_two_distinct_source_observations(private_root):
    archive = create(private_root)
    first = archive.add(input_evidence(offset=10), source_type="suricata_eve")
    second = archive.add(input_evidence(offset=900), source_type="wazuh_alert")
    seal = archive.finalize()
    assert first["raw_event_ref"] == second["raw_event_ref"]
    assert first["observation_id"] != second["observation_id"]
    assert first["retained_artifact"]["relative_path"] != second["retained_artifact"]["relative_path"]
    manifest = json.loads((archive.run / "manifest.json").read_bytes())
    rows = manifest["records"][first["raw_event_ref"]]
    assert manifest["record_count"] == 2 and manifest["total_record_bytes"] == 2 * len(RAW)
    assert [row["input_reference"]["byte_offset"] for row in rows] == [10, 900]
    for receipt in (first, second):
        assert archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal) == RAW


def test_record_artifact_whole_source_and_pcap_hash_scopes_are_not_conflated(private_root):
    archive = create(private_root)
    upstream = {"pcap_sha256": "a" * 64, "whole_source_file_sha256": "b" * 64}
    receipt = archive.add(input_evidence(), source_type="suricata_eve", upstream_reference=upstream)
    archive.finalize()
    row = json.loads((archive.run / "manifest.json").read_bytes())["records"][receipt["raw_event_ref"]][0]
    assert row["record_hash_scope"] == "INPUT_RECORD_BYTES_INCLUDING_FRAMING"
    assert row["input_reference"]["whole_source_file_sha256"] is None
    assert row["input_reference"]["basis"] == "READER_SUPPLIED_NOT_REOBSERVED_BY_ARCHIVE"
    assert row["retained_artifact"]["hash_scope"] == "WHOLE_ARTIFACT_FILE"
    assert row["retained_reference_basis"] == "LOCAL_ARCHIVE_STABLE_FD_READBACK"
    assert row["upstream_reference"] == {"verification_status": "NOT VERIFIED", "caller_supplied": upstream}
    assert receipt["raw_event_ref"] not in ("sha256:" + "a" * 64, "sha256:" + "b" * 64)


def test_caller_and_policy_context_mutation_cannot_rewrite_retained_manifest(private_root):
    upstream = {"nested": {"value": "before"}}

    def mutating_guard(_action, context, _raw):
        context["record"]["source_type"] = "altered-by-test-double"
        return True

    archive = create(private_root, policy_guard=mutating_guard)
    receipt = archive.add(input_evidence(), source_type="suricata_eve", upstream_reference=upstream)
    upstream["nested"]["value"] = "after"
    archive.finalize()
    row = json.loads((archive.run / "manifest.json").read_bytes())["records"][receipt["raw_event_ref"]][0]
    assert row["source_type"] == "suricata_eve"
    assert row["upstream_reference"]["caller_supplied"]["nested"]["value"] == "before"


@pytest.mark.parametrize("target", ["record", "manifest", "seal"])
def test_tampered_artifact_bytes_are_not_returned(private_root, target):
    archive, receipt, seal = sealed(private_root)
    path = {"record": archive.run / receipt["retained_artifact"]["relative_path"],
            "manifest": archive.run / "manifest.json", "seal": archive.run / "seal.json"}[target]
    raw = path.read_bytes()
    path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    with pytest.raises(ArchiveError):
        archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal)
    assert path.read_bytes() != raw  # Detection preserves failed bytes rather than repairing them.


def test_wrong_external_seal_hash_and_identity_are_not_adopted(private_root):
    archive, receipt, seal = sealed(private_root)
    for changed in (dataclasses.replace(seal, manifest_sha256="0" * 64),
                    dataclasses.replace(seal, seal_sha256="0" * 64),
                    dataclasses.replace(seal, run_inode=seal.run_inode + 1),
                    dataclasses.replace(seal, manifest_bytes=True)):
        with pytest.raises(ArchiveError):
            RawArchive.open_sealed(private_root, archive.run_id, changed,
                                   policy=approved_policy(), policy_guard=fake_policy,
                                   permission_guard=fake_permissions)
    assert archive.resolve(receipt["raw_event_ref"], receipt["observation_id"], expected_seal=seal) == RAW


def test_no_fallback_for_unknown_digest_observation_or_unsafe_artifact_path(private_root):
    archive, receipt, seal = sealed(private_root)
    for ref, oid in [("sha256:" + "0" * 64, receipt["observation_id"]),
                     (receipt["raw_event_ref"], "unknown-observation"),
                     ("../outside", receipt["observation_id"])]:
        with pytest.raises(ArchiveError):
            archive.resolve(ref, oid, expected_seal=seal)
    for path in ("../outside", "records/../seal.json", "records/r-000001.raw/extra", "/absolute"):
        with pytest.raises(ArchiveError, match="OWNED_RELATIVE_ARTIFACT_REQUIRED"):
            archive._path(path)


def test_observed_symlink_ancestor_is_refused_without_creating_actual_link(private_root, monkeypatch):
    original_lstat = Path.lstat

    def symlink_observed(path, *args, **kwargs):
        if path == private_root:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
        return original_lstat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", symlink_observed)
    with pytest.raises(ArchiveError, match="UNSAFE_DIRECTORY_ANCESTOR"):
        create(private_root)
    assert list(private_root.iterdir()) == []


def test_existing_run_and_existing_record_are_never_overwritten_or_adopted(private_root):
    archive = create(private_root)
    sentinel = archive.records / "r-000001.raw"
    with sentinel.open("xb") as stream:
        stream.write(b"caller-existing-sentinel")
    with pytest.raises(FileExistsError):
        create(private_root)
    with pytest.raises(FileExistsError):
        archive.add(input_evidence(), source_type="suricata_eve")
    assert sentinel.read_bytes() == b"caller-existing-sentinel"
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()


def test_record_and_total_body_and_count_budgets_precede_add_write(private_root):
    raw = b"{}\n"
    # Isolate count from byte limits rather than having both reject the same add.
    for label, total, count in (("total", 4, 128), ("count", 1024, 1)):
        archive = create(private_root, run="synthetic-budget-" + label,
                         max_record_bytes=3, max_total_bytes=total, max_records=count)
        archive.add(input_evidence(raw), source_type="test_record")
        before = {p.name: p.read_bytes() for p in archive.records.iterdir()}
        with pytest.raises(ArchiveError, match="ARCHIVE_RECORD_BUDGET"):
            archive.add(input_evidence(raw), source_type="test_record")
        assert {p.name: p.read_bytes() for p in archive.records.iterdir()} == before
        archive.finalize()


def test_record_size_and_metadata_budgets_do_not_persist_rejected_data(private_root):
    archive = create(private_root, max_record_bytes=3)
    for ev, extra in [(input_evidence(), {}),
                      (input_evidence(b"{}\n"), {"upstream_reference": {"note": "x" * 17000}})]:
        with pytest.raises(ArchiveError):
            archive.add(ev, source_type="test_record", **extra)
    assert list(archive.records.iterdir()) == []


def test_manifest_budget_preserves_record_without_creating_partial_manifest(private_root):
    archive = create(private_root, max_manifest_bytes=64)
    archive.add(input_evidence(), source_type="test_record")
    with pytest.raises(ArchiveError, match="MANIFEST_BYTE_BOUND"):
        archive.finalize()
    assert (archive.records / "r-000001.raw").read_bytes() == RAW
    assert not (archive.run / "manifest.json").exists()
    assert not (archive.run / "seal.json").exists()


def test_unsafe_source_type_and_limits_are_refused_before_record_write(private_root):
    archive = create(private_root)
    for source_type in ("../source", "", 1):
        with pytest.raises(ArchiveError, match="EXPLICIT_SOURCE_TYPE_REQUIRED"):
            archive.add(input_evidence(), source_type=source_type)
    assert list(archive.records.iterdir()) == []
    with pytest.raises(ArchiveError, match="BOUNDED_ARCHIVE_LIMITS_REQUIRED"):
        create(private_root, run="invalid-bounds", max_records=True)
    assert not (private_root / "invalid-bounds").exists()


def test_empty_finalize_and_second_finalize_and_post_finalize_add_are_refused(private_root):
    archive = create(private_root)
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
    archive.add(input_evidence(), source_type="test_record")
    archive.finalize()
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
    with pytest.raises(ArchiveError, match="PACKAGE_NOT_OPEN_FOR_NEW_RECORDS"):
        archive.add(input_evidence(), source_type="test_record")


def test_failed_finalize_keeps_partial_manifest_and_refuses_automatic_retry(private_root, monkeypatch):
    archive = create(private_root)
    archive.add(input_evidence(), source_type="test_record")
    original_write = archive._write

    def seal_write_fails(path, raw):
        if path == "seal.json":
            raise OSError("SYNTHETIC_PARTIAL_WRITE_FAILURE")
        return original_write(path, raw)

    monkeypatch.setattr(archive, "_write", seal_write_fails)
    with pytest.raises(OSError):
        archive.finalize()
    assert (archive.run / "manifest.json").exists()
    assert (archive.records / "r-000001.raw").read_bytes() == RAW
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
    with pytest.raises(FileExistsError):
        create(private_root)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_interrupted_add_preserves_partial_record_and_cannot_seal_old_entries(private_root, monkeypatch, interrupt):
    archive = create(private_root)
    archive.add(input_evidence(), source_type="test_record")
    original_write = archive._write

    def interrupted_write(path, raw):
        original_write(path, raw)
        raise interrupt("SYNTHETIC_OWNED_WRITE_INTERRUPT")

    monkeypatch.setattr(archive, "_write", interrupted_write)
    with pytest.raises(interrupt):
        archive.add(input_evidence(offset=99), source_type="test_record")
    assert (archive.records / "r-000002.raw").read_bytes() == RAW
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
    with pytest.raises(ArchiveError, match="PACKAGE_NOT_OPEN_FOR_NEW_RECORDS"):
        archive.add(input_evidence(), source_type="test_record")


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_interrupted_finalize_preserves_manifest_and_cannot_retry(private_root, monkeypatch, interrupt):
    archive = create(private_root)
    archive.add(input_evidence(), source_type="test_record")
    original_write = archive._write

    def interrupted_write(path, raw):
        original_write(path, raw)
        raise interrupt("SYNTHETIC_FINALIZE_INTERRUPT")

    monkeypatch.setattr(archive, "_write", interrupted_write)
    with pytest.raises(interrupt):
        archive.finalize()
    assert (archive.run / "manifest.json").exists()
    with pytest.raises(ArchiveError, match="NONEMPTY_UNSEALED_PACKAGE_REQUIRED"):
        archive.finalize()
