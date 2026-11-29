"""Constructed receipt fixtures; no host collection, package or native PASS claim."""
import json
from copy import deepcopy
from hashlib import sha256

import pytest

from dashboard.asset_runtime_observation import (
    RECEIPT_SCOPE,
    SCOPE,
    AssetRuntimeObservationSource,
    append_asset_runtime_report,
)
from dashboard.integrated_assets import IntegratedAssetError, SourcePin, canonical_sha256

REGISTRY = "a" * 64
UUID = "01234567-89ab-cdef-8123-456789abcdef"
BOOT = "23456789-abcd-4def-8123-456789abcdef"


def expected():
    return {"asset_id": "soc-victim", "registry_context_sha256": REGISTRY,
        "vmx_sha256": "b" * 64, "vmware_bios_uuid": UUID, "guest_dmi_uuid": UUID,
        "ssh_host_key_sha256": "c" * 64}


def package(*, name="libssl3t64:amd64", status="install ok installed", version="3.0.16-1ubuntu1.1"):
    return {"name": name, "status": status, "full_version": version, "architecture": "amd64"}


def receipt():
    service = {"name": "soc-lab-web.service", "pid": 1523, "start_ticks": 921512,
               "exe_sha256": "d" * 64}
    return {"schema_version": 1, "scope": RECEIPT_SCOPE,
        "collected_at_utc": "2026-11-29T03:00:00Z",
        "identity": {key: value for key, value in expected().items()
                     if key not in {"asset_id", "registry_context_sha256"}},
        "boot_before": BOOT, "boot_after": BOOT,
        "service_before": service, "service_after": deepcopy(service),
        "packages": [package()],
        "loaded_libraries": [{"file_name": "libssl.so.3", "sha256": "e" * 64,
            "mapping_verified": True, "package_owner": package()}]}


def source(tmp_path, value=None, *, subject=None, raw=None):
    raw = json.dumps(receipt() if value is None else value, ensure_ascii=False).encode() if raw is None else raw
    path = tmp_path / "receipt.json"
    path.write_bytes(raw)
    return AssetRuntimeObservationSource(tmp_path, SourcePin(path.name, len(raw), sha256(raw).hexdigest()),
                                         expected() if subject is None else subject)


def test_exact_subject_pin_and_collection_only_context_preserve_source_and_input(tmp_path):
    original, subject = receipt(), expected()
    before, before_subject = deepcopy(original), deepcopy(subject)
    reader = source(tmp_path, original, subject=subject)
    value = reader.read(REGISTRY)
    assert original == before and subject == before_subject
    assert value["scope"] == SCOPE and value["status"] == "AVAILABLE"
    assert value["asset_id"] == "soc-victim" and value["registry_context_sha256"] == REGISTRY
    assert value["binding"] == {**original["identity"], "verified_at_collection": True}
    assert value["boot"] == {"boot_id": BOOT, "stable": True}
    assert value["service"] == {**original["service_before"], "stable": True}
    assert value["source_receipt_sha256"] == reader.pin.sha256
    assert value["reference"] == {"id": "host-runtime-" + reader.pin.sha256[:24],
        "sha256": reader.pin.sha256, "hash_scope": "PINNED_COLLECTION_RECEIPT", "origin": "measured"}
    assert value["current_identity_verified"] is False
    assert value["cve_impact"] == value["patch_status"] == "NOT_EVALUATED"
    assert value["incident_verdict"] == "UNRESOLVED" and value["counts_as_accepted_alert"] is False
    assert value["model_calls"] == value["actions_created"] == 0
    assert value["context_sha256"] == canonical_sha256({key: item for key, item in value.items()
                                                       if key != "context_sha256"})
    assert reader.read(REGISTRY) == value
    assert sha256((tmp_path / "receipt.json").read_bytes()).hexdigest() == reader.pin.sha256


@pytest.mark.parametrize("key", ["vmx_sha256", "vmware_bios_uuid", "guest_dmi_uuid", "ssh_host_key_sha256"])
def test_each_trusted_machine_binding_must_match_no_ip_fallback(tmp_path, key):
    value = receipt()
    value["identity"][key] = "f" * 64 if "sha256" in key else "ffffffff-ffff-4fff-8fff-ffffffffffff"
    with pytest.raises(IntegratedAssetError):
        source(tmp_path, value).read(REGISTRY)


def test_registry_change_and_missing_trusted_uuid_are_rejected(tmp_path):
    reader = source(tmp_path)
    with pytest.raises(IntegratedAssetError):
        reader.read("f" * 64)
    subject = expected()
    del subject["guest_dmi_uuid"]
    with pytest.raises(IntegratedAssetError):
        source(tmp_path, subject=subject)


@pytest.mark.parametrize("field,value", [("name", "other.service"), ("pid", 1524),
    ("start_ticks", 921513), ("exe_sha256", "f" * 64)])
def test_service_restart_pid_reuse_or_executable_change_fail_annotation(tmp_path, field, value):
    raw = receipt()
    raw["service_after"][field] = value
    with pytest.raises(IntegratedAssetError):
        source(tmp_path, raw).read(REGISTRY)


def test_boot_change_between_collection_reads_fails_annotation(tmp_path):
    value = receipt()
    value["boot_after"] = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    with pytest.raises(IntegratedAssetError):
        source(tmp_path, value).read(REGISTRY)


@pytest.mark.parametrize("status,version,installed", [(None, "1.0.1f", None),
    ("deinstall ok config-files", "1.0.1f", False), ("install ok installed", None, True)])
def test_package_version_never_invents_installation_status_or_missing_version(tmp_path, status, version, installed):
    value = receipt()
    value["packages"] = [package(status=status, version=version)]
    output = source(tmp_path, value).read(REGISTRY)
    assert output["packages"][0]["status"] == status
    assert output["packages"][0]["full_version"] == version
    assert output["packages"][0]["installed"] is installed
    assert output["cve_impact"] == output["patch_status"] == "NOT_EVALUATED"
    # An independent package owner stays independent, not the package inventory version.
    assert output["loaded_libraries"][0]["package_owner"]["full_version"] == "3.0.16-1ubuntu1.1"


@pytest.mark.parametrize("libraries", [None, []])
def test_uncollected_and_observed_empty_library_rows_remain_distinct(tmp_path, libraries):
    value = receipt()
    value["loaded_libraries"] = libraries
    output = source(tmp_path, value).read(REGISTRY)
    assert output["loaded_libraries"] == libraries and output["gaps"]
    report = append_asset_runtime_report("ORIGINAL\n", [output])
    assert ("미수집" in report) if libraries is None else ("관측 행 없음" in report)


def test_missing_library_hash_and_owner_are_not_filled_from_installed_package(tmp_path):
    value = receipt()
    value["loaded_libraries"][0].update(sha256=None, mapping_verified=False, package_owner=None)
    output = source(tmp_path, value).read(REGISTRY)
    assert output["loaded_libraries"] == value["loaded_libraries"]
    assert output["gaps"] and output["packages"][0]["installed"] is True


@pytest.mark.parametrize("mutation", [
    lambda value: value.update(ip="10.77.30.20"),
    lambda value: value.update(synthetic=True),
    lambda value: value["loaded_libraries"][0].update(file_name="/usr/lib/libssl.so.3"),
    lambda value: value["packages"][0].update(full_version="password=DO_NOT_EXPORT"),
    lambda value: value["service_before"].update(pid=True),
    lambda value: value.update(collected_at_utc="2026-11-29T03:00:00"),
    lambda value: value.update(collected_at_utc="2026-11-29T03:00:00+09:00"),
])
def test_private_extra_fields_paths_implicit_times_and_invalid_types_rejected(tmp_path, mutation):
    value = receipt()
    mutation(value)
    with pytest.raises(IntegratedAssetError) as error:
        source(tmp_path, value).read(REGISTRY)
    assert "DO_NOT_EXPORT" not in str(error.value)


def test_pinned_bytes_and_duplicate_json_keys_fail_closed(tmp_path):
    reader = source(tmp_path)
    path = tmp_path / "receipt.json"
    path.write_bytes(path.read_bytes().replace(b'1523', b'1524'))
    with pytest.raises(IntegratedAssetError):
        reader.read(REGISTRY)
    with pytest.raises(IntegratedAssetError):
        source(tmp_path, raw=b'{"schema_version":1,"schema_version":1}').read(REGISTRY)


def test_symlink_receipt_is_not_read(tmp_path):
    original = source(tmp_path)
    actual, linked = tmp_path / "receipt.json", tmp_path / "link.json"
    try:
        linked.symlink_to(actual)
    except OSError:
        pytest.skip("This account cannot create a symlink")
    pin = SourcePin(linked.name, original.pin.byte_length, original.pin.sha256)
    with pytest.raises(IntegratedAssetError):
        AssetRuntimeObservationSource(tmp_path, pin, expected()).read(REGISTRY)


def test_report_original_prefix_and_no_annotation_are_exact_no_authority_promotion(tmp_path):
    original = "기존 보고서\r\n모델 원문/검토/해시 보존\r\n"
    assert append_asset_runtime_report(original, []) == original
    annotation = source(tmp_path).read(REGISTRY)
    before = deepcopy(annotation)
    report = append_asset_runtime_report(original, [annotation])
    assert report.startswith(original) and annotation == before
    assert "설치 패키지(프로세스 로딩 버전과 별도)" in report
    assert "현재 신원·사건 시점 신원: 미확인" in report and "미평가" in report
    assert "libssl.so.3" in report and "3.0.16-1ubuntu1.1" in report
    annotation["incident_verdict"] = "BENIGN"
    annotation["context_sha256"] = canonical_sha256({key: value for key, value in annotation.items()
                                                     if key != "context_sha256"})
    with pytest.raises(IntegratedAssetError):
        append_asset_runtime_report(original, [annotation])


def test_unavailable_annotation_adds_only_fixed_limitation_and_preserves_original():
    original = "ORIGINAL REPORT\r\n"
    unavailable = {"schema_version": 1, "scope": SCOPE, "status": "UNAVAILABLE",
        "asset_id": "soc-victim", "error": "ASSET_RUNTIME_OBSERVATION_UNAVAILABLE"}
    report = append_asset_runtime_report(original, [unavailable])
    assert report.startswith(original) and "UNAVAILABLE" in report
    assert "수집 원천·신원 결속을 확인하지 못했습니다" in report
    unavailable["error"] = "PRIVATE_DO_NOT_EXPORT"
    with pytest.raises(IntegratedAssetError):
        append_asset_runtime_report(original, [unavailable])
