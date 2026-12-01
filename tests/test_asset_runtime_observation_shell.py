"""Synthetic runtime-annotation UI contracts; no guest/model collection occurs."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ASSET = runpy.run_path(str(ROOT / "tests/test_integrated_assets_shell.py"))
OBSERVATION = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
NODE, nodes, content = ASSET["NODE"], ASSET["nodes"], ASSET["content"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")


def annotation(asset_id, context_sha):
    package = {"name": "openssl", "status": "install ok installed", "full_version": "3.0.22-1~deb12u2",
               "architecture": "amd64", "installed": True}
    return {"schema_version": 1, "scope": "ASSET_RUNTIME_COLLECTION_ONLY", "status": "AVAILABLE",
            "asset_id": asset_id, "registry_context_sha256": context_sha, "collected_at_utc": "2026-11-29T03:00:00Z",
            "binding": {"vmx_sha256": "1" * 64, "vmware_bios_uuid": "11111111-1111-4111-8111-111111111111",
                "guest_dmi_uuid": "11111111-1111-4111-8111-111111111111", "ssh_host_key_sha256": "2" * 64,
                "verified_at_collection": True},
            "boot": {"boot_id": "22222222-2222-4222-8222-222222222222", "stable": True},
            "service": {"name": "ssh.service", "pid": 42, "start_ticks": 100, "exe_sha256": "3" * 64, "stable": True},
            "packages": [deepcopy(package)], "loaded_libraries": [{"file_name": "libcrypto.so.3", "sha256": "4" * 64,
                "mapping_verified": True, "package_owner": {**package, "name": "libssl3:amd64"}}],
            "gaps": ["사건 시각과 수집 시각의 신원 연결은 미확인입니다."], "limitations": ["합성 fixture이며 실제 수집 증거가 아닙니다."],
            "source_receipt_sha256": "5" * 64, "context_sha256": "6" * 64,
            "reference": {"id": "host-runtime-" + "5" * 24, "sha256": "5" * 64, "hash_scope": "PINNED_COLLECTION_RECEIPT", "origin": "measured"},
            "current_identity_verified": False, "cve_impact": "NOT_EVALUATED", "patch_status": "NOT_EVALUATED",
            "incident_verdict": "UNRESOLVED", "counts_as_accepted_alert": False, "actions_created": 0, "model_calls": 0}


def asset_sample():
    value = ASSET["sample"].__wrapped__()
    external = value["detail"].setdefault("external_intelligence", {})
    external["asset_runtime_registry_context_sha256"] = value["detail"]["context_sha256"]
    external["asset_runtime_observation"] = annotation(
        value["detail"]["asset"]["id"], value["detail"]["context_sha256"])
    return value


def test_separate_collection_package_and_mapped_library_facts_preserve_existing_ai_and_report():
    value = asset_sample(); original = deepcopy(value["envelope"]["briefing_draft"])
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    for label in ("수집 시점 실행 정보", "2026-11-29T03:00:00Z", "설치 패키지", "라이브러리 매핑 관측", "libcrypto.so.3",
                  "전체 버전 3.0.22-1~deb12u2", "소유 패키지", "Guest boot ID", "42 / 100", "사건 시각의 자산 신원", "새 브리핑 포함 여부"):
        assert label in text
    assert result["briefing"]["data"]["draft"] == original and result["report"] == value["detail"]["report_markdown"]
    assert result["requests"] == []
    assert not any("collect" in row.get("attributes", {}).get("data-action", "") for row in nodes(result["detail"]))


def test_absent_and_null_annotation_keep_the_previous_asset_ui_exact():
    value = ASSET["sample"].__wrapped__()
    before = ASSET["run"](value)
    value["detail"].setdefault("external_intelligence", {})["asset_runtime_observation"] = None
    after = ASSET["run"](value)
    assert before["detail"] == after["detail"] and before["briefing"] == after["briefing"]
    assert "수집 시점 실행 정보" not in content(after["detail"])


def test_explicit_all_registry_bridge_binds_runtime_without_changing_measured_context_or_old_ai():
    value = asset_sample(); external = value["detail"]["external_intelligence"]
    external["asset_runtime_registry_context_sha256"] = "b" * 64
    external["asset_runtime_observation"]["registry_context_sha256"] = "b" * 64
    original_context, original_draft = value["detail"]["context_sha256"], deepcopy(value["envelope"]["briefing_draft"])
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    assert "전체 출처(all)의 자산 맥락" in content(result["detail"]) and "libcrypto.so.3" in content(result["detail"])
    assert value["detail"]["context_sha256"] == original_context and result["briefing"]["data"]["draft"] == original_draft
    assert result["requests"] == []
    del external["asset_runtime_registry_context_sha256"]
    missing = ASSET["run"](value)
    assert not missing.get("rejected"), missing
    assert "이 주석은 미확인" in content(missing["detail"]) and "libcrypto.so.3" not in content(missing["detail"])


@pytest.mark.parametrize("mutation", ["asset", "context", "identity", "impact", "action", "filename", "reference", "pid"])
def test_malformed_runtime_annotation_isolated_without_hiding_asset_or_changing_original_ai(mutation):
    value = asset_sample(); note = value["detail"]["external_intelligence"]["asset_runtime_observation"]
    if mutation == "asset": note["asset_id"] = "wrong-asset"
    elif mutation == "context": note["registry_context_sha256"] = "f" * 64
    elif mutation == "identity": note["current_identity_verified"] = True
    elif mutation == "impact": note["cve_impact"] = "VULNERABLE"
    elif mutation == "action": note["actions_created"] = 1
    elif mutation == "filename": note["loaded_libraries"][0]["file_name"] = "/PRIVATE/path/libcrypto.so.3"
    elif mutation == "reference": note["reference"]["sha256"] = "f" * 64
    else: note["service"]["pid"] = True
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "이 주석은 미확인" in text and "SYNTHETIC UI fixture asset" in text
    assert "/PRIVATE/path" not in text and result["briefing"]["data"]["draft"] == value["envelope"]["briefing_draft"]
    assert result["requests"] == []


@pytest.mark.parametrize("libraries", [None, []])
def test_missing_mapping_or_versions_are_not_filled_from_installed_package(libraries):
    value = asset_sample(); note = value["detail"]["external_intelligence"]["asset_runtime_observation"]
    note["loaded_libraries"] = libraries
    note["packages"][0].update(full_version=None, architecture=None)
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "전체 버전 미확인" in text and "아키텍처 미확인" in text
    assert ("매핑을 수집하지 못했습니다" if libraries is None else "매핑 관측이 없습니다") in text
    assert "3.0.22-1~deb12u2" not in text


def test_observation_runtime_note_is_separate_from_base_asset_context_and_references():
    record, intelligence = OBSERVATION["sample"]()
    asset = intelligence["assets"][0]
    base = deepcopy(intelligence)
    intelligence["runtime_observations"] = [annotation(asset["asset_id"], asset["source_context_sha256"])]
    result = OBSERVATION["run"]("load", record=record, responses=[{"status": 200, "body": intelligence}])
    assert not result.get("rejected"), result
    assert "수집 시점 실행 정보" in content(result["panel"]) and "libcrypto.so.3" in content(result["panel"])
    assert result["view"]["data"]["assets"] == base["assets"] and result["view"]["data"]["references"] == base["references"]
    assert result["view"]["data"]["context_sha256"] == base["context_sha256"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    intelligence["runtime_observations"][0]["asset_id"] = "unrelated-asset"
    rejected = OBSERVATION["run"]("load", record=record, responses=[{"status": 200, "body": intelligence}])
    assert not rejected.get("rejected"), rejected
    assert "이 주석만 미확인" in content(rejected["panel"]) and "libcrypto.so.3" not in content(rejected["panel"])
