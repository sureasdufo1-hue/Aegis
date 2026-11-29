"""Synthetic collection context only; no native identity, model or CVE proof."""
import hashlib
from copy import deepcopy

import pytest
from test_observation_intelligence import build

import analyzer.ai.observation_briefing as model


def annotation(intel):
    asset = intel["assets"][0]
    row = {"schema_version": 1, "scope": "ASSET_RUNTIME_COLLECTION_ONLY", "status": "AVAILABLE",
           "asset_id": asset["asset_id"], "registry_context_sha256": asset["source_context_sha256"],
           "collected_at_utc": "2026-11-29T00:00:00Z",
           "binding": {"vmx_sha256": "1" * 64, "vmware_bios_uuid": "11111111-1111-4111-8111-111111111111",
                       "guest_dmi_uuid": "22222222-2222-4222-8222-222222222222", "ssh_host_key_sha256": "2" * 64,
                       "verified_at_collection": True},
           "boot": {"boot_id": "33333333-3333-4333-8333-333333333333", "stable": True},
           "service": {"name": "soc-victim-web.service", "pid": 952, "start_ticks": 12345, "exe_sha256": "3" * 64, "stable": True},
           "packages": [{"name": "python3.12", "status": "install ok installed", "full_version": "3.12.3-1ubuntu0.9",
                         "architecture": "amd64", "installed": True}],
           "loaded_libraries": [{"file_name": "libssl.so.3", "sha256": "4" * 64, "mapping_verified": True,
                                 "package_owner": {"name": "libssl3t64", "status": "install ok installed",
                                                   "full_version": "3.0.13-0ubuntu3.6", "architecture": "amd64", "installed": True}}],
           "gaps": [], "limitations": ["SYNTHETIC collection fixture, not current identity proof"],
           "source_receipt_sha256": "5" * 64,
           "reference": {"id": "host-runtime-" + "5" * 24, "sha256": "5" * 64, "hash_scope": "PINNED_COLLECTION_RECEIPT", "origin": "measured"},
           "current_identity_verified": False, "cve_impact": "NOT_EVALUATED", "patch_status": "NOT_EVALUATED",
           "incident_verdict": "UNRESOLVED", "counts_as_accepted_alert": False, "actions_created": 0, "model_calls": 0}
    row["context_sha256"] = model._sha(row)
    return row


def rehash(row):
    row["context_sha256"] = model._sha({key: value for key, value in row.items() if key != "context_sha256"})


def prepare(intel):
    return model.prepare_observation_briefing(intel, reviewed_knowledge=[])


def test_system_and_no_runtime_projection_are_preserved_byte_for_byte():
    assert hashlib.sha256(model.SYSTEM.encode()).hexdigest() == "3be886f7a1f4b6f936f9ef002ad67e0940d699ca7e5001f0929fb4695cfaafe2"
    intel = build(); baseline = prepare(intel)
    for optional in ([], [{"status": "UNAVAILABLE", "private_error": "NOT_FOR_MODEL"}]):
        changed = deepcopy(intel); changed["runtime_observations"] = optional
        assert prepare(changed) == baseline
    assert "runtime_observations" not in baseline["context"]
    assert not any(ref["id"] == "H1" for ref in baseline["references"])


def test_collection_facts_have_distinct_h1_binding_and_do_not_promote_selected_source():
    intel = build(); original = deepcopy(intel); runtime = annotation(intel)
    intel["runtime_observations"] = [runtime]; before = deepcopy(intel)
    prepared = prepare(intel)
    assert intel == before and prepared["model_executed"] is False
    assert prepared["context"]["selected_observation"]["source_review"] == "NOT_VERIFIED"
    assert prepared["context"]["asset_candidates"] == prepare(original)["context"]["asset_candidates"]
    host = prepared["context"]["runtime_observations"][0]
    assert host["collected_at_utc"] == runtime["collected_at_utc"] and host["source_receipt_sha256"] == runtime["source_receipt_sha256"]
    assert host["packages"][0]["full_version"] == "3.12.3-1ubuntu0.9"
    assert host["loaded_libraries"][0]["package_owner"]["full_version"] == "3.0.13-0ubuntu3.6"
    assert host["use"] == "COLLECTION_TIME_ONLY_NOT_CURRENT_OR_EVENT_TIME_IDENTITY_OR_IMPACT"
    ref = next(row for row in prepared["references"] if row["id"] == "H1")
    assert ref["kind"] == "COLLECTION_TIME_HOST_OBSERVATION" and ref["hash_scope"] == "PINNED_COLLECTION_RECEIPT" and ref["sha256"] == runtime["source_receipt_sha256"]
    assert "CVE" in str(prepared["context"]["runtime_observation_limits"])
    assert model._choices(prepared["references"])[1] == ["O1", "H1"]
    model._validate_prepared(prepared)


def test_collection_body_changes_are_bound_and_prepared_tampering_is_rejected():
    intel = build(); intel["runtime_observations"] = [annotation(intel)]
    first = prepare(intel)
    changed = deepcopy(intel); changed["runtime_observations"][0]["packages"][0]["full_version"] = "3.12.3-1ubuntu0.10"
    rehash(changed["runtime_observations"][0])
    assert prepare(changed)["input_sha256"] != first["input_sha256"]
    tampered = deepcopy(first); tampered["context"]["runtime_observations"][0]["service"]["pid"] += 1
    with pytest.raises(model.BriefingUnavailable):
        model._validate_prepared(tampered)


@pytest.mark.parametrize("mutation", ["package_path", "version_path", "status_path", "library_path", "owner_path", "wrong_registry", "identity_promoted", "changed_boot", "receipt_reference", "context_digest"])
def test_unbound_or_unsafe_collection_dto_is_not_model_evidence(mutation):
    intel = build(); row = annotation(intel); intel["runtime_observations"] = [row]
    if mutation == "package_path":
        row["packages"][0]["name"] = "/private/package"
    elif mutation == "version_path":
        row["packages"][0]["full_version"] = "C:/PRIVATE_PATH"
    elif mutation == "status_path":
        row["packages"][0]["status"] = "/private/status"
    elif mutation == "library_path":
        row["loaded_libraries"][0]["file_name"] = "/private/libssl.so.3"
    elif mutation == "owner_path":
        row["loaded_libraries"][0]["package_owner"]["name"] = "../private-owner"
    elif mutation == "wrong_registry":
        row["registry_context_sha256"] = "f" * 64
    elif mutation == "identity_promoted":
        row["current_identity_verified"] = True
    elif mutation == "changed_boot":
        row["boot"]["stable"] = False
    elif mutation == "receipt_reference":
        row["reference"]["sha256"] = "f" * 64
    else:
        row["context_sha256"] = "f" * 64
    if mutation != "context_digest":
        rehash(row)
    with pytest.raises(model.BriefingUnavailable):
        prepare(intel)


def test_null_versions_and_mapping_remain_unknown_and_multiple_hosts_are_rejected():
    intel = build(); row = annotation(intel)
    row["packages"][0].update(status=None, full_version=None, installed=None)
    row["loaded_libraries"] = None; rehash(row)
    intel["runtime_observations"] = [row]
    host = prepare(intel)["context"]["runtime_observations"][0]
    assert host["packages"][0]["full_version"] is None and host["packages"][0]["installed"] is None
    assert host["loaded_libraries"] is None
    intel["runtime_observations"].append(deepcopy(row))
    with pytest.raises(model.BriefingUnavailable):
        prepare(intel)


def test_h1_changes_only_the_evidence_question_reference_choice():
    references = [{"id": key} for key in ("O1", "A1", "R1", "K1", "D1")]
    assert model._choices(references) == (["O1", "A1"], ["O1", "D1"])
    assert model._choices(references + [{"id": "H1"}]) == (["O1", "A1"], ["O1", "H1"])


def test_output_schema_requires_the_selected_host_reference_without_changing_summary_authority():
    intel = build(); intel["runtime_observations"] = [annotation(intel)]
    prepared = prepare(intel)
    first, second = model._choices(prepared["references"])
    value = {"summary": "선택한 관측에 보존된 탐지 서명과 통신 주소가 기록되어 있습니다.", "summary_refs": ["O1"],
             "questions": [{"question": "등록 주소 후보는 어떤 읽기 전용 자료로 확인할 수 있나요?", "reason": "주소만으로 자산의 현재 신원을 확정할 수 없습니다.", "evidence_refs": first},
                           {"question": "수집 실행 정보와 사건 관측의 시각 차이를 어떻게 구별하나요?", "reason": "수집 시점 정보를 사건 시점 사실로 전이하면 안 됩니다.", "evidence_refs": second}],
             "unknowns": [prepared["context"]["unknowns"][0]]}
    model.validate_observation_briefing(value, prepared)
    value["questions"][1]["evidence_refs"] = ["O1", "R1"]
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)
