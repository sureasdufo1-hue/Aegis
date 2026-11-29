"""Synthetic auth grounding regressions; no native model or service execution."""
import hashlib
import json
from copy import deepcopy

import pytest
from test_observation_intelligence import build
from test_observation_runtime_briefing import annotation

import analyzer.ai.observation_briefing as model
from analyzer.ai.providers.ollama_provider import OllamaProvider
from dashboard.case_briefing import append_briefing_markdown
from dashboard.observation_briefing import ObservationBriefingService


def intelligence(*, host=True):
    value = build()
    value["observation"].update(
        source_scope="MANAGER_SSH_AUTH_METADATA_ONLY", identity_basis="MANAGER_EVENT_AND_SOURCE_IDENTITY",
        manager_name="soc-wazuh-manager", decoder="sshd", agent_ip="10.77.30.20", agent_id="002",
        rule_id="5760", native_level=5, auth_outcome="FAILURE",
        outcome_authority="WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT",
        user_ref="user-sha256:" + "a" * 64, timestamp=None, manager_timestamp="2026-11-29T00:19:00.123456Z",
        signature=None, signature_withheld=False, src_ip="10.77.20.20", dst_ip=None,
        protocol=None, dst_port=None, sid=None, rev=None)
    value["assets"][0]["matched_addresses"] = [{"observation_field": "agent_ip", "address": "10.77.30.20"}]
    if host:
        value["runtime_observations"] = [annotation(value)]
    return value


def prepare(value=None):
    return model.prepare_observation_briefing(intelligence() if value is None else value, reviewed_knowledge=[])


def output(prepared):
    _, second = model._choices(prepared["references"])
    return {"summary": prepared["context"]["auth_grounding"]["summary_choices"][0], "summary_refs": ["O1"],
            "questions": [
                deepcopy(prepared["context"]["auth_grounding"]["context_question_choices"][0]),
                {"question": "H1 수집 시점과 O1 사건 시점의 차이는 어떤 기록으로 구분하나요?",
                 "reason": "수집 시점 자료를 사건 시점 사실로 옮기지 않기 위한 질문입니다.", "evidence_refs": second}],
            "unknowns": [prepared["context"]["unknowns"][0]]}


def native(value):
    return {"summary": {"text": value["summary"], "evidence_refs": value["summary_refs"]},
            "context_question": value["questions"][0], "evidence_question": value["questions"][1],
            "unknowns": value["unknowns"]}


def test_source_choice_preserves_roles_precision_and_missing_values_without_mutating_input():
    value = intelligence(); before = deepcopy(value); prepared = prepare(value)
    assert value == before and prepared["model_executed"] is False
    selected = prepared["context"]["selected_observation"]
    assert selected["timestamp"] is selected["dst_ip"] is selected["signature"] is None
    assert selected["decoder"] == "sshd" and selected["agent_ip"] == "10.77.30.20"
    summary = output(prepared)["summary"]
    assert "인증 실패로 분류" in summary and "Manager 기록 시각: 2026-11-29T00:19:00.123456Z" in summary
    assert "발생 시각: 미제공" in summary and "목적 IP: 미제공" in summary and "탐지 서명: 미제공" in summary
    assert "10.77.30.20" not in summary and "sshd" not in summary
    assert prepared["context"]["auth_grounding"]["candidate_link_targets"] == [
        {"reference_id": "A1", "asset_id": value["assets"][0]["asset_id"],
         "observation_field": "agent_ip", "address": "10.77.30.20"}]
    assert prepared["references"][:len(value["references"])] == value["references"]
    system, schema = model._generation_contract(prepared)
    assert system == model.AUTH_SYSTEM
    assert schema["properties"]["summary"]["properties"]["text"]["enum"] == [summary]
    assert schema["properties"]["context_question"]["enum"] == prepared["context"]["auth_grounding"]["context_question_choices"]
    assert "enum" not in schema["properties"]["evidence_question"]["properties"]["question"]
    model._validate_prepared(prepared)
    assert model.validate_observation_briefing(output(prepared), prepared)["summary"] == summary


def test_distinct_source_event_time_and_native_destination_never_replace_manager_time():
    value = intelligence()
    value["observation"].update(timestamp="2026-11-29T00:18:59.987654Z", dst_ip="10.77.30.25", signature="SYNTHETIC detector")
    prepared = prepare(value); summary = output(prepared)["summary"]
    assert "Manager 기록 시각: 2026-11-29T00:19:00.123456Z" in summary
    assert "발생 시각: 2026-11-29T00:18:59.987654Z" in summary and "목적 IP: 10.77.30.25" in summary
    assert "탐지 서명: O1 별도 필드에 제공" in summary


def test_reading_records_about_a_past_running_service_is_not_an_execution_request():
    prepared = prepare()
    value = output(prepared)
    value["questions"][1]["question"] = "H1 수집 시점에 실행한 서비스와 O1 사건 시점의 연결은 어떤 기록으로 확인하나요?"
    assert model.validate_observation_briefing(value, prepared) == value


def test_report_keeps_source_selection_role_separate_from_generated_questions():
    prepared = prepare()
    draft = {"kind": "AI_OBSERVATION_INVESTIGATION_BRIEFING", "review_status": "NOT_REVIEWED",
             "generated_at_utc": "2026-11-29T00:20:00Z", "draft_sha256": "e" * 64,
             "briefing": output(prepared), "references": prepared["references"], "review": None,
             "context_summary": {"summary_method": "SOURCE_DERIVED_SELECTION"}}
    report = append_briefing_markdown("# Existing report\n", {"briefing_draft": draft})
    assert "인증 관측 요약은 원천 제공 필드로 정리한 선택지 중 모델이 선택" in report
    assert "조사 질문은 모델이 작성" in report and output(prepared)["summary"].replace(".", "\\.")[:10] in report
    del draft["context_summary"]
    assert "원천 제공 필드로 정리한 선택지" not in append_briefing_markdown("# Existing report\n", {"briefing_draft": draft})


@pytest.mark.parametrize("summary", [
    "미검토 관측의 목적 IP는 10.77.30.20이고 탐지 서명은 sshd입니다.",
    "인증 실패는 2026-11-29T00:19:00Z에 발생한 것으로 기록되었습니다.",
    "수집 시점 SSH 패키지가 설치되어 계정과 호스트는 안전합니다.",
])
def test_free_summary_or_role_inference_is_rejected_without_repair(summary):
    prepared = prepare(); value = output(prepared); value["summary"] = summary; before = deepcopy(value)
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)
    assert value == before


@pytest.mark.parametrize("change", ["statement", "punctuated_statement", "uncited_alias", "uncited_reason",
                                    "wrong_candidate_role", "wrong_host_role", "action", "no_material"])
def test_auth_questions_require_actual_read_only_roles_and_matching_inline_references(change):
    prepared = prepare(); value = output(prepared)
    first, second = value["questions"]
    if change == "statement":
        second["question"] = "접수 관측의 원천 검토와 실제 침해 여부는 미확인입니다."
    elif change == "punctuated_statement":
        second["question"] = "H1 수집 시점과 O1 사건 시점의 자료는 미확인입니다?"
    elif change == "uncited_alias":
        first["question"] = "등록 주소 후보와 R1 연결은 어떤 기록으로 확인하나요?"
    elif change == "uncited_reason":
        first["reason"] = "등록 주소 후보 연결과 R1 과거 자료를 대조합니다."
    elif change == "wrong_candidate_role":
        first.update(question="O1 과거 사건의 내용은 어떤 자료로 확인하나요?", reason="현재 관측과 과거 사례를 비교하는 질문입니다.")
    elif change == "wrong_host_role":
        second.update(question="O1의 원천 검토 여부는 어떤 기록으로 확인하나요?", reason="접수 자료의 원천 검토는 미확인입니다.")
    elif change == "action":
        second["question"] = "H1 수집 시점과 O1 사건 시점 자료를 재시작하여 확인할까요?"
    else:
        first["question"] = "등록 주소 후보와 O1의 연결을 확인할 수 있나요?"
    before = deepcopy(value)
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)
    assert value == before


def test_auth_policy_and_schema_are_bound_but_non_auth_legacy_contract_is_exact():
    plain = model.prepare_observation_briefing(build(), reviewed_knowledge=[])
    assert "auth_grounding" not in plain["context"]
    assert hashlib.sha256(model.SYSTEM.encode()).hexdigest() == "3be886f7a1f4b6f936f9ef002ad67e0940d699ca7e5001f0929fb4695cfaafe2"
    system, schema = model._generation_contract(plain)
    assert system == model.SYSTEM and schema == model._schema(plain["references"], plain["context"]["unknowns"])
    assert plain["input_sha256"] == model._sha({"prepared": {key: value for key, value in plain.items() if key != "input_sha256"},
                                               "system": model.SYSTEM, "schema": schema})
    changed = prepare(); changed["context"]["auth_grounding"]["summary_choices"][0] = "역할이 변조된 합성 요약입니다."
    with pytest.raises(model.BriefingUnavailable):
        model._validate_prepared(changed)
    no_host = prepare(intelligence(host=False))
    assert no_host["context"]["auth_grounding"]["summary_method"] == "SOURCE_DERIVED_SELECTION"
    assert not any(ref["id"] == "H1" for ref in no_host["references"])


def test_second_native_failure_question_is_rejected_verbatim_without_repair():
    prepared = prepare(); value = output(prepared)
    value["questions"][0] = {
        "question": "등록 주소 A1과 O1의 원천 IP 10.77.20.20 사이의 연결은 어떤 읽기 전용 자료로 확인할 수 있습니까?",
        "reason": "등록 주소와 원천 IP의 일치성을 확인하기 위해 필요한 근거 ID.",
        "evidence_refs": ["O1", "A1"]}
    before = deepcopy(value)
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_CONTEXT_SELECTION_INVALID"):
        model.validate_observation_briefing(value, prepared)
    assert value == before


@pytest.mark.parametrize("field,label,address", [("agent_ip", "에이전트 주소", "10.77.30.20"),
                                                 ("src_ip", "소스 IP", "10.77.20.20"),
                                                 ("dst_ip", "목적 IP", "10.77.30.25")])
def test_candidate_question_follows_actual_matched_field_not_a_fixed_address_role(field, label, address):
    intel = intelligence()
    intel["observation"][field] = address
    intel["assets"][0]["matched_addresses"] = [{"observation_field": field, "address": address}]
    prepared = prepare(intel); value = output(prepared)
    assert f"{label} {address}" in value["questions"][0]["question"]
    assert model.validate_observation_briefing(value, prepared) == value


@pytest.mark.parametrize("question,reason", [
    ("등록 후보 A1과 O1의 Agent 주소 10.77.20.20 연결은 어떤 기록으로 확인하나요?", "등록 주소와 Agent 연결 근거가 필요합니다."),
    ("등록 후보 A1과 O1의 소스 IP 연결은 어떤 기록으로 확인하나요?", "등록 주소와 Agent 연결 근거가 필요합니다."),
    ("등록 후보 A1과 O1의 Agent 주소 연결은 어떤 기록으로 확인하나요?", "등록 주소와 src_ip의 일치성을 확인합니다."),
    ("등록 후보 A1과 O1의 Agent 주소 연결은 어떤 기록으로 확인하나요?", "등록 주소와 Agent 주소 10.77.20.20의 일치성을 확인합니다."),
    ("등록 후보 A1과 O1 주소 10.77.30.20의 연결은 어떤 기록으로 확인하나요?", "등록 주소 후보 연결 근거가 필요합니다."),
    ("등록 후보 A1과 O1 주소 연결은 어떤 기록으로 확인하나요?", "등록 주소와 Agent 주소 연결 근거가 필요합니다."),
])
def test_candidate_question_and_reason_cannot_switch_matched_role_or_address(question, reason):
    prepared = prepare(); value = output(prepared)
    value["questions"][0].update(question=question, reason=reason)
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)


def test_candidate_targets_are_recomputed_and_bound_to_prepared_observation_roles():
    value = intelligence(); value["assets"][0]["matched_addresses"][0]["address"] = "10.77.20.20"
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_CANDIDATE_INVALID"):
        prepare(value)
    prepared = prepare()
    prepared["context"]["auth_grounding"]["candidate_link_targets"][0]["observation_field"] = "src_ip"
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_POLICY_INVALID"):
        model._validate_prepared(prepared)


def test_third_native_failure_question_is_rejected_verbatim_without_registration_or_repair():
    prepared = prepare(); value = output(prepared)
    value["questions"][0] = {
        "question": "등록 주소 10.77.30.20과 O1의 원천 IP 10.77.20.20 사이의 연결을 어떤 읽기 전용 자료로 확인할 수 있습니까?",
        "reason": "등록 주소와 원천 IP의 일치성을 확인하기 위해 필요한 기록",
        "evidence_refs": ["O1", "A1"]}
    before = deepcopy(value)
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_CONTEXT_SELECTION_INVALID"):
        model.validate_observation_briefing(value, prepared)
    assert value == before


def test_context_selection_requires_the_same_source_role_question_reason_pair():
    intel = intelligence()
    intel["assets"][0]["matched_addresses"].append({"observation_field": "src_ip", "address": "10.77.20.20"})
    prepared = prepare(intel); value = output(prepared)
    choices = prepared["context"]["auth_grounding"]["context_question_choices"]
    assert len(choices) == 2 and choices[0]["reason"] != choices[1]["reason"]
    value["questions"][0] = deepcopy(choices[1])
    assert model.validate_observation_briefing(value, prepared) == value
    value["questions"][0]["reason"] = choices[0]["reason"]
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_CONTEXT_SELECTION_INVALID"):
        model.validate_observation_briefing(value, prepared)
    changed = deepcopy(prepared)
    changed["context"]["auth_grounding"]["context_question_choices"][0]["reason"] = "변조된 선택 사유입니다."
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_POLICY_INVALID"):
        model._validate_prepared(changed)


def test_no_registered_candidate_selects_only_o1_source_question_and_keeps_additional_question_free():
    intel = intelligence(host=False)
    intel["assets"] = []
    intel["references"] = [row for row in intel["references"] if not row["id"].startswith("A")]
    prepared = prepare(intel); value = output(prepared)
    grounding = prepared["context"]["auth_grounding"]
    assert grounding["candidate_link_targets"] == []
    assert grounding["context_question_method"] == "SOURCE_ROLE_SELECTION"
    assert len(grounding["context_question_choices"]) == 1
    assert value["questions"][0]["evidence_refs"] == ["O1"]
    value["questions"][1].update(
        question="O1과 R1의 관측 차이는 어떤 읽기 전용 기록으로 확인하나요?",
        reason="과거 자료와 현재 관측을 구분하기 위한 질문입니다.")
    assert model.validate_observation_briefing(value, prepared) == value


@pytest.mark.parametrize("change", ["manager_time", "source_time", "source_ip", "authority", "outcome"])
def test_auth_source_roles_reject_missing_or_invalid_authority(change):
    value = intelligence()
    if change == "manager_time":
        value["observation"]["manager_timestamp"] = None
    elif change == "source_time":
        value["observation"]["timestamp"] = "2026-11-29T00:19:00"
    elif change == "source_ip":
        value["observation"]["src_ip"] = "Agent address guessed here"
    elif change == "authority":
        value["observation"]["outcome_authority"] = "COMPROMISE_VERIFIED"
    else:
        value["observation"]["auth_outcome"] = "BENIGN"
    with pytest.raises(model.BriefingUnavailable):
        prepare(value)


def test_native_payload_uses_same_auth_contract_and_returns_verbatim_text(monkeypatch):
    prepared = prepare(); value = output(prepared); raw = json.dumps(native(value), ensure_ascii=False)
    provider = OllamaProvider(model="qwen2.5:7b-instruct-q4_K_M", timeout_seconds=300)
    proof = {"proof_sha256": "e" * 64, "model_identity_verified": True}
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", lambda _self: deepcopy(proof))
    calls = []
    def request(_self, path, *, payload, timeout):
        calls.append((path, payload, timeout))
        return {"model": provider.model_name, "done": True, "done_reason": "stop", "response": raw}
    monkeypatch.setattr(OllamaProvider, "_request_json", request)
    result = model.generate_observation_briefing(provider, prepared)
    assert result["briefing"] == value and result["raw_output"] == raw and len(calls) == 1
    assert calls[0][1]["system"] == model.AUTH_SYSTEM
    assert calls[0][1]["format"] == model._generation_contract(prepared)[1]
    assert calls[0][1]["prompt"] == model._json(prepared["context"])


def test_completed_native_role_error_is_rejected_without_text_repair_or_retry(monkeypatch):
    prepared = prepare(); value = output(prepared)
    value["summary"] = "미검토 관측의 목적 IP는 Agent 주소이며 탐지 서명은 sshd입니다."
    raw = json.dumps(native(value), ensure_ascii=False); calls = []
    provider = OllamaProvider(model="qwen2.5:7b-instruct-q4_K_M", timeout_seconds=300)
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata",
                        lambda _self: {"proof_sha256": "e" * 64, "model_identity_verified": True})
    def request(_self, _path, *, payload, timeout):
        calls.append((payload, timeout))
        return {"model": provider.model_name, "done": True, "done_reason": "stop", "response": raw}
    monkeypatch.setattr(OllamaProvider, "_request_json", request)
    with pytest.raises(model.BriefingUnavailable) as error:
        model.generate_observation_briefing(provider, prepared)
    assert error.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"
    assert error.value.failure_metadata["fallback_used"] is False and len(calls) == 1
    assert json.loads(raw)["summary"]["text"] == value["summary"]


def test_auth_draft_labels_summary_selection_without_changing_non_auth_metadata():
    auth = prepare()
    service = ObservationBriefingService(work_id=auth["work_id"], observation_id=auth["case_id"], intelligence_loader=lambda: intelligence())
    assert service._draft_metadata(auth, {})["context_summary"] == {
        "knowledge_status": auth["knowledge_status"], "summary_method": "SOURCE_DERIVED_SELECTION",
        "context_question_method": "SOURCE_ROLE_SELECTION"}
    plain = model.prepare_observation_briefing(build(), reviewed_knowledge=[])
    assert service._draft_metadata(plain, {})["context_summary"] == {"knowledge_status": plain["knowledge_status"]}
