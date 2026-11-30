"""Synthetic summary-attribution UI contracts, not native model/source proof."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
AUTH = runpy.run_path(str(ROOT / "tests/test_authentication_observation_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Node.js required")


def sample():
    record = AUTH["sample"]()
    _, intelligence = BASE["sample"]()
    row = record["detail"]["work"]
    native = row["context"]["native_facts"]["observation"]
    intelligence.update(work_id=row["work_id"], work_revision=row["revision"],
                        observation_id=row["context"]["subject_id"],
                        observation_context_sha256=row["context"]["source_context_sha256"])
    intelligence["observation"].update(deepcopy(native), subject_id=row["context"]["subject_id"],
        received_at_utc="2026-11-29T01:00:00Z", signature=None, signature_withheld=False,
        sid=None, rev=None, dst_ip=None, dst_port=None, protocol=None, reference_ids=["O1"])
    intelligence["assets"][0]["matched_addresses"] = [
        {"address": native["agent_ip"], "observation_field": "agent_ip"}]
    envelope = BASE["briefing"](record, intelligence)
    envelope["briefing_draft"]["context_summary"] = {
        "knowledge_status": "SYNTHETIC_TEST_ONLY", "summary_method": "SOURCE_DERIVED_SELECTION"}
    return record, intelligence, envelope


def test_auth_source_selection_has_its_own_heading_without_claiming_a_model_written_summary():
    record, intelligence, envelope = sample()
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"]["draft"] == envelope["briefing_draft"]
    content = BASE["text"](result["panel"])
    assert "원천에서 정리한 관측 요약 · 모델 선택" in content
    assert "모델이 작성한 조사 요약" not in content
    assert "O1은 원천 미검토 관측" in content
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


@pytest.mark.parametrize("auth", [False, True])
def test_legacy_drafts_without_a_summary_method_keep_the_original_heading(auth):
    if auth:
        record, intelligence, envelope = sample()
        del envelope["briefing_draft"]["context_summary"]["summary_method"]
    else:
        record, intelligence = BASE["sample"]()
        envelope = BASE["briefing"](record, intelligence)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is not None
    assert "모델이 작성한 조사 요약" in BASE["text"](result["panel"])
    assert "원천에서 정리한 관측 요약 · 모델 선택" not in BASE["text"](result["panel"])
    assert "원천 역할에서 선택한 연결 확인 질문" not in BASE["text"](result["panel"])


@pytest.mark.parametrize("mutation", ["unknown-method", "null-method", "wrong-source", "non-source-summary"])
def test_source_selection_requires_the_exact_method_auth_scope_and_only_o1_summary(mutation):
    if mutation == "wrong-source":
        record, intelligence = BASE["sample"]()
        envelope = BASE["briefing"](record, intelligence)
        envelope["briefing_draft"]["context_summary"] = {"summary_method": "SOURCE_DERIVED_SELECTION"}
    else:
        record, intelligence, envelope = sample()
        if mutation == "unknown-method":
            envelope["briefing_draft"]["context_summary"]["summary_method"] = "MODEL_CONFIRMED"
        elif mutation == "null-method":
            envelope["briefing_draft"]["context_summary"]["summary_method"] = None
        else:
            envelope["briefing_draft"]["briefing"]["summary_refs"] = ["O1", "R1"]
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None and result["view"]["ai"]["error"]
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


def test_selected_summary_generation_response_keeps_the_existing_explicit_dispatch():
    record, intelligence, envelope = sample()
    ready = BASE["briefing"](record, intelligence, draft=False)
    result = BASE["run"]("generate", record=record,
        responses=[BASE["ok"](intelligence), BASE["ok"](ready), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"]["draft"] == envelope["briefing_draft"]
    assert "원천에서 정리한 관측 요약 · 모델 선택" in BASE["text"](result["panel"])
    posts = [row for row in result["requests"] if row["method"] == "POST"]
    assert len(posts) == 1 and posts[0]["url"].endswith("/ai-briefing") and posts[0]["body"] == "{}"
    assert result["work"] == record["detail"]


@pytest.mark.parametrize("generation_available", [False, True])
def test_changed_input_explains_preserved_history_and_keeps_the_existing_generation_budget(generation_available):
    record, intelligence, _ = sample()
    envelope = BASE["briefing"](record, intelligence, draft=False)
    envelope.update(status="unavailable", error="OBSERVATION_CACHED_INPUT_CHANGED",
                    generation_available=generation_available)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    ai = result["view"]["ai"]["data"]
    assert ai["inputChanged"] is True and ai["draft"] is None and ai["generationAvailable"] is generation_available
    content = BASE["text"](result["panel"])
    assert "이전 입력의 초안·검토는 보존했습니다. 변경된 입력으로 새 초안을 명시적으로 생성하세요." in content
    assert "최근 생성은 성공으로 확인되지 않았습니다" not in content
    assert "저장된 초안이 없습니다" not in content and "승인 모델 연결이 확인되지 않아" not in content
    button = next(item for item in BASE["nodes"](result["panel"])
                  if item.get("attributes", {}).get("data-work-action") == "observation-briefing-generate")
    assert button["disabled"] is not generation_available
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


@pytest.mark.parametrize("error", ["OBSERVATION_CACHED_INPUT_CHANGED", "OBSERVATION_PREVIOUS_GENERATION_FAILED"])
def test_failed_or_changed_input_cannot_render_an_old_draft_as_current(error):
    record, intelligence, envelope = sample()
    envelope.update(status="unavailable", error=error)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None and result["view"]["ai"]["error"]
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


@pytest.mark.parametrize("refs", [["O1"], ["O1", "A1"]])
def test_selected_source_role_question_and_model_written_additional_question_are_labelled_separately(refs):
    record, intelligence, envelope = sample()
    envelope["briefing_draft"]["context_summary"]["context_question_method"] = "SOURCE_ROLE_SELECTION"
    envelope["briefing_draft"]["briefing"]["questions"][0]["evidence_refs"] = refs
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"]["draft"] == envelope["briefing_draft"]
    questions = [item for item in BASE["nodes"](result["panel"]) if item.get("className") == "briefing-question"]
    assert "원천 역할에서 선택한 연결 확인 질문" in BASE["text"](questions[0])
    assert "모델이 작성한 추가 조사 질문" not in BASE["text"](questions[0])
    assert "모델이 작성한 추가 조사 질문" in BASE["text"](questions[1])
    assert "원천 역할에서 선택한 연결 확인 질문" not in BASE["text"](questions[1])
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


@pytest.mark.parametrize("mutation", ["method", "missing-summary-method", "historical-reference"])
def test_source_role_question_label_requires_the_auth_method_and_only_source_or_registered_asset_refs(mutation):
    record, intelligence, envelope = sample()
    context = envelope["briefing_draft"]["context_summary"]
    context["context_question_method"] = "SOURCE_ROLE_SELECTION"
    if mutation == "method":
        context["context_question_method"] = "MODEL_CONFIRMED"
    elif mutation == "missing-summary-method":
        del context["summary_method"]
    else:
        envelope["briefing_draft"]["briefing"]["questions"][0]["evidence_refs"] = ["O1", "R1"]
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None and result["view"]["ai"]["error"]
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


def rejected_output():
    return {"status": 503, "body": {"error": "OBSERVATION_BRIEFING_GENERATION_UNAVAILABLE",
        "generation_observation": {"generate_request_dispatched": True, "generate_response_received": True,
            "model_executed": True, "execution_outcome": "COMPLETED_OUTPUT_REJECTED", "fallback_used": False,
            "post_request_identity_rechecked": True, "reason_code": "OBSERVATION_AUTH_QUESTION_ROLE_VALUE_MISMATCH"},
        "private_exception": "PRIVATE_PAYLOAD_MUST_NOT_RENDER"}}


def test_completed_output_rejection_is_a_generation_validation_failure_without_raw_error_reflection_or_retry():
    record, intelligence, _ = sample()
    result = BASE["run"]("generate", record=record,
        responses=[BASE["ok"](intelligence), BASE["ok"](BASE["briefing"](record, intelligence, draft=False)), rejected_output()])
    content = BASE["text"](result["panel"])
    assert "모델 응답의 근거 검증에 실패해 새 초안을 저장하지 않았습니다. 응답 해시·실행 기록과 이전 초안·검토는 보존됩니다. 거부된 출력 원문은 저장하지 않습니다." in content
    assert "관측 인텔리전스 경로를 확인하지 못했습니다" not in content
    assert "PRIVATE_PAYLOAD_MUST_NOT_RENDER" not in content and "OBSERVATION_AUTH_QUESTION_ROLE_VALUE_MISMATCH" not in content
    assert result["view"]["ai"]["data"] is None and result["pending"] == []
    assert result["work"] == record["detail"] and [row["method"] for row in result["requests"]] == ["GET", "GET", "POST"]


@pytest.mark.parametrize("mutation", ["uncertain-execution", "unsafe-reason", "missing-metadata"])
def test_other_503_responses_do_not_claim_a_completed_response_was_rejected(mutation):
    record, intelligence, _ = sample()
    failure = rejected_output()
    if mutation == "uncertain-execution":
        failure["body"]["generation_observation"].update(execution_outcome="UNKNOWN", model_executed=None)
    elif mutation == "unsafe-reason":
        failure["body"]["generation_observation"]["reason_code"] = "PRIVATE dynamic error /payload"
    else:
        del failure["body"]["generation_observation"]
    result = BASE["run"]("generate", record=record,
        responses=[BASE["ok"](intelligence), BASE["ok"](BASE["briefing"](record, intelligence, draft=False)), failure])
    content = BASE["text"](result["panel"])
    assert "모델 응답의 근거 검증에 실패해 새 초안을 저장하지 않았습니다" not in content
    assert "PRIVATE" not in content and result["view"]["ai"]["data"] is None
    assert result["work"] == record["detail"] and len(result["requests"]) == 3


def test_previous_generation_failure_get_preserves_the_failure_state_without_showing_a_current_draft():
    record, intelligence, _ = sample()
    envelope = BASE["briefing"](record, intelligence, draft=False)
    envelope.update(status="unavailable", error="OBSERVATION_PREVIOUS_GENERATION_FAILED", generation_available=False)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    ai = result["view"]["ai"]["data"]
    assert ai["generationFailed"] is True and ai["draft"] is None and ai["generationAvailable"] is False
    content = BASE["text"](result["panel"])
    assert "이전 생성은 실패로 보존되어 현재 초안이 없습니다" in content
    assert "최근 생성은 성공으로 확인되지 않았습니다" not in content and "승인 모델 연결이 확인되지 않아" not in content
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])
