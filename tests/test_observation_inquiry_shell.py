"""Synthetic existing DOM harnesses; no source, service, model or action calls."""
from copy import deepcopy

import pytest
import test_investigation_checklist_shell as checklist_shell
import test_observation_feedback_shell as feedback_shell
import test_observation_policy_versions_shell as policy_shell

BASE = policy_shell.shell.BASE
pytestmark = policy_shell.pytestmark
CONTRACT = "READ_ONLY_RECORD_INQUIRY_V1"


def inquiry():
    return {"contract": CONTRACT, "record_type": "기존 인증 원천 기록 원문", "correlate_by": "같은 세션 식별자와 관측 시각",
            "purpose": "가상 조사 목적 원문 보존"}


def attach(question):
    question["investigation"] = inquiry()
    question["reason"] = question["investigation"]["purpose"]


def sample():
    record, intel, envelope = policy_shell.sample()
    draft = envelope["briefing_draft"]
    draft["context_summary"]["question_contract"] = CONTRACT
    draft["model_info"]["question_contract"] = CONTRACT
    for question in draft["briefing"]["questions"]:
        attach(question)
    return record, intel, envelope


def test_draft_shows_model_record_key_purpose_once_and_preserves_nested_fields():
    record, intel, envelope = sample()
    original = deepcopy(envelope)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](envelope)])
    draft = result["view"]["ai"]["data"]["draft"]
    assert draft["briefing"]["questions"] == original["briefing_draft"]["briefing"]["questions"]
    content = BASE["text"](result["panel"])
    for label, key in (("기록 종류", "record_type"), ("연결 기준", "correlate_by"), ("확인 목적", "purpose")):
        assert f"{label} · 모델 원문: {inquiry()[key]}" in content
    assert content.count(inquiry()["purpose"]) == 2  # One purpose per question; no duplicate reason.
    assert all(question["question"] in content for question in draft["briefing"]["questions"])
    assert [row["method"] for row in result["requests"]] == ["GET", "GET"]
    assert result["work"] == record["detail"]


@pytest.mark.parametrize("change", [
    lambda draft: draft["model_info"].pop("question_contract"),
    lambda draft: draft["context_summary"].pop("question_contract"),
    lambda draft: draft["model_info"].update(question_contract="UNKNOWN_CONTRACT"),
    lambda draft: draft["briefing"]["questions"][0].pop("investigation"),
    lambda draft: draft["briefing"]["questions"][0]["investigation"].update(extra="미등록 필드"),
    lambda draft: draft["briefing"]["questions"][0]["investigation"].update(record_type="既存ログ 확인"),
    lambda draft: draft["briefing"]["questions"][0]["investigation"].update(correlate_by="x" * 161),
    lambda draft: draft["briefing"]["questions"][0]["investigation"].update(purpose=" " + inquiry()["purpose"]),
    lambda draft: draft["briefing"]["questions"][0].update(reason="목적과 다른 원문"),
])
def test_mismatched_markers_or_invalid_nested_contract_never_display_current_draft(change):
    record, intel, envelope = sample()
    change(envelope["briefing_draft"])
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None
    assert result["view"]["ai"]["error"] and result["work"] == record["detail"]


def test_unmarked_legacy_v2_cannot_smuggle_a_new_investigation_object():
    record, intel, envelope = policy_shell.sample()
    attach(envelope["briefing_draft"]["briefing"]["questions"][0])
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None


def test_matching_inquiry_markers_cannot_upgrade_a_legacy_v1_draft():
    record, intel, envelope = policy_shell.shell.sample()
    draft = envelope["briefing_draft"]
    for info in (draft["context_summary"], draft["model_info"]):
        info["question_contract"] = CONTRACT
    for question in draft["briefing"]["questions"]:
        attach(question)
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None
    assert result["view"]["ai"]["error"] and result["work"] == record["detail"]


def test_reviewed_response_keeps_inquiry_original_and_sends_review_only():
    record, intel, envelope = sample()
    reviewed = deepcopy(envelope)
    legacy_review = BASE["briefing"](record, intel, review=True)["briefing_draft"]
    for key in ("review_status", "review"):
        reviewed["briefing_draft"][key] = deepcopy(legacy_review[key])
    result = BASE["run"]("review", record=record,
        responses=[BASE["ok"](intel), BASE["ok"](envelope), BASE["ok"](reviewed)],
        form={"decision": "ACCEPT", "reviewer": "Synthetic analyst", "reason": "인용 범위를 검토함", "corrected_summary": ""})
    assert result["view"]["ai"]["data"]["draft"]["briefing"]["questions"] == envelope["briefing_draft"]["briefing"]["questions"]
    assert result["requests"][-1]["method"] == "POST"
    assert "investigation" not in result["requests"][-1]["body"]  # It is not rewritten through the review form.


def test_checklist_load_preserves_model_inquiry_and_displays_no_reason_duplicate():
    data = checklist_shell.questions()
    attach(data["checklist"]["items"][0])
    result = checklist_shell.run("load", responses=[{"status": 200, "body": data}])
    assert result["work"]["questions"]["checklist"]["items"][0]["investigation"] == inquiry()
    content = checklist_shell.text(result["root"])
    assert f"기록 종류 · 모델 원문: {inquiry()['record_type']}" in content
    assert content.count(inquiry()["purpose"]) == 1


def test_feedback_and_current_candidate_preserve_inquiry_and_reject_changed_nested_source():
    record, envelope, frozen = feedback_shell.fixture(candidate=True)
    for question in envelope["questions"]:
        attach(question)
    frozen["questions"] = deepcopy(envelope["questions"])
    result = feedback_shell.run("read", record=record, responses=[feedback_shell.ok(envelope)])
    assert result["feedback"]["data"]["questions"] == envelope["questions"]
    content = feedback_shell.text(result["panel"])
    assert f"연결 기준 · 모델 원문: {inquiry()['correlate_by']}" in content
    assert "이유: " + inquiry()["purpose"] not in content
    frozen["questions"][0]["investigation"]["record_type"] = "현재 질문과 다른 기록"
    changed = feedback_shell.run("read", record=record, responses=[feedback_shell.ok(envelope)])
    assert changed["feedback"]["data"] is None and changed["feedback"]["error"]
