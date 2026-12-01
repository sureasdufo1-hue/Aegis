"""Synthetic plan selection checks; no native inference or source acceptance."""
import json
import re
from copy import deepcopy

import pytest
from test_observation_record_inquiry import elk

from analyzer.ai import observation_briefing as engine
from analyzer.ai import record_plan_selection as plans
from dashboard.investigation_checklist import admit_basis


def prepared(kind="web"):
    return engine.prepare_observation_briefing(elk(kind), reviewed_knowledge=[],
        grounding_policy=engine.OBS_SOURCE_GROUNDING_V2, question_contract=plans.CONTRACT)


def wire(p):
    first, second = engine._choices(p["references"])
    value = {"summary": {"text": "S1", "evidence_refs": ["O1"]}, "unknowns": ["U1"]}
    for index, slot in enumerate(("context_question", "evidence_question")):
        value[slot] = {"plan_id": p["context"]["record_plan_context"]["plans"][slot][0]["selection"]["plan_id"],
            "target_id": engine._security_question_targets(p)[slot][0]["id"],
            "question": "등록 후보의 신원은 어떤 기록으로 구분할 수 있나요?" if index == 0 else "원천 시각의 미제공은 어떤 기록으로 확인하나요?",
            "reason": "원천 시각이 미제공이므로 수신 시각과 구분해야 합니다.",
            "evidence_refs": first if index == 0 else second}
    return value


@pytest.mark.parametrize("kind", ["auth", "web"])
def test_plan_projection_preserves_model_reason_and_app_guide_attribution(kind):
    p = prepared(kind)
    original = wire(p)
    projected = engine._project_target_questions(original, p)
    grounding = p["context"]["observation_grounding"]
    value = engine.validate_observation_briefing({"summary": grounding["summary_choices"][0]["text"],
        "summary_refs": ["O1"], "questions": projected, "unknowns": [grounding["unknown_choices"][0]["text"]]}, p)
    assert value["questions"][0]["reason"] == original["context_question"]["reason"]
    assert projected[0]["reason"] != projected[0]["investigation"]["purpose"]
    assert plans.validate_selection(projected[0]["investigation"]) == projected[0]["investigation"]
    payload = engine._generation_payload(p, "PREPARATION_ONLY")
    prompt = json.loads(payload["prompt"])
    assert payload["options"]["num_ctx"] == 8192 and payload["options"]["num_predict"] == 640
    assert "record_type" in prompt["plans"]["context_question"][0]
    assert "app_response_guide" in prompt if kind == "web" else "app_response_guide" not in prompt


def test_reference_gaps_are_independent_and_missing_time_is_explicit():
    v = elk()
    v["retained_observation_comparison"] = {"members": [{"source_timestamp": None,
        "manager_timestamp": "2026-12-01T00:25:40Z", "metadata": {"src_port": 34228}}]}
    context = plans.build_plan_context(v, ["O1", "A1"], ["O1", "T1"])
    assert context["reference_availability"]["O1"]["timestamp"] == "PROVIDED_METADATA"
    assert context["reference_availability"]["T1"][0]["timestamp"] == "NOT_PROVIDED"
    assert context["reference_availability"]["T1"][0]["protocol"] == "NOT_PROVIDED"
    assert all(plan["selection"]["record_availability"] == "NOT_VERIFIED"
               for rows in context["plans"].values() for plan in rows)


def test_choice_only_wire_cannot_generate_or_rewrite_app_question():
    p = engine.prepare_observation_briefing(elk("auth"), reviewed_knowledge=[],
        grounding_policy=engine.OBS_SOURCE_GROUNDING_V2, question_contract=plans.CHOICE_CONTRACT)
    native = wire(p)
    for slot in ("context_question", "evidence_question"):
        native[slot].pop("question")
    system, schema = engine._generation_contract(p)
    assert system == plans.CHOICE_SYSTEM and "question" not in schema["properties"]["context_question"]["properties"]
    result = engine._project_target_questions(native, p)
    for question in result:
        assert question["question"] == question["investigation"]["selection"]["question"]
        assert question["reason"] == native["context_question"]["reason"]
        plans.validate_selection(question["investigation"])
    assert engine._generation_payload(p, "PREPARATION_ONLY")["options"]["num_predict"] == 512
    grounding = p["context"]["observation_grounding"]
    value = {"summary": grounding["summary_choices"][0]["text"], "summary_refs": ["O1"],
             "questions": result, "unknowns": [grounding["unknown_choices"][0]["text"]]}
    engine.validate_observation_briefing(value, p)
    changed = deepcopy(value)
    changed["questions"][0]["question"] = "앱 질문을 바꾼 다른 질문인가요?"
    with pytest.raises(engine.BriefingUnavailable, match="RECORD_PLAN_APP_QUESTION_CHANGED"):
        engine.validate_observation_briefing(changed, p)


def test_unknown_or_cross_slot_plan_is_rejected_without_substitution():
    p = prepared()
    for pid in ("P9", "P3"):
        value = wire(p)
        value["context_question"]["plan_id"] = pid
        with pytest.raises(engine.BriefingUnavailable, match="RECORD_PLAN_BINDING_INVALID"):
            engine._project_target_questions(value, p)


def test_plan_changes_are_hash_bound():
    p = prepared()
    inquiry = deepcopy(p["context"]["record_plan_context"]["plans"]["context_question"][0])
    inquiry["selection"]["reference_gaps"]["O1"]["timestamp"] = "NOT_PROVIDED"
    with pytest.raises(engine.BriefingUnavailable):
        plans.validate_selection(inquiry)


def test_wire_rejects_explanation_before_question_and_diagnostic_contains_no_text():
    p = prepared("auth")
    source = wire(p)
    sentence = "원천 시각은 미제공입니다. 원천 기록은 어떻게 확인하나요?"
    source["context_question"]["question"] = sentence
    schema = engine._generation_contract(p)[1]
    assert not re.fullmatch(schema["properties"]["context_question"]["properties"]["question"]["pattern"], sentence)
    projected = engine._project_target_questions(source, p)
    with pytest.raises(engine.ObservationQuestionInvalid) as error:
        engine._record_inquiry_question(projected[0], projected[0]["evidence_refs"], p, slot="CONTEXT_QUESTION")
    assert error.value.question_diagnostic["reason_code"] == "QUESTION_SENTENCE_COUNT_INVALID"
    assert sentence not in str(error.value.question_diagnostic)


def test_checklist_preserves_selected_plan_and_independent_model_reason():
    p = prepared()
    questions = engine._project_target_questions(wire(p), p)
    binding = {"case_id": "obs-synthetic", "source_sha256": "a"*64, "draft_sha256": "b"*64,
        "input_sha256": "c"*64, "runtime_proof_sha256": "d"*64,
        "review_id": "12345678-1234-4234-8234-123456789abc", "review_entry_sha256": "e"*64}
    basis = admit_basis({"binding": binding, "questions": questions}, "a"*64, "obs-synthetic")
    assert basis["items"][0]["investigation"] == questions[0]["investigation"]
    assert basis["items"][0]["reason"] == questions[0]["reason"]


@pytest.mark.parametrize("contract", [plans.CONTRACT, plans.CHOICE_CONTRACT])
def test_ui_displays_app_plan_separately_from_model_reason(contract):
    import test_observation_policy_versions_shell as shell
    record, intel, envelope = shell.sample()
    draft = envelope["briefing_draft"]
    draft["context_summary"]["question_contract"] = contract
    draft["model_info"]["question_contract"] = contract
    if contract == plans.CHOICE_CONTRACT:
        draft["context_summary"]["questions_method"] = "MODEL_SELECTED_APPLICATION_QUESTIONS"
        draft["model_info"]["questions_mode"] = "SELECTED_APP_PLAN_MODEL_REASON"
    for question in draft["briefing"]["questions"]:
        ref = question["evidence_refs"]
        source = elk()
        source["observation"]["timestamp"] = None
        data = plans.build_plan_context(source, ref, ref)["plans"]["context_question"][0]
        if contract == plans.CHOICE_CONTRACT:
            data = plans.choice_context({"plans": {"context_question": [data]}})["plans"]["context_question"][0]
            question["question"] = data["selection"]["question"]
        question["investigation"] = data
    result = shell.shell.BASE["run"]("read", record=record,
        responses=[shell.shell.BASE["ok"](intel), shell.shell.BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is not None
    content = shell.shell.BASE["text"](result["panel"])
    assert "앱 작성 미실행 절차" in content and "모델 선택" in content
    assert "원천 발생 시각" in content
    assert result["requests"][-1]["method"] == "GET"
