"""Synthetic premise selections, not native model or source acceptance."""
from copy import deepcopy

import pytest
from test_record_plan_selection import elk, wire

from analyzer.ai import observation_briefing as engine
from analyzer.ai import plan_reason_basis as basis
from analyzer.ai import record_plan_selection as plans


def prepared(kind="auth"):
    return engine.prepare_observation_briefing(elk(kind), reviewed_knowledge=[],
        grounding_policy=engine.OBS_SOURCE_GROUNDING_V2, question_contract=basis.CONTRACT)


def grounded_wire(p):
    value = wire(p)
    for slot in ("context_question", "evidence_question"):
        value[slot].pop("question")
        value[slot].pop("reason")
        chosen = p["context"]["record_plan_context"]["plans"][slot][0]
        value[slot]["reason_ids"] = [chosen["selection"]["reason_options"][0]["id"]]
    return value


@pytest.mark.parametrize("kind", ["auth", "web"])
def test_wire_has_only_finite_premise_ids_and_reason_is_exact_app_rendering(kind):
    p = prepared(kind)
    system, schema = engine._generation_contract(p)
    assert system == basis.SYSTEM
    props = schema["properties"]["context_question"]["properties"]
    assert "reason" not in props and "question" not in props and "reason_ids" in props
    rows = engine._project_target_questions(grounded_wire(p), p)
    for row in rows:
        assert row["reason"] == basis.render(row["investigation"])
        assert row["question"] == row["investigation"]["selection"]["question"]
    if kind == "auth":
        assert "인증 거부를 유지" not in rows[0]["reason"]
        assert "원천 미검토" in rows[0]["reason"]
    else:
        assert "일치와 불일치는 모두 미확인" in rows[0]["reason"]
    grounding = p["context"]["observation_grounding"]
    engine.validate_observation_briefing({"summary": grounding["summary_choices"][0]["text"],
        "summary_refs": ["O1"], "questions": rows, "unknowns": [grounding["unknown_choices"][0]["text"]]}, p)


@pytest.mark.parametrize("change", [
    lambda v: v["context_question"].update(reason="실제 인증 거부를 유지합니다."),
    lambda v: v["context_question"].update(reason_ids=["P3B1"]),
    lambda v: v["context_question"].update(reason_ids=["P1B1", "P1B1"]),
    lambda v: v["context_question"].update(reason_ids=[]),
    lambda v: v["context_question"].update(reason_ids=["MADE_UP"]),
])
def test_unauthorized_claim_or_premise_rejects_without_fallback(change):
    p = prepared()
    value = grounded_wire(p)
    change(value)
    with pytest.raises(engine.BriefingUnavailable):
        engine._project_target_questions(value, p)


def test_reference_member_gap_and_binding_survive_selection():
    v = elk()
    v["retained_observation_comparison"] = {"members": [{"source_timestamp": None,
        "manager_timestamp": "2026-12-01T00:25:40Z", "metadata": {"src_port": 34228}}]}
    context = basis.grounded_context(plans.choice_context(plans.build_plan_context(v, ["O1", "A1"], ["O1", "T1"])))
    plan = context["plans"]["evidence_question"][0]
    option = plan["selection"]["reason_options"][0]
    assert option["reference_id"] == "T1" and option["member_index"] == 1
    assert option["field"] == "timestamp" and option["state"] == "NOT_PROVIDED"
    chosen = basis.select(plan, [option["id"]])
    assert "T1의 관측 1" in basis.render(chosen)
    broken = deepcopy(chosen)
    broken["selection"]["reason_options"][0]["text"] = "현재 신원은 일치하지 않습니다."
    with pytest.raises(engine.BriefingUnavailable, match="OPTIONS_CHANGED"):
        basis.validate(broken)


def test_old_v2_plan_context_is_not_mutated_by_new_contract():
    old = plans.choice_context(plans.build_plan_context(elk(), ["O1", "A1"], ["O1"]))
    before = deepcopy(old)
    basis.grounded_context(old)
    assert old == before


def test_app_reason_cannot_be_replaced_by_a_free_model_claim():
    p = prepared("web")
    rows = engine._project_target_questions(grounded_wire(p), p)
    rows[0]["reason"] = "등록 주소와 자산 식별정보가 일치하지 않습니다."
    with pytest.raises(engine.BriefingUnavailable, match="RENDERING_CHANGED"):
        engine._record_inquiry_question(rows[0], rows[0]["evidence_refs"], p, slot="CONTEXT_QUESTION")


@pytest.mark.parametrize("corrupt", [False, True])
def test_ui_labels_app_rendering_and_rejects_unbound_claim(corrupt):
    import test_observation_policy_versions_shell as shell
    record, intel, envelope = shell.sample()
    draft = envelope["briefing_draft"]
    draft["context_summary"].update(question_contract=basis.CONTRACT,
        questions_method="MODEL_SELECTED_PLANS_AND_REASON_BASIS", reason_rendering=basis.METHOD)
    draft["model_info"].update(question_contract=basis.CONTRACT,
        questions_mode="SELECTED_APP_PLAN_AND_BASIS", reason_rendering=basis.METHOD)
    for question in draft["briefing"]["questions"]:
        refs = question["evidence_refs"]
        ctx = basis.grounded_context(plans.choice_context(plans.build_plan_context(elk(), refs, refs)))
        plan = ctx["plans"]["context_question"][0]
        selected = basis.select(plan, [plan["selection"]["reason_options"][0]["id"]])
        question.update(investigation=selected, reason=basis.render(selected), question=selected["selection"]["question"])
    if corrupt:
        draft["briefing"]["questions"][0]["reason"] = "현재 자산의 신원은 일치하지 않습니다."
    result = shell.shell.BASE["run"]("read", record=record,
        responses=[shell.shell.BASE["ok"](intel), shell.shell.BASE["ok"](envelope)])
    if corrupt:
        assert result["view"]["ai"]["data"] is None
    else:
        assert result["view"]["ai"]["data"] is not None
        text = shell.shell.BASE["text"](result["panel"])
        assert "선택 근거에서 앱이 변환한 이유" in text
        assert "모델의 자유 설명이 아닙니다" in text
