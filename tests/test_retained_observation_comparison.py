"""Synthetic journal/AI-wire/DOM checks; no native source or model execution."""
import json
from copy import deepcopy
from datetime import timedelta

import pytest
from test_elk_correlation import snapshot
from test_elk_logs_shell import NODE, fixture, run
from test_elk_reader_contract import NOW
from test_investigation_timeline_shell import run as run_timeline

from analyzer.ai.investigation_briefing import BriefingUnavailable
from analyzer.ai.observation_briefing import (
    OBS_SOURCE_GROUNDING_V2,
    SECURITY_QUESTION_PATTERN,
    ObservationQuestionInvalid,
    _choices,
    _generation_contract,
    _generation_payload,
    _security_question_targets,
    _v2_question,
    prepare_observation_briefing,
)
from dashboard.elk_observations import ElkObservationCache
from dashboard.investigation_timeline import retained_observation_references, timeline_view
from dashboard.investigation_work import WorkStore
from dashboard.observation_intelligence import (
    ObservationIntelligenceUnavailable,
    build_observation_intelligence,
)
from dashboard.observation_report import append_observation_intelligence


def setup(tmp_path, *, sql_native=False):
    data = snapshot((9000011, 9010001), changes=lambda event, index: event["suricata"].update(timestamp="2026-11-29T11:59:30.743298000Z"))
    if sql_native:
        data["events"][1].update(rule_id="100102", native_level=10)
    cache = ElkObservationCache()
    receipt = cache.publish(data["events"], observed_at=NOW, review_expires_at=NOW + timedelta(minutes=5))
    store = WorkStore(tmp_path / "work.json")
    rows = [store.create(cache.context(row["id"], now=NOW), actor="Synthetic analyst",
                         reason="Explicit synthetic observation registration") for row in receipt["rows"]]
    return data, store, rows


def save(store, anchor, selected, note=""):
    return store.save_timeline(anchor["work_id"], expected_revision=anchor["revision"], actor="Synthetic analyst",
        reason="Explicitly preserve comparison", selected=[{"work_id": selected["work_id"],
            "expected_revision": selected["revision"], "note": note}],
        analyst_assessment={"verdict": "UNRESOLVED", "reason": "UNTRUSTED_ANALYST_PROSE_DO_NOT_PASS_TO_MODEL",
                            "evidence_work_ids": [anchor["work_id"], selected["work_id"]]})


def intelligence(row):
    return build_observation_intelligence({**row, "actions_created": 0, "approval_requests": [],
        "verdict_changed": False, "case_verdict_changed": False, "knowledge_promoted": False},
        asset_details=[], related_cases=[], now=NOW)


def test_frozen_registered_observation_enters_report_and_exact_ai_wire_without_analyst_prose(tmp_path):
    _, store, (anchor, selected) = setup(tmp_path)
    saved = save(store, anchor, selected, "UNTRUSTED_NOTE_DO_NOT_PASS_TO_MODEL")
    result = intelligence(saved)
    retained = result["retained_observation_comparison"]
    assert retained["members"][0]["work_revision"] == 1
    assert retained["members"][0]["source_context_sha256"] == selected["context"]["source_context_sha256"]
    assert retained["members"][0]["source_timestamp"] == "2026-11-29T11:59:30.743298000Z"
    assert retained["members"][0]["same_incident"] == "NOT_ESTABLISHED"
    prepared = prepare_observation_briefing(result, reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)
    wire = _generation_payload(prepared, "SYNTHETIC_PREPARATION_NO_MODEL")
    prompt = json.loads(wire["prompt"])
    assert prompt["question_reference_contract"]["evidence_question"] == ["O1", "T1"]
    assert next(row for row in prompt["refs"] if row["id"] == "T1")["kind"] == "RELATED_REGISTERED_OBSERVATIONS"
    assert "UNTRUSTED_NOTE_DO_NOT_PASS_TO_MODEL" not in wire["prompt"]
    assert "UNTRUSTED_ANALYST_PROSE_DO_NOT_PASS_TO_MODEL" not in wire["prompt"]
    report = append_observation_intelligence("Existing report", result)
    assert "명시 저장한 관련 관측" in report and selected["context"]["source_context_sha256"] in report
    assert result["incident_verdict"] == "UNRESOLVED" and result["model_calls"] == 0


def test_later_work_revision_never_replaces_frozen_selection_and_new_selection_changes_ai_binding(tmp_path):
    _, store, (anchor, selected) = setup(tmp_path)
    before = intelligence(anchor)
    assert "retained_observation_comparison" not in before
    saved = save(store, anchor, selected)
    retained = intelligence(saved)
    assert retained["context_sha256"] != before["context_sha256"]
    updated = store.update(selected["work_id"], expected_revision=1, actor="Synthetic analyst",
        reason="Later work status is separate", status="WAITING")
    read = store.get(saved["work_id"])["latest"]
    assert intelligence(read)["context_sha256"] == retained["context_sha256"]
    assert retained_observation_references(read)["members"][0]["work_revision"] == 1
    selected_again = save(store, read, updated)
    assert intelligence(selected_again)["context_sha256"] != retained["context_sha256"]


def test_modified_comparison_binding_is_rejected_before_preparation(tmp_path):
    _, store, (anchor, selected) = setup(tmp_path)
    saved = save(store, anchor, selected)
    broken = deepcopy(saved);broken["investigation_timeline"]["selection_sha256"] = "f" * 64
    with pytest.raises(ObservationIntelligenceUnavailable):
        intelligence(broken)
    value = intelligence(saved);value["references"][-1]["sha256"] = "f" * 64
    with pytest.raises(BriefingUnavailable):
        prepare_observation_briefing(value, reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)


@pytest.mark.skipif(NODE is None, reason="Node.js required")
def test_intelligence_dom_accepts_saved_comparison_and_rejects_borrowed_revision(tmp_path):
    data, store, (anchor, selected) = setup(tmp_path)
    saved = save(store, anchor, selected)
    value = intelligence(saved)
    _, fixture_work, _ = fixture()
    detail = deepcopy(fixture_work["detail"])
    detail["work"].update({**saved, "source_binding_status": "CURRENT", "current_context_sha256": saved["context"]["source_context_sha256"]})
    assert not run(action="intelligence", data=data, detail=detail, intelligence=value).get("rejected")
    broken = deepcopy(value);broken["retained_observation_comparison"]["members"][0]["work_revision"] += 1
    assert run(action="intelligence", data=data, detail=detail, intelligence=broken)["rejected"] is True


@pytest.mark.skipif(NODE is None, reason="Node.js required")
def test_registered_timeline_dom_preserves_nine_digit_elk_source_times(tmp_path):
    _, store, (anchor, selected) = setup(tmp_path)
    saved = save(store, anchor, selected)
    _, fixture_work, _ = fixture()
    detail = deepcopy(fixture_work["detail"])
    detail["work"].update({**saved, "source_binding_status": "CURRENT", "current_context_sha256": saved["context"]["source_context_sha256"]})
    detail["history"] = store.get(saved["work_id"])["history"]
    timeline = timeline_view(saved, store.list(), {saved["work_id"]: "CURRENT", selected["work_id"]: "CURRENT"})
    timeline["authority"] = detail["authority"]
    value = run_timeline({"detail": detail, "other": selected["work_id"], "action": "read",
                          "responses": [{"status": 200, "body": timeline}]})
    assert len(value["requests"]) == 1 and value["requests"][0]["method"] == "GET"


def test_sql_coordinates_use_existing_natural_question_targets_with_honest_source_scope(tmp_path):
    _, store, (related, anchor) = setup(tmp_path, sql_native=True)
    saved = save(store, anchor, related)
    prepared = prepare_observation_briefing(intelligence(saved), reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)
    system, schema = _generation_contract(prepared)
    assert schema["properties"]["context_question"]["properties"]["question"]["pattern"] == SECURITY_QUESTION_PATTERN
    assert "target_id" in schema["properties"]["evidence_question"]["required"]
    assert "SID·서명·발생 시각은 미제공" not in system
    payload = _generation_payload(prepared, "SYNTHETIC_NO_MODEL")
    assert "별도로 제공된 EVE 원천 기재 시각" in payload["system"]
    assert "미제공 네트워크 발생시각" not in payload["system"]
    assert prepared["context"]["retained_question_policy"] == "T1_SINGLE_DIMENSION_CODES_V1"
    prompt = json.loads(payload["prompt"])
    assert prompt["question_focus"]["evidence_question"] == {
        "task": "COMPARE_DISTINCT_RETAINED_OBSERVATIONS", "choose_exactly": 1,
        "evidence_dimension_codes": ["SOURCE_RECORD_TIME_VS_RECEIVE_TIME", "FLOW_OR_SESSION_IDENTIFIER_IF_AVAILABLE"]}
    assert "보조 근거의 적용 범위 검토" not in payload["prompt"]
    targets = _security_question_targets(prepared)
    _, required = _choices(prepared["references"])
    row = {"target": targets["evidence_question"][0], "question": "두 관측의 시각과 세션 정보는 같은 흐름을 가리키나요?",
           "reason": "근접한 시각만으로 같은 흐름을 확정하지 않도록 대조합니다.", "evidence_refs": required}
    _v2_question(row, required, prepared, slot="EVIDENCE_QUESTION")
    for question in ("두 관측의 시각을 확인하나요? 같은 흐름을 가리키나요?",
                     "두 관측을 serter serter serter 기록으로 비교하나요?"):
        with pytest.raises(ObservationQuestionInvalid):
            _v2_question({**row, "question": question}, required, prepared, slot="EVIDENCE_QUESTION")
