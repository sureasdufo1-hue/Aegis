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
    _generation_payload,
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


def setup(tmp_path):
    data = snapshot((9000011, 9010001), changes=lambda event, index: event["suricata"].update(timestamp="2026-11-29T11:59:30.743298000Z"))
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
