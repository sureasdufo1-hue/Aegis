"""Synthetic reviewed-lesson UI; no model, live source or authenticated approval."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
AUTH = runpy.run_path(str(ROOT / "tests/test_auth_briefing_summary_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")
PUBLICATION = "auth-observation-boundary-v1"
HARNESS = BASE["HARNESS"].replace("requestWorkObservationBriefing,resetWorkObservation};",
    "requestWorkObservationBriefing,requestWorkObservationKnowledge,resetWorkObservation};").replace(
    "if(input.action==='dirty-generate')",
    "if(['knowledge-read','knowledge-select','knowledge-clear','knowledge-dirty'].includes(input.action)){"
    "await a.requestWorkObservationBriefing('read');await a.requestWorkObservationKnowledge('read');"
    "if(input.action==='knowledge-dirty'){w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED'};}"
    "if(input.action!=='knowledge-read')await a.requestWorkObservationKnowledge(input.action==='knowledge-clear'?'clear':'select');}"
    "if(input.action==='dirty-generate')")


def sample():
    record, intel, envelope = AUTH["sample"]()
    # The existing shared auth sample is 5715 SUCCESS. Only the explicitly
    # reviewed 5760 FAILURE source is eligible for this lesson's UI.
    fields = {"rule_id": "5760", "native_level": 5, "auth_outcome": "FAILURE"}
    record["detail"]["work"]["context"]["native_facts"]["observation"].update(fields)
    intel["observation"].update(fields)
    return record, intel, envelope


def selection(record, selected=False):
    row = record["detail"]["work"]
    return {"schema_version": 1, "scope": "EXPLICIT_OBSERVATION_KNOWLEDGE_SELECTION_ONLY",
        "work_id": row["work_id"], "work_revision": row["revision"], "source_context_sha256": row["context"]["source_context_sha256"],
        "selection_sha256": ("7" if selected else "6") * 64,
        "selected_publication_id": PUBLICATION if selected else None, "selection_status": "SELECTED" if selected else "NOT_SELECTED",
        "publication_id": PUBLICATION, "publication_status": "AVAILABLE", "document_id": "auth-observation-boundary", "document_sha256": "d" * 64,
        "review": {"status": "APPROVED", "reviewer": "Synthetic text reviewer", "review_reference": "SYNTHETIC-REVIEW",
            "principal_trust": "LOCAL_SELF_REPORTED", "authenticated_approval": False, "reviewed_at": "2030-01-01T00:00:00Z"},
        "validity": {"valid_from": "2030-01-01T00:00:00Z", "valid_until": "2030-01-31T00:00:00Z", "decision_basis": "USER_EXPLICIT_FOR_THIS_PUBLICATION"},
        "writable": True, "authenticated_approval": False, "model_calls": 0, "actions_created": 0, "approval_requests": []}


def run(action, *, before=None, after=None, result=None):
    record, intel, old = sample()
    responses = [BASE["ok"](intel), BASE["ok"](old), BASE["ok"](before or selection(record))]
    if action not in {"knowledge-read", "knowledge-dirty"}:
        chosen = after or selection(record, selected=action != "knowledge-clear")
        responses.extend([BASE["ok"](chosen), BASE["ok"](result or {
            **BASE["briefing"](record, intel, draft=False), "status": "unavailable", "error": "OBSERVATION_CACHED_INPUT_CHANGED",
            "knowledge_selection": chosen})])
    native = subprocess.run([BASE["NODE"], "-e", HARNESS, str(ROOT / "dashboard/static/console.js"), str(ROOT / "dashboard/static/investigation-work.js")],
        input=json.dumps({"action": action, "detail": record["detail"], "responses": responses}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert native.returncode == 0, native.stderr
    data = json.loads(native.stdout); assert not data.get("rejected"), data
    return record, old, data


def test_explicit_status_read_keeps_draft_and_makes_only_get_requests():
    _record, old, data = run("knowledge-read")
    assert data["view"]["ai"]["data"]["draft"] == old["briefing_draft"]
    assert [row["method"] for row in data["requests"]] == ["GET", "GET", "GET"]
    assert "업무별 선택" in BASE["text"](data["panel"]) and "자동 갱신 없음" in BASE["text"](data["panel"])


def test_explicit_selection_posts_only_id_and_revision_then_shows_changed_input():
    record, _old, data = run("knowledge-select")
    requests = data["requests"]
    assert [row["method"] for row in requests] == ["GET", "GET", "GET", "POST", "GET"]
    assert requests[3]["url"].endswith("/ai-briefing/knowledge")
    assert json.loads(requests[3]["body"]) == {"expected_revision": record["detail"]["work"]["revision"],
        "expected_selection_sha256": "6" * 64, "publication_id": PUBLICATION}
    assert data["view"]["ai"]["data"]["draft"] is None and data["view"]["ai"]["data"]["inputChanged"]
    assert data["work"] == record["detail"] and "LOCAL_SELF_REPORTED" in BASE["text"](data["panel"])


def test_dirty_question_answers_prevent_selection_and_are_not_discarded():
    _record, _old, data = run("knowledge-dirty")
    assert all(row["method"] == "GET" for row in data["requests"])
    assert data["questionResponses"] == {"KEEP": "UNSAVED"} and data["questionsDirty"] is True
    assert "작성 중인 업무·질문·검토 의견을 유지" in BASE["text"](data["panel"])


def test_selected_d1_is_displayed_only_with_matching_fixed_publication_metadata():
    record, intel, envelope = sample(); chosen = selection(record, True)
    envelope["knowledge_selection"] = chosen
    envelope["briefing_draft"]["references"].append({"id": "D1", "kind": "REVIEWED_KNOWLEDGE", "label": "Synthetic selected SSH lesson",
        "sha256": "d" * 64, "hash_scope": "REVIEWED_DOCUMENT_BYTES", "text": "## 한계·읽기 전용 다음 조사\n원천 분류와 침해 판단을 구분합니다.",
        "chunk_id": "synthetic-auth", "source_version": "SYNTHETIC-v1", "access_scope": "explicit-auth-observation-reference",
        "use": "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"})
    valid = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](envelope)])
    assert valid["view"]["ai"]["data"]["draft"] is not None
    assert "명시 선택한 인증 관측 교훈" in BASE["text"](valid["panel"])
    invalid = deepcopy(envelope); invalid["knowledge_selection"]["document_sha256"] = "9" * 64
    rejected = BASE["run"]("read", record=record, responses=[BASE["ok"](intel), BASE["ok"](invalid)])
    assert rejected["view"]["ai"]["data"] is None
