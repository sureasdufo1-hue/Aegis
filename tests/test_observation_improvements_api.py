"""Synthetic observation feedback integration; no native model or operational action."""
from copy import deepcopy

import pytest
from test_observation_briefing_api import selected as selected  # noqa: PLC0414

import dashboard.app as api

BASE = "/api/console/investigation-work"
HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


@pytest.fixture
def feedback(selected, tmp_path, monkeypatch):
    client, wid = selected
    old_directory, old_service = api._OBSERVATION_FEEDBACK_DIRECTORY, api._OBSERVATION_IMPROVEMENTS
    directory = tmp_path / "observation-candidates"
    directory.mkdir()
    retained = deepcopy(api._observation_intelligence(wid))
    def current_intelligence(work_id):
        return {**deepcopy(retained), "work_revision": api._observation_work(work_id)["revision"]}
    monkeypatch.setattr(api, "_observation_intelligence", current_intelligence)
    api._OBSERVATION_BRIEFINGS.intelligence_loader = current_intelligence
    api.configure_observation_improvements(candidate_directory=directory)
    yield client, wid, directory
    api._OBSERVATION_FEEDBACK_DIRECTORY, api._OBSERVATION_IMPROVEMENTS = old_directory, old_service


def reviewed_answers(client, wid):
    draft = client.post(BASE + "/" + wid + "/ai-briefing", json={}, headers=HEADERS).json()["briefing_draft"]
    reviewed = client.post(BASE + "/" + wid + "/ai-briefing/review", headers=HEADERS, json={
        "draft_sha256": draft["draft_sha256"], "decision": "ACCEPT", "reviewer": "Synthetic local reviewer",
        "reason": "Synthetic observation questions review", "corrected_summary": None, "previous_review_id": None})
    assert reviewed.status_code == 200
    questions = client.get(BASE + "/" + wid + "/questions").json()
    body = {"expected_revision": questions["work_revision"], "basis_sha256": questions["checklist"]["basis_sha256"],
            "actor": "Synthetic local analyst", "reason": "Synthetic unknown answer record",
            "responses": [{"question_id": row["question_id"], "status": "UNKNOWN",
                           "answer": "선택 입력으로 현재 신원·침해를 확정할 수 없어 미확인으로 기록합니다.",
                           "answer_evidence_refs": []} for row in questions["checklist"]["items"]]}
    response = client.post(BASE + "/" + wid + "/questions", json=body, headers=HEADERS)
    assert response.status_code == 200


def test_reviewed_saved_answers_create_proposal_and_append_report_without_changing_work(feedback):
    client, wid, directory = feedback
    path = BASE + "/" + wid + "/improvements"
    assert client.get(path).json()["candidate_writable"] is False
    reviewed_answers(client, wid)
    before_work = client.get(BASE + "/" + wid).json()
    view = client.get(path).json()
    assert view["candidate_writable"] is True and view["source_origin"] == "NOT_VERIFIED"
    assert before_work["work"]["source_binding_status"] == "UNAVAILABLE"
    payload = {"expected_revision": view["work_revision"], "basis_sha256": view["basis_sha256"], "kind": "PLAYBOOK_UPDATE"}
    created = client.post(path, headers=HEADERS, json=payload)
    assert created.status_code == 200
    candidate = created.json()["candidates"][0]
    assert candidate["record"]["applied"] is False and candidate["binding_status"] == "CURRENT"
    assert client.post(path, headers=HEADERS, json=payload).status_code == 200
    assert len(list(directory.glob("*.json"))) == 1
    assert client.get(BASE + "/" + wid).json() == before_work
    report = client.get(BASE + "/" + wid + "/report").json()["report_markdown"]
    assert candidate["record"]["candidate_id"] in report and "미적용 제안" in report
    summary = client.get(BASE).json()["followup_summary"]
    assert summary["candidate_count"] == 1 and summary["question_counts"]["unknown"] == 2


def test_feedback_has_fixed_local_contract_and_rejects_changed_revision(feedback):
    client, wid, directory = feedback
    reviewed_answers(client, wid)
    path = BASE + "/" + wid + "/improvements"
    view = client.get(path).json()
    payload = {"expected_revision": view["work_revision"], "basis_sha256": view["basis_sha256"], "kind": "PLAYBOOK_UPDATE"}
    assert client.post(path, headers=HEADERS, json={**payload, "expected_revision": 1}).status_code == 409
    assert client.post(path, headers=HEADERS, json={**payload, "kind": "DETECTION_TUNING"}).status_code == 422
    assert client.post(path, headers=HEADERS, json={**payload, "applied": True}).status_code == 422
    assert client.post(path, headers={**HEADERS, "Origin": "https://outside.invalid"}, json=payload).status_code == 403
    assert client.get(path + "?path=private").status_code == 400
    assert list(directory.iterdir()) == []
