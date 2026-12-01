"""Synthetic local HTTP/journal contracts; no external source or model execution."""
from copy import deepcopy
from hashlib import sha256

import pytest
from test_investigation_work_api import BASE, HEADERS, create, update
from test_investigation_work_api import (
    system as system,  # noqa: PLC0414 -- shared local HTTP fixture
)
from test_record_investigation import responses

from analyzer.investigation import _md
from dashboard import record_investigation as module
from dashboard.investigation_work import WorkStore


def reference(client, row, topic="sqli"):
    return client.get(f"{BASE}/{row['work_id']}/record-checks", params={"topic": topic})


def payload(row, checks):
    return {"expected_revision": row["revision"], "topic": checks["basis"]["topic"],
            "basis_sha256": checks["basis_sha256"], "actor": "Synthetic local analyst",
            "reason": "Record answers about existing references only", "responses": responses(checks)}


def test_get_requires_explicit_selection_without_sid_and_never_mutates_journal(system):
    client, _, _, path = system
    row = create(client).json()["work"]
    before = path.read_bytes()
    view = client.get(f"{BASE}/{row['work_id']}/record-checks").json()
    checks = view["record_checks"]
    assert checks["status"] == "NOT_SELECTED" and checks["basis"] is checks["basis_sha256"] is None
    assert checks["items"] == [] and not checks["writable"] and checks["suggested_topic"] is None
    assert len(checks["available_topics"]) == 19
    assert set(checks["available_topics"][0]) == {"topic", "title", "family"}
    checks = reference(client, row).json()["record_checks"]
    assert checks["status"] == "AVAILABLE" and checks["selection_basis"] == "EXPLICIT_REFERENCE"
    assert checks["basis"]["source_context_sha256"] == row["context"]["source_context_sha256"]
    assert path.read_bytes() == before and "record_investigation" not in WorkStore(path).get(row["work_id"])["latest"]


@pytest.mark.parametrize("source_status", ["CURRENT", "STALE", "UNAVAILABLE"])
def test_manual_reference_answers_use_frozen_context_without_claiming_ai_adoption(system, source_status):
    client, _, state, path = system
    row = create(client).json()["work"]
    if source_status == "STALE":
        state["case"]["case"]["reasoning"] = "Synthetic changed source"
    elif source_status == "UNAVAILABLE":
        state["offline"] = True
    view = reference(client, row).json()
    assert view["source_binding_status"] == source_status
    checks = view["record_checks"]
    assert checks["writable"] and checks["source_review"] == "NOT_VERIFIED"
    body = payload(row, checks)
    body["responses"][0].update(status="UNKNOWN", answer="The retained context does not contain this server record.")
    result = client.post(f"{BASE}/{row['work_id']}/record-checks", json=body)
    assert result.status_code == 200
    saved = result.json()["work"]
    assert saved["revision"] == 2 and saved["source_binding_status"] == source_status
    assert saved["context"] == row["context"] and "investigation_checklist" not in saved
    assert saved["record_investigation"]["items"][0]["status"] == "UNKNOWN"
    assert saved["principal_trust"] == "LOCAL_SELF_REPORTED" and saved["actions_created"] == 0
    assert not saved["case_verdict_changed"] and not saved["knowledge_promoted"]
    subsequent = update(client, saved, status="WAITING").json()["work"]
    assert subsequent["record_investigation"] == saved["record_investigation"]
    assert len(WorkStore(path).get(row["work_id"])["history"]) == 3


def test_exact_sid_suggestion_does_not_require_model_or_current_reader(tmp_path):
    from test_retained_observation_comparison import setup

    _, store, (_, row) = setup(tmp_path, sql_native=True)
    before = store.path.read_bytes()
    checks = module.record_checks_view({**row, "source_binding_status": "UNAVAILABLE"})
    assert checks["suggested_topic"] == "sqli" and checks["selection_basis"] == "EXACT_SID_REFERENCE"
    assert checks["basis"]["topic"] == "sqli" and checks["writable"]
    assert store.path.read_bytes() == before


@pytest.mark.parametrize("changes", [
    {"basis_sha256": "f" * 64},
    {"expected_revision": 999},
])
def test_hash_or_revision_mismatch_cannot_save(system, changes):
    client, _, _, path = system
    row = create(client).json()["work"]
    checks = reference(client, row).json()["record_checks"]
    before = path.read_bytes()
    body = {**payload(row, checks), **changes}
    assert client.post(f"{BASE}/{row['work_id']}/record-checks", json=body).status_code == 409
    assert path.read_bytes() == before


@pytest.mark.parametrize("replacement", [
    {"status": "EVIDENCE_RECORDED", "answer": "No reference given"},
    {"status": "UNKNOWN", "answer": None},
    {"status": "EVIDENCE_RECORDED", "answer": "Cross-source", "answer_evidence_refs": ["OTHER-SOURCE"]},
])
def test_incomplete_or_cross_source_answers_rejected_before_mutation(system, replacement):
    client, _, _, path = system
    row = create(client).json()["work"]
    checks = reference(client, row).json()["record_checks"]
    body = payload(row, checks)
    body["responses"][0].update(replacement)
    before = path.read_bytes()
    response = client.post(f"{BASE}/{row['work_id']}/record-checks", json=body)
    assert response.status_code == 422 and response.json() == {"detail": "WORK_RECORD_CHECKS_INVALID"}
    assert path.read_bytes() == before


def test_stored_reference_is_frozen_and_closed_work_rejects_new_answers(system, monkeypatch):
    client, _, _, path = system
    row = create(client).json()["work"]
    checks = reference(client, row).json()["record_checks"]
    row = client.post(f"{BASE}/{row['work_id']}/record-checks", json=payload(row, checks)).json()["work"]
    assert reference(client, row, "xss").status_code == 409
    original_catalog = module.template_catalog()
    changed = deepcopy(original_catalog)
    changed[0]["version"] += "-future"
    monkeypatch.setattr(module, "template_catalog", lambda: changed)
    view = client.get(f"{BASE}/{row['work_id']}/record-checks").json()["record_checks"]
    assert view["status"] == "STALE" and not view["writable"]
    assert view["basis_sha256"] == checks["basis_sha256"]
    assert client.post(f"{BASE}/{row['work_id']}/record-checks", json=payload(row, view)).status_code == 409
    assert WorkStore(path).get(row["work_id"])["latest"]["revision"] == 2
    monkeypatch.setattr(module, "template_catalog", lambda: original_catalog)
    row = update(client, row, status="CLOSED", closure_summary="Synthetic local closure").json()["work"]
    view = reference(client, row).json()["record_checks"]
    assert view["status"] == "AVAILABLE" and not view["writable"]
    assert client.post(f"{BASE}/{row['work_id']}/record-checks", json=payload(row, view)).status_code == 409


def test_routes_keep_existing_origin_query_and_explicit_write_guards(system):
    client, _, _, path = system
    row = create(client).json()["work"]
    route = f"{BASE}/{row['work_id']}/record-checks"
    checks = reference(client, row).json()["record_checks"]
    before = path.read_bytes()
    assert client.get(route, params={"topic": "missing"}).status_code == 422
    assert client.get(route + "?topic=sqli&topic=xss").status_code == 400
    assert client.get(route, params={"path": "PRIVATE"}).status_code == 400
    assert client.get(route, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.post(route, headers={**HEADERS, "Origin": "https://example.invalid"}, json=payload(row, checks)).status_code == 403
    assert client.post(route, headers={**HEADERS, "X-Aegis-Review": "no"}, json=payload(row, checks)).status_code == 403
    assert path.read_bytes() == before


@pytest.mark.parametrize("stale", [False, True])
def test_report_exports_only_saved_manual_answers_and_frozen_basis(system, monkeypatch, stale):
    client, _, state, path = system
    row = create(client).json()["work"]
    route = f"{BASE}/{row['work_id']}"
    assert "## 앱 조사 기록 확인" not in client.get(route + "/report").json()["report_markdown"]
    checks = reference(client, row).json()["record_checks"]
    body = payload(row, checks)
    body["responses"][0].update(status="UNKNOWN", answer="Provided metadata has no same-request DB record reference.")
    row = client.post(route + "/record-checks", json=body).json()["work"]
    if stale:
        changed = deepcopy(module.template_catalog())
        changed[0]["version"] += "-future"
        monkeypatch.setattr(module, "template_catalog", lambda: changed)
    state["offline"] = True
    before = path.read_bytes()
    result = client.get(route + "/report").json()
    text = result["report_markdown"]
    assert text.count("## 앱 조사 기록 확인 · 분석가 답변") == 1
    assert _md(body["responses"][0]["answer"]) in text
    assert checks["basis_sha256"] in text and row["context"]["source_context_sha256"] in text
    assert "LOCAL_SELF_REPORTED" in text and "AI 채택·원천 검토·검증 PASS·침해 판정·조치 승인이 아닙니다" in text
    assert "상태: " + ("STALE" if stale else "AVAILABLE") in text
    assert "/api/console/playbooks/04-app-record-review" in text
    assert sha256(text.encode()).hexdigest() == result["report_sha256"]
    assert result["authority"]["actions_created"] == 0 and not result["authority"]["case_verdict_changed"]
    assert result["source_binding_status"] == "UNAVAILABLE" and path.read_bytes() == before


@pytest.mark.parametrize("error_type", [KeyError, TypeError, ValueError])
def test_current_guide_failure_keeps_valid_saved_answers_readable(system, monkeypatch, error_type):
    client, _, _, path = system
    row = create(client).json()["work"]
    checks = reference(client, row).json()["record_checks"]
    row = client.post(f"{BASE}/{row['work_id']}/record-checks", json=payload(row, checks)).json()["work"]
    before = path.read_bytes()

    def broken_guide(_template):
        raise error_type("Synthetic unavailable current reference")

    monkeypatch.setattr(module, "investigation_template", broken_guide)
    view = client.get(f"{BASE}/{row['work_id']}/record-checks").json()["record_checks"]
    assert view["status"] == "STALE" and not view["writable"]
    assert view["basis_sha256"] == checks["basis_sha256"] and view["basis"] == checks["basis"]
    report = client.get(f"{BASE}/{row['work_id']}/report").json()["report_markdown"]
    assert "## 앱 조사 기록 확인" in report and "상태: STALE" in report
    assert path.read_bytes() == before
