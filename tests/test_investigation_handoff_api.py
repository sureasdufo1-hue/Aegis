"""Synthetic source-bound handoff HTTP checks; no live model or detector."""
import hashlib
from copy import deepcopy

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from dashboard.investigation_work import WorkStore
from dashboard.investigation_work_api import WorkConsole

BASE = "/api/console/investigation-work"
ORIGIN = "http://127.0.0.1:8878"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}
ORIGINAL = "# Synthetic original case report\n\nBENIGN and original review stay separate.\n\n"


@pytest.fixture
def system(tmp_path):
    case_id = "web-sql-20261126-01"
    case = {"case": {"id": case_id, "title": "SYNTHETIC source web", "origin": "HISTORICAL_MEASURED",
                     "evidence_id": "EV-SYNTHETIC-999", "verdict": "BENIGN", "classification_verdict": None,
                     "reasoning": "Authorized synthetic marker", "alert_count": 1},
            "alerts": [{"id": "fixture-alert", "engine": "Suricata", "sid": 9010001, "rev": 3}],
            "evidence": [{"id": "fixture-pcap", "kind": "PCAP", "sha256": "a" * 64, "bytes": 100}]}
    card = {"case_id": case_id, "scope": "RETAINED_CASE_INTELLIGENCE_ONLY", "origin": "HISTORICAL_MEASURED",
            "generator": "REVIEWED_CASE_PROJECTION", "model_executed": False,
            "next_investigations": [{"text": "합성 사례의 요청과 응답을 구분합니다.", "evidence_refs": ["fixture-pcap"]}],
            "feedback": {"lesson": "합성 표식과 침해는 별도입니다.", "proposed_improvement": "향후 조사 절차를 검토합니다.",
                         "status": "PROPOSAL_ONLY", "applied": False, "evidence_refs": ["EV-SYNTHETIC-999"]}}
    asset = {"asset": {"id": "fixture-asset", "label": "SYNTHETIC unverified asset"}, "context_sha256": "c" * 64,
             "references": [{"id": "fixture-ref"}], "source_status": [{"status": "AVAILABLE"}],
             "counts": {}, "soc_cases": [], "vulnerability_findings": [], "response_cases": [], "product_assessments": []}
    state = {"callback_failure": False, "change_during_callback": False, "source_unavailable": False, "calls": []}

    def case_source(identity):
        if state["source_unavailable"]:
            raise HTTPException(503, "SYNTHETIC_SOURCE_UNAVAILABLE")
        assert identity == case_id
        return deepcopy(case)

    def asset_source(identity, origin):
        assert identity == "fixture-asset"
        return {**deepcopy(asset), "origin": {"measured": "HISTORICAL_MEASURED", "unverified": "NOT_VERIFIED"}[origin]}

    def case_handoff(identity):
        state["calls"].append(identity)
        if state["callback_failure"]:
            raise RuntimeError("SYNTHETIC_CALLBACK_UNAVAILABLE")
        if state["change_during_callback"]:
            case["case"]["reasoning"] = "Synthetic source changed during callback"
        return {"intelligence": deepcopy(card), "improvements": None}

    console = WorkConsole(case_source=case_source, asset_source=asset_source, case_report=lambda _id: ORIGINAL,
                          asset_report=lambda _id, _origin: ORIGINAL, case_handoff=case_handoff)
    store = WorkStore(tmp_path / "work.json")
    console.configure(store)
    app = FastAPI()
    app.include_router(console.router)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000), headers=HEADERS) as client:
        row = client.post(BASE, json={"subject_type": "case", "subject_id": case_id, "origin": "measured",
                                     "actor": "Synthetic analyst", "reason": "Register the synthetic work"}).json()["work"]
        yield client, console, store, state, row


def test_explicit_get_is_source_bound_read_only_and_preserves_native_report_suffix(system):
    client, _, store, state, work = system
    before = store.path.read_bytes()
    response = client.get(f"{BASE}/{work['work_id']}/handoff")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    value = response.json()
    assert value["work_id"] == work["work_id"] and value["work_revision"] == 1
    assert value["source_context_sha256"] == work["context"]["source_context_sha256"]
    assert value["source_binding_status"] == "CURRENT" and value["handoff"]["status"] == "AVAILABLE"
    assert value["authority"]["actions_created"] == 0 and value["authority"]["approval_requests"] == []
    assert state["calls"] == [work["context"]["subject_id"]]
    report = client.get(f"{BASE}/{work['work_id']}/report").json()
    assert report["report_markdown"].endswith(ORIGINAL)
    assert report["base_report_sha256"] == hashlib.sha256(ORIGINAL.encode()).hexdigest()
    assert "후속 조사·개선 인계" in report["report_markdown"]
    assert "PLANNING_ONLY" in report["report_markdown"] and store.path.read_bytes() == before


@pytest.mark.parametrize("fault,expected", [("callback_failure", "UNAVAILABLE"),
    ("change_during_callback", "SOURCE_REVIEW"), ("source_unavailable", "UNAVAILABLE")])
def test_optional_callback_or_source_change_never_hides_work_or_borrows_proposal(system, fault, expected):
    client, _, store, state, work = system
    before = store.path.read_bytes()
    state[fault] = True
    value = client.get(f"{BASE}/{work['work_id']}/handoff").json()
    assert value["handoff"]["status"] == expected and value["handoff"]["proposal"] is None
    assert value["handoff"]["candidate_review"]["writable"] is False
    assert value["handoff"]["retest"]["criteria"] == []
    assert client.get(f"{BASE}/{work['work_id']}").status_code == 200
    assert store.path.read_bytes() == before
    if fault == "source_unavailable":
        assert state["calls"] == []


def test_unverified_asset_is_source_review_without_case_callback_or_candidate_readiness(system):
    client, _, store, state, _ = system
    work = client.post(BASE, json={"subject_type": "asset", "subject_id": "fixture-asset", "origin": "unverified",
                                   "actor": "Synthetic analyst", "reason": "Source verification task only"}).json()["work"]
    before = store.path.read_bytes()
    value = client.get(f"{BASE}/{work['work_id']}/handoff").json()
    assert value["handoff"]["status"] == "SOURCE_REVIEW" and value["handoff"]["proposal"] is None
    assert value["handoff"]["candidate_review"]["status"] == "NOT_SUPPORTED" and state["calls"] == []
    assert value["handoff"]["linked_cases"] == [] and store.path.read_bytes() == before


def test_handoff_rejects_cross_origin_queries_and_post_without_callbacks_or_writes(system):
    client, _, store, state, work = system
    path = f"{BASE}/{work['work_id']}/handoff"
    before = store.path.read_bytes()
    assert client.get(path, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.get(path + "?candidate_case=another-case").status_code == 400
    assert client.post(path, json={"applied": True}).status_code == 405
    assert state["calls"] == [] and store.path.read_bytes() == before


