"""Synthetic received metadata only; no actual reader, source or runtime gate."""
import hashlib
import json
from copy import deepcopy

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from analyzer.investigation import _md
from dashboard.investigation_work import WorkStore, WorkUnavailable
from dashboard.investigation_work_api import WorkConsole

ORIGIN = "http://127.0.0.1:8878"
BASE = "/api/console/investigation-work"
SUBJECT = "obs-" + "a" * 64
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}


def observation():
    return {"subject_type": "observation", "subject_id": SUBJECT, "origin": "unverified",
            "source_origin": "NOT_VERIFIED", "title": "SYNTHETIC received observation",
            "source_context_sha256": "b" * 64, "evidence_refs": [SUBJECT],
            "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                             "observed_at_utc": "2026-11-28T10:00:00Z", "incident_verdict": "UNRESOLVED",
                             "observation": {"index": "synthetic-index", "document_id": "synthetic-document",
                                             "manager_alert_id": "synthetic-manager-id", "agent_id": "001",
                                             "agent_name": "SYNTHETIC sensor", "rule_id": "100100",
                                             "signature": "SYNTHETIC metadata only"}},
            "signals": [], "observed_at": "2026-11-28T09:59:59Z"}


@pytest.fixture
def system(tmp_path):
    state = {"context": observation(), "offline": False, "unrelated_calls": 0}

    def unrelated(*_args):
        state["unrelated_calls"] += 1
        raise AssertionError("Observation must not invoke case, asset, AI or report producers")

    def source(subject_id):
        assert subject_id == SUBJECT
        if state["offline"]:
            raise ValueError("SYNTHETIC source expired")
        return deepcopy(state["context"])

    console = WorkConsole(case_source=unrelated, asset_source=unrelated, case_report=unrelated,
                          asset_report=unrelated, case_handoff=unrelated, case_questions=unrelated,
                          observation_source=source)
    path = tmp_path / "work.json"
    console.configure(WorkStore(path))
    app = FastAPI()
    app.include_router(console.router)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        yield client, console, state, path


def create(client, **changes):
    return client.post(BASE, json={"subject_type": "observation", "subject_id": SUBJECT,
                                   "origin": "unverified", "actor": "SYNTHETIC analyst",
                                   "reason": "Explicit receipt of unreviewed metadata", **changes})


def update(client, row, **changes):
    return client.post(f"{BASE}/{row['work_id']}", json={"expected_revision": row["revision"],
        "actor": "SYNTHETIC analyst", "reason": "Explicit local work update", **changes})


def test_observation_receipt_is_explicit_idempotent_and_never_an_accepted_case(system):
    client, _, state, path = system
    params = {"subject_type": "observation", "subject_id": SUBJECT, "origin": "unverified"}
    context = client.get(BASE + "/context", params=params)
    assert context.status_code == 200 and context.json()["existing_work_id"] is None
    assert client.get(BASE).json()["counts"]["total"] == 0 and not path.exists()
    response = create(client, manual_criticality="CRITICAL", exposure="EXTERNAL",
                      context_reason="Synthetic analyst context is not source verification")
    assert response.status_code == 200
    work = response.json()["work"]
    assert work["context"] == state["context"] and work["priority"]["level"] == "SOURCE_REVIEW"
    assert work["source_binding_status"] == "CURRENT" and work["context"]["signals"] == []
    assert work["actions_created"] == 0 and work["approval_requests"] == []
    assert work["case_verdict_changed"] is work["verdict_changed"] is work["knowledge_promoted"] is False
    first_bytes = path.read_bytes()
    # Re-reading the same native identity with a newer receipt clock must not
    # manufacture another work item or rewrite its original receipt snapshot.
    state["context"]["native_facts"]["observed_at_utc"] = "2026-11-28T10:00:30Z"
    repeated = create(client).json()["work"]
    assert repeated["work_id"] == work["work_id"] and repeated["revision"] == 1
    assert repeated["context"] == work["context"] and path.read_bytes() == first_bytes
    assert repeated["source_binding_status"] == "CURRENT"
    assert state["unrelated_calls"] == 0


def test_expired_observation_keeps_original_metadata_history_and_report_accessible(system):
    client, _, state, path = system
    work = create(client).json()["work"]
    original_context = deepcopy(work["context"])
    state["offline"] = True
    waiting = update(client, work, status="WAITING", next_action="Source freshness needs a separate review")
    assert waiting.status_code == 200
    work = waiting.json()["work"]
    assert work["source_binding_status"] == "UNAVAILABLE" and work["context"] == original_context
    assert work["revision"] == 2 and len(waiting.json()["history"]) == 2
    report = client.get(f"{BASE}/{work['work_id']}/report")
    assert report.status_code == 200
    payload = report.json()
    markdown = payload["report_markdown"]
    assert payload["source_binding_status"] == "UNAVAILABLE" and payload["base_report_sha256"] is None
    assert "원천 미검토(NOT_VERIFIED)" in markdown and "실제 침해 여부는 미확인" in markdown
    assert _md("synthetic-document") in markdown and _md("2026-11-28T10:00:00Z") in markdown
    assert _md("2026-11-28T09:59:59Z") in markdown and "revision 1" in markdown and "revision 2" in markdown
    assert payload["report_sha256"] == hashlib.sha256(markdown.encode()).hexdigest()
    assert WorkStore(path).get(work["work_id"])["latest"]["context"] == original_context
    assert state["unrelated_calls"] == 0


def test_changed_observation_is_stale_and_questions_are_not_supported(system):
    client, _, state, _ = system
    work = create(client).json()["work"]
    state["context"]["source_context_sha256"] = "c" * 64
    stale = client.get(f"{BASE}/{work['work_id']}").json()["work"]
    assert stale["source_binding_status"] == "STALE" and stale["context"] == work["context"]
    questions = client.get(f"{BASE}/{work['work_id']}/questions").json()["checklist"]
    assert questions["status"] == "NOT_SUPPORTED" and questions["items"] == [] and questions["writable"] is False
    handoff = client.get(f"{BASE}/{work['work_id']}/handoff").json()["handoff"]
    assert handoff["proposal"] is None and handoff["linked_cases"] == []
    assert handoff["candidate_review"]["status"] == "NOT_SUPPORTED"
    assert state["unrelated_calls"] == 0


@pytest.mark.parametrize("mutation", [
    "other_id", "wrong_type", "origin", "source_origin", "confirmed", "reference", "reviewed",
    "accepted", "incident", "naive_time", "missing_time", "extra_authority",
])
def test_untrusted_or_mismatched_server_context_never_enters_journal(system, mutation):
    client, _, state, path = system
    context = state["context"]
    if mutation == "other_id":
        context.update(subject_id="obs-" + "d" * 64, evidence_refs=["obs-" + "d" * 64])
    elif mutation == "wrong_type":
        context.update(subject_type="asset")
    elif mutation == "origin":
        context.update(origin="measured", source_origin="HISTORICAL_MEASURED")
    elif mutation == "source_origin":
        context["source_origin"] = "HISTORICAL_MEASURED"
    elif mutation == "confirmed":
        context["signals"] = [{"kind": "CONFIRMED_INCIDENT", "refs": [SUBJECT]}]
    elif mutation == "reference":
        context["evidence_refs"].append("another-case")
    elif mutation == "reviewed":
        context["native_facts"]["source_review"] = "VERIFIED"
    elif mutation == "accepted":
        context["native_facts"]["counts_as_accepted_alert"] = True
    elif mutation == "incident":
        context["native_facts"]["incident_verdict"] = "TRUE_POSITIVE"
    elif mutation == "naive_time":
        context["native_facts"]["observed_at_utc"] = "2026-11-28T10:00:00"
    elif mutation == "missing_time":
        del context["native_facts"]["observed_at_utc"]
    else:
        context["actions_created"] = 1
    assert create(client).status_code == 503
    assert not path.exists() and state["unrelated_calls"] == 0


@pytest.mark.parametrize("changes", [
    {"origin": "measured"}, {"origin": "synthetic"}, {"subject_id": "arbitrary-observation"},
    {"source_context": {"signals": []}}, {"approved": True},
])
def test_http_cannot_choose_source_facts_origin_or_approval(system, changes):
    client, _, _, path = system
    assert create(client, **changes).status_code in {400, 422}
    assert not path.exists()


def test_optional_observation_callback_absence_fails_closed_without_hiding_old_work(system):
    client, console, _, path = system
    work = create(client).json()["work"]
    console.observation_source = None
    assert create(client).status_code == 503
    assert client.get(f"{BASE}/{work['work_id']}").json()["work"]["source_binding_status"] == "UNAVAILABLE"
    assert client.get(f"{BASE}/{work['work_id']}/report").status_code == 200
    assert WorkStore(path).get(work["work_id"])["latest"]["revision"] == 1


def test_schema_one_existing_case_hashes_are_not_rewritten_by_observation_receipt(tmp_path):
    path = tmp_path / "work.json"
    store = WorkStore(path)
    old_context = {"subject_type": "case", "subject_id": "synthetic-existing-case", "origin": "measured",
                   "source_origin": "HISTORICAL_MEASURED", "title": "SYNTHETIC existing case",
                   "source_context_sha256": "e" * 64, "evidence_refs": ["synthetic-existing-case"],
                   "native_facts": {"incident_verdict": "BENIGN"}, "signals": [], "observed_at": None}
    before = store.create(old_context, actor="SYNTHETIC analyst", reason="Existing schema one record")
    store.create(observation(), actor="SYNTHETIC analyst", reason="New observation record")
    assert WorkStore(path).get(before["work_id"]) == {"latest": before, "history": [before]}
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert not any("investigation_checklist" in row for row in data["records"])
    invalid = observation()
    invalid["origin"], invalid["source_origin"] = "measured", "HISTORICAL_MEASURED"
    with pytest.raises(WorkUnavailable, match="WORK_ORIGIN_INVALID"):
        store.create(invalid, actor="SYNTHETIC analyst", reason="Must not elevate source")
