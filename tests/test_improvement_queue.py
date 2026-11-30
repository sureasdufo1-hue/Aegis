"""Synthetic saved-proposal projection/API and fixed-document boundaries."""
import hashlib
from copy import deepcopy

from test_investigation_work_api import BASE, create
from test_investigation_work_api import system as system  # noqa: PLC0414 -- fixture re-export
from test_published_observation_followup import sample

from dashboard.improvement_queue import build_improvement_queue
from dashboard.investigation_followup import published_saved_candidate


def candidate():
    return {"candidate_id": "a" * 64, "case_id": "fixture-case", "kind": "PLAYBOOK_UPDATE",
            "created_at_utc": "2026-11-29T00:00:00Z", "lesson": "Synthetic lesson",
            "proposed_change": "<script>Never render HTML</script>", "expected_result": "Future comparison only",
            "status": "PROPOSAL_ONLY", "applied": False, "actions_created": 0, "origin": "HISTORICAL_MEASURED"}


def test_saved_queue_keeps_closed_work_and_deduplicates_without_promoting_operation(system):
    client, console, _state, _path = system
    create(client)
    works = console.store.list(); works[0]["status"] = "CLOSED"
    row = candidate(); sources = [{"name": n, "status": "AVAILABLE", "records": [deepcopy(row)]} for n in ["one", "two"]]
    before = deepcopy(sources)
    value = build_improvement_queue(works, sources, publication=lambda _: None)
    assert value["candidate_count"] == 1 and value["read_candidate_count"] == 1
    item = value["candidates"][0]
    assert item["links"][0]["status"] == "CLOSED"
    assert item["operational_application"] == item["retest"] == "NOT_VERIFIED"
    assert item["current_binding"] == "NOT_CHECKED" and sources == before
    assert "<script>" not in value["report_markdown"]
    assert hashlib.sha256(value["report_markdown"].encode()).hexdigest() == value["report_sha256"]


def test_unavailable_and_conflicting_stores_never_become_global_zero():
    unavailable = [{"name": "one", "status": "UNAVAILABLE", "records": []}]
    view = build_improvement_queue([], unavailable, publication=lambda _: None)
    assert view["candidate_count"] is None and view["status"] == "PARTIAL"
    row = candidate(); other = deepcopy(row); other["lesson"] = "Conflicting content"
    view = build_improvement_queue([], [{"name": "one", "status": "AVAILABLE", "records": [row, other]}], publication=lambda _: None)
    assert view["candidate_count"] is None and view["conflicting_candidate_ids"] == [row["candidate_id"]]


def test_api_never_calls_source_or_model_and_preserves_journal(system):
    client, console, state, path = system
    create(client); before = path.read_bytes(); state["offline"] = True
    console.case_source = lambda *_: (_ for _ in ()).throw(AssertionError("NO_SOURCE_CALL"))
    console.saved_candidate_sources = lambda: [{"name": "test", "status": "AVAILABLE", "records": [candidate()]}]
    response = client.get(BASE + "/improvement-queue")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["candidate_count"] == 1 and response.json()["model_calls"] == 0
    assert path.read_bytes() == before
    assert client.get(BASE + "/improvement-queue?path=external").status_code == 400
    assert client.get(BASE + "/improvement-queue", headers={"Origin": "https://outside.invalid"}).status_code == 403
    console.saved_candidate_sources = lambda: (_ for _ in ()).throw(OSError("PRIVATE_ERROR"))
    assert client.get(BASE + "/improvement-queue").json()["candidate_count"] is None


def test_fixed_publication_can_be_read_without_claiming_current_binding():
    _, record = sample(); record["source_origin"] = "NOT_VERIFIED"
    before = deepcopy(record)
    result = published_saved_candidate(record)
    assert result["candidate_binding_status"] == "NOT_CHECKED"
    assert result["candidate_applied"] is False and result["incident_verdict"] == "UNRESOLVED"
    assert result["review"]["authenticated_approval"] is False and record == before
