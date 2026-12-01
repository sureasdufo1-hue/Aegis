"""Synthetic local workflow/source contracts; no live event or model attestation."""
import hashlib
from copy import deepcopy

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from dashboard.investigation_work import WorkStore
from dashboard.investigation_work_api import WorkConsole

ORIGIN = "http://127.0.0.1:8878"
BASE = "/api/console/investigation-work"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}
ORIGINAL_REPORT = "# Synthetic original report\n\nSource verdict BENIGN; original AI review stays separate.\n\n"


@pytest.fixture
def system(tmp_path):
    case = {"case": {"id": "fixture-case", "title": "Synthetic benign marker", "origin": "HISTORICAL_MEASURED",
                     "evidence_id": "EV-E2E-999", "observed_at": "2026-11-26T01:00:00Z", "verdict": "BENIGN",
                     "classification_verdict": None, "reasoning": "Authorized synthetic test context", "alert_count": 1},
            "alerts": [{"id": "fixture-alert", "case_id": "fixture-case", "timestamp": "2026-11-26T01:00:00Z",
                        "origin": "HISTORICAL_MEASURED", "engine": "Suricata", "sid": 9010001, "rev": 3,
                        "signature": "SOC-ATTACK marker does not establish an incident"}],
            "evidence": [{"id": "fixture-pcap", "kind": "PCAP", "sha256": "a" * 64, "bytes": 100}]}
    asset = {"asset": {"id": "fixture-asset", "label": "Synthetic separate assessment"},
             "origin": "HISTORICAL_MEASURED", "context_sha256": "b" * 64,
             "source_status": [{"status": "AVAILABLE"}], "references": [{"id": "fixture-assessment-ref"}],
             "counts": {"soc_cases": 0, "vulnerability_findings": 1, "response_cases": 0, "product_assessments": 2},
             "soc_cases": [], "vulnerability_findings": [{"finding_id": "fixture-finding", "vulnerability_verdict": "affected_confirmed",
                                                        "manual_verdict": "NOT VERIFIED", "reference_ids": ["fixture-assessment-ref"]}],
             "response_cases": [], "product_assessments": [{"vulnerability_verdict": "affected"}, {"vulnerability_verdict": "fixed"}]}
    state = {"offline": False, "case": case, "asset": asset}

    def case_source(subject_id):
        if state["offline"]:
            raise HTTPException(503, "Synthetic source unavailable")
        if subject_id != "fixture-case":
            raise HTTPException(404, "Synthetic unknown source")
        return deepcopy(state["case"])

    def asset_source(subject_id, origin):
        if state["offline"]:
            raise HTTPException(503, "Synthetic source unavailable")
        if subject_id != "fixture-asset":
            raise HTTPException(404, "Synthetic unknown source")
        value = deepcopy(state["asset"])
        value["origin"] = {"measured": "HISTORICAL_MEASURED", "unverified": "NOT_VERIFIED", "synthetic": "SYNTHETIC"}[origin]
        return value

    console = WorkConsole(case_source=case_source, asset_source=asset_source,
                          case_report=lambda _id: ORIGINAL_REPORT, asset_report=lambda _id, _origin: ORIGINAL_REPORT)
    path = tmp_path / "work.json"
    console.configure(WorkStore(path))
    app = FastAPI()
    app.include_router(console.router)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        yield client, console, state, path


def create(client, **changes):
    return client.post(BASE, json={"subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
                                   "actor": "Synthetic analyst", "reason": "Explicitly register this retained case", **changes})


def update(client, row, **changes):
    return client.post(f"{BASE}/{row['work_id']}", json={"expected_revision": row["revision"], "actor": "Synthetic analyst",
                                                       "reason": "Explicit workflow update", **changes})


def test_context_and_empty_queue_do_not_create_work_or_promote_archive_cases(system):
    client, _, _, path = system
    context = client.get(BASE + "/context", params={"subject_type": "case", "subject_id": "fixture-case", "origin": "measured"})
    assert context.status_code == 200 and context.json()["existing_work_id"] is None
    assert context.json()["source"]["signals"] == []
    listing = client.get(BASE)
    assert listing.status_code == 200 and listing.json()["counts"]["total"] == 0
    assert not path.exists()


def test_work_lifecycle_and_report_preserve_source_and_original_report(system):
    client, _, state, path = system
    original = deepcopy(state)
    row = create(client).json()["work"]
    assert row["status"] == "NEW" and row["priority"]["level"] == "CONTEXT_REVIEW"
    active = update(client, row, status="IN_PROGRESS", manual_criticality="STANDARD", exposure="INTERNAL",
                    context_reason="Analyst-provided isolated synthetic Lab scope", next_action="Review the retained marker")
    assert active.status_code == 200
    row = active.json()["work"]
    assert row["priority"]["level"] == "ROUTINE"  # Signature ATTACK cannot override BENIGN.
    assert update(client, row, status="CLOSED").status_code == 422
    closed = update(client, row, status="CLOSED", closure_summary="The workflow check is complete; source verdict is unchanged.")
    assert closed.status_code == 200
    row = closed.json()["work"]
    assert row["revision"] == 3 and len(closed.json()["history"]) == 3
    report = client.get(f"{BASE}/{row['work_id']}/report").json()
    assert report["base_report_sha256"] == hashlib.sha256(ORIGINAL_REPORT.encode()).hexdigest()
    assert report["report_markdown"].endswith(ORIGINAL_REPORT)
    assert "NO\\_ELEVATING\\_RECORDED\\_SIGNAL" in report["report_markdown"]
    assert report["authority"]["actions_created"] == 0 and report["authority"]["approval_requests"] == []
    assert state == original
    reopened = update(client, row, status="IN_PROGRESS")
    assert reopened.status_code == 200 and reopened.json()["work"]["closure_summary"] is None
    assert WorkStore(path).get(row["work_id"])["latest"]["revision"] == 4


def test_duplicate_registration_and_conflict_never_drop_history(system):
    client, _, _, _ = system
    row = create(client).json()["work"]
    duplicate = create(client, reason="Repeated explicit request").json()["work"]
    assert duplicate["work_id"] == row["work_id"] and duplicate["revision"] == 1
    fresh = update(client, row, status="WAITING", next_action="Obtain missing business context").json()["work"]
    conflict = update(client, row, status="CLOSED", closure_summary="Stale update must not win")
    assert conflict.status_code == 409
    assert client.get(f"{BASE}/{row['work_id']}").json()["work"]["revision"] == fresh["revision"] == 2


def test_unverified_asset_remains_source_review_despite_critical_external_input(system):
    client, _, _, _ = system
    response = create(client, subject_type="asset", subject_id="fixture-asset", origin="unverified",
                      manual_criticality="CRITICAL", exposure="EXTERNAL", context_reason="Self-reported synthetic business context")
    assert response.status_code == 200
    work = response.json()["work"]
    assert work["priority"]["level"] == "SOURCE_REVIEW"
    assert work["context"]["source_origin"] == "NOT_VERIFIED" and work["case_verdict_changed"] is False
    assert work["priority"]["missing_criteria"] == ["MEASURED_SOURCE_PROVENANCE"]


def test_candidate_vex_does_not_generate_current_vulnerability_or_incident_signal(system):
    client, _, state, _ = system
    state["asset"]["vulnerability_findings"] = []
    state["asset"]["counts"]["vulnerability_findings"] = 0
    response = create(client, subject_type="asset", subject_id="fixture-asset", manual_criticality="CRITICAL",
                      exposure="EXTERNAL", context_reason="Synthetic analyst context")
    assert response.status_code == 200
    assert response.json()["work"]["priority"]["level"] == "ROUTINE"


@pytest.mark.parametrize("manual", ["FALSE_POSITIVE", "advisory_unaffected", "package_patch_confirmed"])
def test_opposing_manual_finding_judgment_is_review_not_confirmed_urgent(system, manual):
    client, _, state, _ = system
    state["asset"]["vulnerability_findings"][0]["manual_verdict"] = manual
    response = create(client, subject_type="asset", subject_id="fixture-asset", manual_criticality="CRITICAL",
                      exposure="EXTERNAL", context_reason="Synthetic analyst context")
    assert response.status_code == 200
    work = response.json()["work"]
    assert work["priority"]["level"] == "HIGH"
    assert [row["kind"] for row in work["context"]["signals"]] == ["VULNERABILITY_REVIEW"]
    assert work["context"]["native_facts"]["finding_manual_verdict_counts"] == [{"value": manual, "count": 1}]


def test_queue_orders_active_recommendations_before_closed_work_without_a_risk_score(system):
    client, _, _, _ = system
    case = create(client).json()["work"]
    source_review = create(client, subject_type="asset", subject_id="fixture-asset", origin="unverified").json()["work"]
    urgent = create(client, subject_type="asset", subject_id="fixture-asset", manual_criticality="CRITICAL",
                    exposure="EXTERNAL", context_reason="Synthetic analyst context, not a measured fact").json()["work"]
    ordered = client.get(BASE).json()["works"]
    assert [row["work_id"] for row in ordered] == [urgent["work_id"], source_review["work_id"], case["work_id"]]
    assert [row["priority"]["level"] for row in ordered] == ["URGENT", "SOURCE_REVIEW", "CONTEXT_REVIEW"]
    update(client, urgent, status="CLOSED", closure_summary="Synthetic workflow ended; original verdict unchanged")
    assert client.get(BASE).json()["works"][-1]["work_id"] == urgent["work_id"]
    assert all("score" not in row["priority"] for row in ordered)


def test_stale_or_unavailable_source_masks_current_priority_without_blocking_local_status(system):
    client, _, state, _ = system
    row = create(client).json()["work"]
    state["case"]["case"]["reasoning"] = "Synthetic source revision"
    stale = client.get(f"{BASE}/{row['work_id']}").json()["work"]
    assert stale["source_binding_status"] == "STALE" and stale["priority"]["level"] == "SOURCE_REVIEW"
    report = client.get(f"{BASE}/{row['work_id']}/report").json()
    assert report["base_report_sha256"] is None and ORIGINAL_REPORT not in report["report_markdown"]
    state["offline"] = True
    waiting = update(client, row, status="WAITING", next_action="Recheck source availability")
    assert waiting.status_code == 200
    assert waiting.json()["work"]["source_binding_status"] == "UNAVAILABLE"
    assert waiting.json()["history"][0]["priority"]["level"] == "CONTEXT_REVIEW"


@pytest.mark.parametrize("origin", ["https://example.invalid", "null", ""])
def test_cross_origin_writes_are_rejected_without_journal(system, origin):
    client, _, _, path = system
    response = client.post(BASE, headers={**HEADERS, "Origin": origin}, json={"subject_type": "case", "subject_id": "fixture-case",
        "origin": "measured", "actor": "Synthetic", "reason": "Rejected origin"})
    assert response.status_code == 403 and not path.exists()


def test_cross_origin_reads_and_forbidden_source_query_fields_are_rejected(system):
    client, _, _, _ = system
    assert client.get(BASE, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.get(BASE, params={"path": "private.json"}).status_code == 400
    assert client.get(BASE + "/context", params={"subject_type": "case", "subject_id": "fixture-case", "origin": "unverified"}).status_code == 400


def test_store_unconfigured_is_unavailable_not_confirmed_empty(system):
    client, console, _, _ = system
    console.configure(None)
    assert client.get(BASE).status_code == 503
    response = client.get(BASE + "/context", params={"subject_type": "case", "subject_id": "fixture-case"}).json()
    assert response["writable"] is False and response["store_status"] == "UNAVAILABLE"


def test_real_console_rejects_extra_fact_or_approval_inputs_with_content_free_error():
    import dashboard.app as api

    with TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        response = client.post(BASE, json={"subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
            "actor": "Synthetic", "reason": "PRIVATE_INPUT_DO_NOT_ECHO", "approved": True,
            "source_context": {"verdict": "TRUE_POSITIVE"}})
        assert response.status_code == 422
        assert response.json() == {"detail": "INVESTIGATION_WORK_INPUT_INVALID"}
        assert "PRIVATE_INPUT_DO_NOT_ECHO" not in response.text
