"""Synthetic workflow fixtures; native model evidence is recorded separately."""
from copy import deepcopy

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from dashboard.investigation_handoff import build_handoff
from dashboard.investigation_work import WorkStore
from dashboard.investigation_work_api import WorkConsole


def context(checked=False, synthetic=False, executed=True):
    return {"subject_type": "observation", "subject_id": "obs-" + "a" * 64, "origin": "unverified",
        "source_origin": "NOT_VERIFIED", "title": "SYNTHETIC canary fixture", "source_context_sha256": "b" * 64,
        "evidence_refs": ["obs-" + "a" * 64], "signals": [], "observed_at": None,
        "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
            "incident_verdict": "UNRESOLVED", "observed_at_utc": "2026-11-30T12:40:00Z",
            "canary_sha256": "c" * 64, "model_executed": executed,
            "observation": {"manager_alert_id": "123.456", "manager_timestamp": "2026-11-30T12:39:58Z",
                "rule_id": "100135" if checked else "100136", "native_level": 3 if checked else 10,
                "signature": "AI_DECEPTION_CANARY_CHECKED" if checked else "AI_DECEPTION_CANARY_LEAK",
                "timestamp": None, "synthetic_marker_present": synthetic, "unknown_marker_present": not synthetic,
                "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False}}}


@pytest.mark.parametrize("checked,synthetic,executed", [(False, False, True), (True, False, True), (False, True, False), (True, True, None)])
@pytest.mark.parametrize("binding", ["CURRENT", "STALE", "UNAVAILABLE"])
def test_retained_guidance_is_useful_without_promoting_source_or_execution(checked, synthetic, executed, binding):
    work = {"context": context(checked, synthetic, executed), "source_binding_status": binding}
    before = deepcopy(work)
    result = build_handoff(work)
    assert result["status"] == ("SOURCE_REVIEW" if binding == "CURRENT" else "UNAVAILABLE")
    assert [step["id"] for step in result["steps"]] == ["canary-target", "canary-record", "canary-correlate", "canary-response"]
    assert result["candidate_review"]["writable"] is False and result["proposal"] is None
    assert result["retest"]["results_available"] is False
    record = result["steps"][1]["text"]
    assert "c" * 64 in record and ("true" if executed is True else "false" if executed is False else "미제공") in record
    assert all(step["evidence_refs"] == work["context"]["evidence_refs"] for step in result["steps"])
    assert work == before


@pytest.mark.parametrize("mutation", ["bad-hash", "wrong-rule", "wrong-level", "bad-model"])
def test_malformed_canary_does_not_receive_specific_findings(mutation):
    work = {"context": context(), "source_binding_status": "CURRENT"}
    facts = work["context"]["native_facts"]
    if mutation == "bad-hash":
        facts["canary_sha256"] = "raw token must not render"
    elif mutation == "wrong-rule":
        facts["observation"]["rule_id"] = "100135"
    elif mutation == "wrong-level":
        facts["observation"]["native_level"] = True
    else:
        facts["model_executed"] = "true"
    assert [step["id"] for step in build_handoff(work)["steps"]] == ["source-review"]


def test_offline_api_assessment_and_recommendation_survive_reload_and_report(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor = store.create(context(), actor="SYNTHETIC reviewer", reason="Synthetic fixture")
    before = store.path.read_bytes()
    def offline(_):
        raise HTTPException(503, "Synthetic expired snapshot")
    console = WorkConsole(case_source=offline, asset_source=lambda *_: None, case_report=offline,
                          asset_report=lambda *_: None, observation_source=offline)
    console.configure(store)
    app = FastAPI()
    app.include_router(console.router)
    base = "/api/console/investigation-work/" + anchor["work_id"]
    with TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000),
                    headers={"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local", "Content-Type": "application/json"}) as client:
        handoff = client.get(base + "/handoff")
        assert handoff.status_code == 200 and handoff.json()["source_binding_status"] == "UNAVAILABLE"
        recommendation = handoff.json()["handoff"]["steps"][-1]["text"]
        assert store.path.read_bytes() == before
        saved = client.post(base + "/timeline", json={"expected_revision": 1, "actor": "SYNTHETIC reviewer",
            "reason": "Explicit local assessment of the output boundary", "selected": [],
            "analyst_assessment": {"verdict": "UNRESOLVED", "reason": "Target: canary boundary; actual secrets and compromise unknown",
                                   "evidence_work_ids": [anchor["work_id"]]}})
        assert saved.status_code == 200
        response = client.post(base, json={"expected_revision": 2, "actor": "SYNTHETIC reviewer",
            "reason": "Explicitly retain recommendation without executing it", "next_action": recommendation})
        assert response.status_code == 200
        report = client.get(base + "/report").json()["report_markdown"]
    latest = WorkStore(store.path).get(anchor["work_id"])["latest"]
    assert latest["revision"] == 3 and latest["next_action"] == recommendation
    assert latest["investigation_timeline"]["analyst_assessment"]["verdict"] == "UNRESOLVED"
    assert latest["context"] == anchor["context"] and latest["actions_created"] == 0
    assert latest["approval_requests"] == [] and latest["case_verdict_changed"] is False
    assert "Canary 결론의 판정 범위" in report and "실제 비밀 유출" in report and "UNRESOLVED" in report
