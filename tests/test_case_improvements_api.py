"""SYNTHETIC admitted archive boundary + real temporary review/candidate stores.

These API tests do not admit native/model/source bytes or exercise a Lab gate.
They test the behavior after the archive's separate admission checks succeed.
"""
import hashlib
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import dashboard.app as api
import dashboard.case_improvements as service_module
from dashboard.case_ai_review import CaseAIReviewStore, canonical_draft_sha256
from dashboard.case_feedback import CaseFeedbackStore
from dashboard.reviewed_ai_archive import (
    ArchivedAICase,
    ArchivedAIUnavailable,
    PinnedAIFile,
    ReviewedAIArchive,
)

WEB, DIAGNOSTIC = "web-sql-20261125", "diagnostic-20261124"
ORIGIN = "http://127.0.0.1:8870"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}


def endpoint(case_id=WEB):
    return f"/api/console/cases/{case_id}/improvements"


@pytest.fixture
def improvement_api(tmp_path, monkeypatch):
    calls, journals, drafts, cards, details, prepared, available = [], {}, {}, {}, {}, {}, {}
    entries = []
    for index, case_id in enumerate((WEB, DIAGNOSTIC), 1):
        journal = journals[case_id] = CaseAIReviewStore(tmp_path / f"review-{index}.private.json")
        draft = {"case_id": case_id, "source_origin": "HISTORICAL_MEASURED",
                 "status": "DRAFT_NOT_REVIEWED", "model_executed": True,
                 "input_sha256": str(index) * 64, "runtime_identity": {"proof_sha256": "3" * 64},
                 "analysis": {"summary": "합성 fixture의 보존 초안입니다.",
                              "model_info": {"review_status": "NOT_REVIEWED"}},
                 "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED"}
        draft["draft_sha256"] = canonical_draft_sha256(draft)
        drafts[case_id] = draft
        cards[case_id] = {"case_id": case_id, "origin": "HISTORICAL_MEASURED",
                          "feedback": {"evidence_refs": [f"EV-SYNTHETIC-{index}"]},
                          "review": {"verdict": "BENIGN", "analyst": None,
                                     "classification_verdict": "FALSE_POSITIVE" if index == 2 else None}}
        details[case_id] = {"case": {"id": case_id, "verdict": "BENIGN", "analyst": None},
                            "intelligence": cards[case_id], "report_markdown": "# 합성 fixture 사건 보고서\n원 사건 판정: BENIGN\n"}
        prepared[case_id] = {"provider_input": {"synthetic_case": case_id},
                             "verified_attack_technique_ids": []}
        available[case_id] = True
        # Metadata only: these paths are never created/opened. The archive
        # admission method is explicitly replaced below for this API fixture.
        pin = PinnedAIFile(tmp_path / f"not-read-{index}.json", 1, "0" * 64)
        entries.append(ArchivedAICase(case_id, pin, pin, pin, pin, journal))
    archive = ReviewedAIArchive(entries)
    directory = tmp_path / "candidates"
    directory.mkdir()
    store = CaseFeedbackStore(directory)
    playbooks = {relative: f"# SYNTHETIC {route}\n합성 fixture 플레이북입니다.\n".encode()
                 for route, relative in service_module.PLAYBOOK_ROUTES.items()}

    def read_playbook(relative):
        raw = playbooks[relative]
        return raw, hashlib.sha256(raw).hexdigest()

    def source(case_id):
        if not available.get(case_id):
            raise api.AIAnalysisUnavailable("SYNTHETIC_SOURCE_UNAVAILABLE")
        return deepcopy(cards[case_id]), deepcopy(prepared[case_id])

    def detail(case_id):
        if case_id == "recon-20261124":
            return {"case": {"id": case_id}, "report_markdown": "# SYNTHETIC unrelated case"}
        if case_id not in details:
            raise HTTPException(status_code=404, detail="CONSOLE_CASE_NOT_FOUND")
        return deepcopy(details[case_id])

    def resolve(self, case_id, *, card, prepared):
        if not available.get(case_id) or card != cards[case_id]:
            raise ArchivedAIUnavailable("SYNTHETIC_ARCHIVE_UNAVAILABLE")
        saved = deepcopy(drafts[case_id])
        current_review = self.journal(case_id).latest(case_id, saved["draft_sha256"])
        return {"draft": saved, "review": current_review,
                "source_sha256": hashlib.sha256(case_id.encode()).hexdigest(),
                "origin": "HISTORICAL_MEASURED", "model_executed_now": False}

    def forbid(*args, **kwargs):
        calls.append("FORBIDDEN_MODEL_OR_OPERATIONAL_CALL")
        raise AssertionError("Feedback API must not call a model or operational action")

    class NoOperationalObject:
        def __getattr__(self, name):
            return forbid

    monkeypatch.setattr(ReviewedAIArchive, "resolve", resolve)
    monkeypatch.setattr(api, "_case_ai_source", source)
    monkeypatch.setattr(api, "_console_case_detail", detail)
    monkeypatch.setattr(service_module, "read_playbook", read_playbook)
    monkeypatch.setattr(api, "read_playbook", read_playbook)
    monkeypatch.setattr(api, "case_ai_drafts", {})
    monkeypatch.setattr(api, "case_ai_bindings", {})
    monkeypatch.setattr(api, "case_ai_review_store", None)
    monkeypatch.setattr(api, "case_improvements", None)
    monkeypatch.setattr(api, "_case_ai_provider", forbid)
    monkeypatch.setattr(api.orchestrator, "analyze_reviewed_case", forbid)
    monkeypatch.setattr(api, "approval_repo", NoOperationalObject())
    monkeypatch.setattr(api, "action_executor", NoOperationalObject())
    client = TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS)
    # No lifespan/model/background services are started.
    fixture = SimpleNamespace(client=client, archive=archive, entries=entries, store=store,
                              journals=journals, drafts=drafts, cards=cards, details=details,
                              prepared=prepared, available=available, playbooks=playbooks, calls=calls)
    try:
        yield fixture
        assert calls == []
    finally:
        client.close()
        api.configure_case_improvements(None, None)


def configure(fixture):
    api.configure_case_improvements(fixture.archive, fixture.store)


def append_review(fixture, case_id=WEB, decision="ACCEPT"):
    draft, journal = fixture.drafts[case_id], fixture.journals[case_id]
    previous = journal.latest(case_id, draft["draft_sha256"])
    return journal.append(case_id=case_id, draft_sha256=draft["draft_sha256"],
                          input_sha256=draft["input_sha256"], runtime_proof_sha256="3" * 64,
                          decision=decision, reviewer="합성 fixture 로컬 검토자",
                          reason="합성 fixture의 보존 근거와 초안을 대조한 의견입니다.",
                          previous_review_id=previous["review_id"] if previous else None)


def request_body(fixture, case_id=WEB, *, kind="PLAYBOOK_UPDATE"):
    draft = fixture.drafts[case_id]
    accepted = fixture.journals[case_id].latest(case_id, draft["draft_sha256"])
    return {"draft_sha256": draft["draft_sha256"], "review_id": accepted["review_id"], "kind": kind}


def create(fixture, case_id=WEB, *, kind="PLAYBOOK_UPDATE"):
    return fixture.client.post(endpoint(case_id), json=request_body(fixture, case_id, kind=kind))


def test_unconfigured_is_explicit_readonly_and_does_not_create_storage(improvement_api):
    fixture = improvement_api
    accepted = append_review(fixture)
    response = fixture.client.get(endpoint())
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["writable"] is False and response.json()["basis"] is None
    assert response.json()["source_status"] == "UNAVAILABLE" and response.json()["candidates"] == []
    assert fixture.client.post(endpoint(), json=request_body(fixture)).status_code == 503
    assert fixture.store.list() == []
    assert fixture.journals[WEB].latest(WEB, fixture.drafts[WEB]["draft_sha256"]) == accepted


@pytest.mark.parametrize("decision", [None, "REJECT", "ACCEPT"])
def test_writability_is_derived_from_current_review_and_fixed_kind_allowlist(improvement_api, decision):
    fixture = improvement_api
    configure(fixture)
    current = append_review(fixture, decision=decision) if decision is not None else None
    response = fixture.client.get(endpoint()).json()
    assert response["source_status"] == "AVAILABLE" and response["candidates"] == []
    assert response["writable"] is (decision == "ACCEPT")
    if current is None:
        assert response["basis"] is None
    else:
        assert response["basis"] == {"draft_sha256": fixture.drafts[WEB]["draft_sha256"],
                                      "review_id": current["review_id"], "review_decision": decision,
                                      "reviewer_trust": "LOCAL_SELF_REPORTED", "allowed_kinds": ["PLAYBOOK_UPDATE"]}
    body = {"draft_sha256": fixture.drafts[WEB]["draft_sha256"],
            "review_id": current["review_id"] if current else "11111111-1111-4111-8111-111111111111",
            "kind": "PLAYBOOK_UPDATE"}
    created = fixture.client.post(endpoint(), json=body)
    assert created.status_code == (200 if decision == "ACCEPT" else 409)


def test_idempotent_candidate_survives_explicit_reconfigure_and_links_same_report(improvement_api):
    fixture = improvement_api
    configure(fixture)
    accepted = append_review(fixture)
    journal_before, original_source = fixture.journals[WEB].path.read_bytes(), deepcopy(fixture.details[WEB])
    first = create(fixture)
    assert first.status_code == 200
    row = first.json()["candidates"][0]
    assert row["review_id"] == accepted["review_id"] and row["binding_status"] == "CURRENT"
    assert row["status"] == "PROPOSAL_ONLY" and row["applied"] is False
    assert row["actions_created"] == 0 and row["knowledge_promoted"] is False and row["case_verdict_changed"] is False
    record_path = fixture.store.directory / (row["candidate_id"] + ".json")
    original_bytes, original_mtime = record_path.read_bytes(), record_path.stat().st_mtime_ns
    api.configure_case_improvements(ReviewedAIArchive(fixture.entries), CaseFeedbackStore(fixture.store.directory))
    second = create(fixture)
    assert second.status_code == 200 and second.json()["candidates"] == first.json()["candidates"]
    assert record_path.read_bytes() == original_bytes and record_path.stat().st_mtime_ns == original_mtime
    case = fixture.client.get(f"/api/console/cases/{WEB}").json()
    report = fixture.client.get(f"/api/reports/incident?case_id={WEB}").json()
    assert case["improvements"]["candidates"] == first.json()["candidates"]
    assert case["report_markdown"] == report["report_markdown"] == first.json()["report_markdown"]
    for value in (row["candidate_id"], row["source_sha256"], row["draft_sha256"], row["input_sha256"],
                  row["review_id"], row["review_entry_sha256"], row["playbook"]["path"], row["playbook"]["sha256"]):
        assert value in report["report_markdown"]
    assert report["runtime_verified"] is False and report["case"]["verdict"] == "BENIGN"
    assert fixture.details[WEB] == original_source and fixture.journals[WEB].path.read_bytes() == journal_before
    assert api.case_ai_drafts == {} and api.case_ai_bindings == {} and fixture.calls == []


def test_latest_rejection_marks_history_stale_and_reacceptance_requires_explicit_new_request(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    old_body = request_body(fixture)
    first = create(fixture).json()["candidates"][0]
    append_review(fixture, decision="REJECT")
    rejected = fixture.client.get(endpoint()).json()
    assert rejected["source_status"] == "AVAILABLE" and rejected["writable"] is False
    assert rejected["basis"]["review_decision"] == "REJECT"
    assert rejected["candidates"][0]["binding_status"] == "STALE"
    assert fixture.client.post(endpoint(), json=old_body).status_code == 409
    latest = append_review(fixture)
    assert fixture.client.get(endpoint()).json()["candidates"][0]["binding_status"] == "STALE"
    assert len(fixture.store.list()) == 1
    assert fixture.client.post(endpoint(), json=old_body).status_code == 409
    new = create(fixture)
    assert new.status_code == 200 and len(new.json()["candidates"]) == 2
    by_review = {row["review_id"]: row for row in new.json()["candidates"]}
    assert by_review[first["review_id"]]["binding_status"] == "STALE"
    assert by_review[latest["review_id"]]["binding_status"] == "CURRENT"
    assert fixture.store.get(first["candidate_id"])["status"] == "PROPOSAL_ONLY"


def test_source_read_failure_preserves_history_and_core_report_without_claiming_currentness(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    row = create(fixture).json()["candidates"][0]
    fixture.available[WEB] = False
    response = fixture.client.get(endpoint())
    assert response.status_code == 200
    unavailable = response.json()
    assert unavailable["source_status"] == "UNAVAILABLE" and unavailable["writable"] is False
    assert unavailable["basis"] is None and unavailable["candidates"][0]["binding_status"] == "STALE"
    assert create(fixture).status_code == 409
    report = fixture.client.get(f"/api/reports/incident?case_id={WEB}")
    assert report.status_code == 200 and report.json()["case"]["verdict"] == "BENIGN"
    assert "STALE" in report.json()["report_markdown"] and row["candidate_id"] in report.json()["report_markdown"]
    assert len(fixture.store.list()) == 1
    assert fixture.client.get(f"/api/console/cases/{WEB}/ai-analysis").status_code == 404


@pytest.mark.parametrize("changed", [{"current_draft_sha256": "a" * 64}, {"generation_inflight": True}])
def test_new_displayed_draft_or_inflight_generation_cannot_borrow_archived_accept(improvement_api, changed):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    first = create(fixture).json()["candidates"][0]
    fixture.prepared[WEB].update(changed)
    envelope = fixture.client.get(endpoint()).json()
    assert envelope["source_status"] == "UNAVAILABLE" and envelope["writable"] is False
    assert envelope["basis"] is None and envelope["candidates"][0]["binding_status"] == "STALE"
    assert create(fixture).status_code == 409 and len(fixture.store.list()) == 1
    assert fixture.store.get(first["candidate_id"])["review_id"] == first["review_id"]


def test_changed_playbook_marks_old_candidate_stale_and_exact_download_hash_rejects_change(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    first = create(fixture).json()["candidates"][0]
    path, prior_sha = first["playbook"]["path"], first["playbook"]["sha256"]
    download = fixture.client.get(f"/api/console/playbooks/03-web-attack?sha256={prior_sha}")
    assert download.status_code == 200 and download.content == fixture.playbooks[path]
    assert download.headers["x-evidence-sha256"] == prior_sha and "attachment" in download.headers["content-disposition"]
    fixture.playbooks[path] += "합성 fixture의 변경된 절차입니다.\n".encode()
    response = fixture.client.get(endpoint()).json()
    assert response["candidates"][0]["binding_status"] == "STALE"
    assert fixture.client.get(f"/api/console/playbooks/03-web-attack?sha256={prior_sha}").status_code == 409
    current_sha = hashlib.sha256(fixture.playbooks[path]).hexdigest()
    assert fixture.client.get(f"/api/console/playbooks/03-web-attack?sha256={current_sha}").content == fixture.playbooks[path]
    assert fixture.store.get(first["candidate_id"])["playbook"]["sha256"] == prior_sha
    assert fixture.client.get("/api/console/playbooks/unapproved").status_code == 404
    assert fixture.client.get("/api/console/playbooks/03-web-attack?sha256=invalid").status_code == 422


def test_diagnostic_tuning_proposal_keeps_classification_authorities_and_has_no_effect(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture, DIAGNOSTIC)
    response = create(fixture, DIAGNOSTIC, kind="DETECTION_TUNING")
    assert response.status_code == 200
    row = response.json()["candidates"][0]
    assert row["playbook"]["path"] == "playbooks/01_port_scan_investigation.md"
    assert "Wazuh" in row["proposed_change"] and "BENIGN" in row["proposed_change"]
    assert row["applied"] is False and row["actions_created"] == 0
    detail = fixture.client.get(f"/api/console/cases/{DIAGNOSTIC}").json()
    assert detail["case"]["verdict"] == "BENIGN" and detail["case"]["analyst"] is None
    assert detail["intelligence"]["review"]["classification_verdict"] == "FALSE_POSITIVE"
    append_review(fixture, WEB)
    assert create(fixture, WEB, kind="DETECTION_TUNING").status_code == 409


def test_archived_ai_get_and_local_review_share_journal_without_model_or_original_draft_mutation(improvement_api):
    fixture = improvement_api
    configure(fixture)
    original = deepcopy(fixture.drafts[WEB])
    response = fixture.client.get(f"/api/console/cases/{WEB}/ai-analysis")
    assert response.status_code == 200
    draft = response.json()["ai_draft"]
    assert draft["draft_sha256"] == original["draft_sha256"] and draft["review_status"] == "NOT_REVIEWED"
    body = {"draft_sha256": draft["draft_sha256"], "decision": "ACCEPT", "reviewer": "합성 fixture 로컬 검토자",
            "reason": "합성 fixture의 과거 초안을 대조한 별도 검토 의견입니다."}
    reviewed = fixture.client.post(f"/api/console/cases/{WEB}/ai-analysis/review", json=body)
    assert reviewed.status_code == 200
    assert fixture.client.get(endpoint()).json()["basis"]["review_id"] == reviewed.json()["review"]["review_id"]
    assert reviewed.json()["approval_requests"] == [] and reviewed.json()["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert reviewed.json()["ai_draft"]["analysis"] == original["analysis"]
    assert fixture.drafts[WEB] == original and api.case_ai_drafts == {} and fixture.calls == []


@pytest.mark.parametrize("headers", [
    {}, {"Origin": "https://untrusted.invalid", "X-Aegis-Review": "local"},
    {"Origin": ORIGIN}, {"Origin": ORIGIN, "X-Aegis-Review": "wrong"},
])
def test_origin_and_intent_rejection_precedes_candidate_write(improvement_api, headers):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    bare = TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56001))
    try:
        assert bare.post(endpoint(), json=request_body(fixture), headers=headers).status_code == 403
    finally:
        bare.close()
    assert fixture.store.list() == []


@pytest.mark.parametrize("peer,host", [("10.77.20.20", ORIGIN), ("127.0.0.1", "http://outside.invalid")])
def test_remote_peer_or_nonnumeric_host_is_rejected(improvement_api, peer, host):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    remote = TestClient(api.app, base_url=host, client=(peer, 56002))
    try:
        assert remote.post(endpoint(), json=request_body(fixture), headers={**HEADERS, "Origin": host}).status_code == 403
    finally:
        remote.close()
    assert fixture.store.list() == []


@pytest.mark.parametrize("change", [
    {"kind": "APPLY_RULE"}, {"kind": 1}, {"draft_sha256": "A" * 64}, {"review_id": "not-a-uuid"},
    {"lesson": "CANARY_SYNTHETIC_PRIVATE_REQUEST"},
    {"playbook": {"path": "CANARY_SYNTHETIC_PRIVATE_REQUEST"}},
    {"source_sha256": "CANARY_SYNTHETIC_PRIVATE_REQUEST"}, {"applied": True},
])
def test_http_cannot_supply_template_sources_or_operational_state(improvement_api, change):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    body = {**request_body(fixture), **change}
    response = fixture.client.post(endpoint(), json=body)
    assert response.status_code == 422 and "CANARY_SYNTHETIC_PRIVATE_REQUEST" not in response.text
    assert response.json()["detail"] == "AI_REVIEW_INPUT_INVALID"
    assert fixture.store.list() == []


def test_unknown_case_is_not_generic_feedback_or_configuration_endpoint(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    assert fixture.client.get(endpoint("recon-20261124")).status_code == 404
    assert fixture.client.post(endpoint("recon-20261124"), json=request_body(fixture)).status_code == 404
    assert fixture.client.get(endpoint("unknown")).status_code == 404
    # The default write boundary rejects unknown writes before router dispatch.
    rejected = fixture.client.post("/api/console/case-improvements/configure", json={"path": "private"})
    assert rejected.status_code == 403
    assert rejected.json()["detail"] == "LEGACY_WRITE_ENDPOINT_DISABLED"
    assert fixture.store.list() == []


def test_candidate_store_fault_does_not_hide_independent_core_case_and_report(improvement_api):
    fixture = improvement_api
    configure(fixture)
    append_review(fixture)
    row = create(fixture).json()["candidates"][0]
    path = fixture.store.directory / (row["candidate_id"] + ".json")
    path.write_bytes(b"CANARY_SYNTHETIC_STORAGE_CORRUPTION")
    unavailable = fixture.client.get(endpoint())
    assert unavailable.status_code == 503 and "CANARY_SYNTHETIC" not in unavailable.text
    case = fixture.client.get(f"/api/console/cases/{WEB}")
    report = fixture.client.get(f"/api/reports/incident?case_id={WEB}")
    assert case.status_code == report.status_code == 200
    assert case.json()["case"]["verdict"] == "BENIGN" and case.json()["improvements"]["writable"] is False
    assert case.json()["improvements"]["source_status"] == "UNAVAILABLE"
    assert "CANARY_SYNTHETIC" not in report.text and fixture.calls == []
