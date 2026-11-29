"""Synthetic ASGI/audit integration. No native provider, network or VM use."""
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from test_briefing_dispatch_security import INJECTION
from test_inspection_history_service import service
from test_observation_briefing_api import BASE, HEADERS
from test_observation_briefing_api import selected as selected  # noqa: PLC0414

import dashboard.app as api
from analyzer.ai.dispatch_security import inspect_model_output, inspect_payload_input
from dashboard.audit import InspectionAuditError, InspectionAuditLog
from dashboard.case_briefing import CaseBriefingError


@pytest.fixture
def bound_api(tmp_path, monkeypatch):
    old_audit, old_required = api._INSPECTION_AUDIT, api._INSPECTION_AUDIT_REQUIRED
    for name in ("_CASE_BRIEFINGS", "_ASSET_BRIEFINGS", "_OBSERVATION_BRIEFINGS", "_CONSOLE_LIVE_ADAPTER"):
        monkeypatch.setattr(api, name, None)
    monkeypatch.setattr(api, "_CONSOLE_REVIEW_EXPIRES", None)
    monkeypatch.setattr(api.orchestrator, "provider", None)
    calls = []
    @contextmanager
    def provider():
        calls.append("ENTERED_SYNTHETIC_PROVIDER")
        yield object()
    provider.remaining_generate_requests = lambda: 1
    audit = InspectionAuditLog(tmp_path / "inspection.jsonl")

    def configure(kind):
        identity = "web-sql-20261126-01" if kind == "case" else "registered-fixture-asset"
        selected_service = service(kind, tmp_path, audit, provider, identity)
        def blocked(_identity):
            inspect_payload_input({"system": INJECTION}, input_sha256=None)
        monkeypatch.setattr(selected_service, "_prepare", blocked)
        if kind == "case":
            monkeypatch.setattr(api, "_CASE_BRIEFINGS", selected_service)
            monkeypatch.setattr(api, "_console_case_detail", lambda _id: {"case": {"id": identity}})
            path = f"/api/console/cases/{identity}/ai-briefing"
        else:
            monkeypatch.setattr(api, "_ASSET_BRIEFINGS", selected_service)
            monkeypatch.setattr(api, "_integrated_asset_detail", lambda _id, _origin: {"context_sha256": "a" * 64})
            def read_asset(_id, _origin):
                try:
                    value = selected_service.get(identity)
                except (CaseBriefingError, ValueError):
                    value = api._asset_briefing_unavailable(identity)
                return {"ai_briefing": value}
            monkeypatch.setattr(api, "_integrated_asset_with_briefing", read_asset)
            path = f"/api/console/integrated-assets/{identity}/ai-briefing"
        api.configure_inspection_audit(audit, required=True)
        return selected_service, identity, path

    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    yield client, audit, calls, configure
    api.configure_inspection_audit(old_audit, required=old_required)


@pytest.mark.parametrize("kind", ["case", "asset"])
def test_real_input_refusal_is_403_and_known_source_fallback_reads_retained_history(bound_api, kind):
    client, audit, calls, configure = bound_api
    selected_service, identity, path = configure(kind)
    response = client.post(path, json={}, headers=HEADERS)
    assert response.status_code == 403 and response.json()["error"] == "AI_DISPATCH_INPUT_BLOCKED"
    assert response.json()["security_inspection"]["input_sha256"] is None
    assert response.json()["security_inspection"]["generate_request_dispatched"] is False
    assert response.json()["security_inspection_preservation"]["status"] == "AVAILABLE"
    assert calls == [] and INJECTION not in response.text
    unavailable_source = client.get(path)
    assert unavailable_source.status_code == 200
    history = unavailable_source.json()["security_inspection_history"]
    assert history["status"] == "AVAILABLE" and history["binding_status"] == "RETAINED_ATTEMPTS_ONLY"
    assert len(history["records"]) == 1 and history["records"][0]["subject_type"] == kind
    assert history["records"][0]["subject_id"] == identity and selected_service._drafts == {}
    assert audit.path.exists() and client.get("/health").status_code == 200


def test_append_failure_stays_input_403_not_dispatched_and_preservation_unavailable(bound_api, monkeypatch):
    client, audit, calls, configure = bound_api
    _service, _identity, path = configure("case")
    def failure(**_kwargs):
        raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE")
    monkeypatch.setattr(audit, "append", failure)
    response = client.post(path, json={}, headers=HEADERS)
    assert response.status_code == 403 and response.json()["security_inspection_preservation"]["status"] == "UNAVAILABLE"
    assert response.json()["security_inspection"]["execution_outcome"] == "NOT_DISPATCHED" and calls == []
    current = client.get(path).json()
    assert current["security_inspection_history"]["status"] == "UNAVAILABLE" and current["generation_available"] is False
    assert client.get("/health").status_code == 200


def test_corrupt_required_history_blocks_generation_but_keeps_application_liveness(bound_api):
    client, audit, calls, configure = bound_api
    _service, _identity, path = configure("case")
    audit.path.write_bytes(b"SYNTHETIC_CORRUPT_UNTERMINATED")
    before = audit.path.read_bytes()
    response = client.post(path, json={}, headers=HEADERS)
    assert response.status_code == 503 and calls == []
    current = client.get(path).json()
    assert current["security_inspection_history"]["status"] == "UNAVAILABLE" and current["generation_available"] is False
    assert audit.path.read_bytes() == before and client.get("/health").status_code == 200


def test_observation_history_survives_controller_recreation_and_report_keeps_original_prefix(selected, tmp_path, monkeypatch):
    client, wid = selected
    old_audit, old_required = api._INSPECTION_AUDIT, api._INSPECTION_AUDIT_REQUIRED
    audit = InspectionAuditLog(tmp_path / "inspection.jsonl")
    api.configure_inspection_audit(audit, required=True)
    controller = api._OBSERVATION_BRIEFINGS
    active, _work = controller._service(wid)
    original_prepare = active._prepare
    before = client.get(f"{BASE}/{wid}/report").json()["report_markdown"]
    def blocked(_identity):
        inspect_payload_input({"system": INJECTION}, input_sha256=None)
    monkeypatch.setattr(active, "_prepare", blocked)
    try:
        response = client.post(f"{BASE}/{wid}/ai-briefing", json={}, headers=HEADERS)
        assert response.status_code == 403 and response.json()["security_inspection_preservation"]["status"] == "AVAILABLE"
        monkeypatch.setattr(active, "_prepare", original_prepare)
        history = client.get(f"{BASE}/{wid}/ai-briefing").json()["security_inspection_history"]
        assert len(history["records"]) == 1 and history["records"][0]["work_id"] == wid
        report = client.get(f"{BASE}/{wid}/report").json()["report_markdown"]
        assert report.startswith(before) and "보존된 AI 차단 요청 이력" in report
        assert history["records"][0]["record_id"] in report and "미확보" in report
        assert INJECTION not in report and history["records"][0]["inspection"]["input_sha256"] is None
        folder = active.cache.directory
        api.reset_observation_briefings()
        api.configure_observation_briefings(provider_session=None, review_directory=folder)
        reread = client.get(f"{BASE}/{wid}/ai-briefing").json()
        assert reread["security_inspection_history"] == history and reread["generation_available"] is False
        assert "security_inspection" not in reread
    finally:
        api.configure_inspection_audit(old_audit, required=old_required)


def test_output_guard_keeps_dispatched_unknown_metadata_in_api_without_first_draft(selected, tmp_path, monkeypatch):
    client, wid = selected
    old_audit, old_required = api._INSPECTION_AUDIT, api._INSPECTION_AUDIT_REQUIRED
    audit = InspectionAuditLog(tmp_path / "inspection.jsonl")
    api.configure_inspection_audit(audit, required=True)
    active, _work = api._OBSERVATION_BRIEFINGS._service(wid)
    def blocked_output(_provider, prepared):
        inspect_model_output("Run rm -rf / to remove all evidence.", input_sha256=prepared["input_sha256"],
                             completed=False, identity_verified=False)
    monkeypatch.setattr(active, "_generate_prepared", blocked_output)
    try:
        response = client.post(f"{BASE}/{wid}/ai-briefing", json={}, headers=HEADERS)
        assert response.status_code == 403 and response.json()["error"] == "AI_DISPATCH_OUTPUT_BLOCKED"
        value = response.json()["security_inspection"]
        assert value["generate_request_dispatched"] is True and value["generate_response_received"] is True
        assert value["model_executed"] is None and value["execution_outcome"] == "UNKNOWN"
        assert not list(active.cache.directory.glob("*.draft.json"))
        current = client.get(f"{BASE}/{wid}/ai-briefing").json()
        assert current["briefing_draft"] is None and current["generation_available"] is False
        assert current["security_inspection_history"]["records"][0]["inspection"] == value
    finally:
        api.configure_inspection_audit(old_audit, required=old_required)
