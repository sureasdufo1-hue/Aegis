"""Deferred API contracts using constructed inputs, not runtime SOC acceptance.

Fixtures deliberately exercise UNKNOWN/RUNTIME declarations; those declarations
do not turn synthetic test construction into measured network evidence. No test
is executed as part of the implementation-first source-writing task.
"""
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

import dashboard.app as dashboard_app
from analyzer.detection.correlation_engine import Incident
from analyzer.evidence import RawEventEvidence
from analyzer.models import DataProvenance
from analyzer.parsers.eve_parser import parse_eve_record


PRIVATE_MARKER = "PRIVATE_RAW_INPUT_MUST_NOT_APPEAR"
PRIVATE_PATH = "private-local-input-not-for-api.json"
CASE_ID = "INC-10.77.20.20-1795562413"


def observed_fixture(*, origin=None, signature="Bounded fixture marker"):
    value = {
        "timestamp": "2026-11-24T23:20:13.448538+0000",
        "event_type": "alert",
        "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20",
        "src_port": 45130, "dest_port": 80, "proto": "TCP",
        "alert": {"signature_id": 9010001, "rev": 3, "gid": 1,
                  "signature": signature, "severity": 2},
        "payload_printable": PRIVATE_MARKER,
        "private_note": PRIVATE_MARKER,
    }
    if origin is not None:
        value["data_provenance"] = origin
    original = b" " + json.dumps(value, ensure_ascii=False).encode() + b"\r\n"
    evidence = RawEventEvidence.from_bytes(
        original, source_path=PRIVATE_PATH, byte_offset=0, source_device=7, source_inode=9,
    )
    alert = parse_eve_record(value, raw_evidence=evidence)
    assert alert is not None
    alert.id = "EV-observed-fixture-001"
    incident = Incident(
        incident_id=CASE_ID, src_ip=alert.src_ip, target_ips=[alert.dst_ip],
        attack_stages=["2. Initial Access / Exploitation"], alerts=[alert],
        start_time=alert.timestamp, last_seen=alert.timestamp,
        highest_severity=alert.severity,
        # A correlation heuristic is intentionally not an analyst decision.
        verdict="TRUE_POSITIVE", activity_status="CONFIRMED_COMPROMISE",
    )
    return incident, original


@pytest.fixture
def client():
    # No lifespan context: these cases do not start a broadcaster or model.
    return TestClient(dashboard_app.app)


def install_incident(monkeypatch, incident):
    calls = []

    def current(include_synthetic=False):
        calls.append(include_synthetic)
        synthetic = any(a.data_provenance.value == "SYNTHETIC" for a in incident.alerts)
        return [incident] if include_synthetic or not synthetic else []

    monkeypatch.setattr(dashboard_app, "get_current_incidents", current)
    return calls


def forbid_template(*_args, **_kwargs):
    raise AssertionError("Observed requests must not synthesize a template fallback")


def nested_keys(value):
    if isinstance(value, dict):
        yield from value
        for item in value.values():
            yield from nested_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_keys(item)


def test_default_observed_report_binds_the_exact_incident_without_heuristic_verdict(client, monkeypatch):
    incident, original = observed_fixture()
    calls = install_incident(monkeypatch, incident)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)

    response = client.get(f"/api/incidents/{CASE_ID}/report")
    assert response.status_code == 200
    data = response.json()
    assert data["scope"] == "evidence_based_case_report"
    assert data["incident_id"] == CASE_ID
    assert data["decision"]["verdict"] == "UNRESOLVED"
    assert data["runtime_verified"] is False
    assert data["validation_status"] == "NOT VERIFIED"
    assert data["provenance_counts"] == {"UNKNOWN": 1}
    assert data["data_provenance"] == "UNKNOWN"
    selected = data["alerts"][0]
    assert selected["id"] == incident.alerts[0].id
    assert selected["rule"] == {"gid": 1, "sid": 9010001, "rev": 3}
    assert selected["raw_event_ref"] == "sha256:" + hashlib.sha256(original).hexdigest()
    assert selected["src_ip"] == "10.77.20.20"
    assert selected["dst_ip"] == "10.77.30.20"
    assert "UNRESOLVED" in data["rendered_markdown"]
    assert calls == [False]
    for forbidden in (PRIVATE_MARKER, PRIVATE_PATH):
        assert forbidden not in response.text
    assert set(nested_keys(data)).isdisjoint({
        "raw_data", "raw_evidence", "payload_printable", "source_path", "original", "@timestamp",
    })
    assert "threat_intelligence" not in data
    assert "soar_containment" not in data


@pytest.mark.parametrize("origin", ["UNKNOWN", "RUNTIME"])
def test_declared_origin_is_preserved_without_runtime_acceptance(client, monkeypatch, origin):
    incident, _ = observed_fixture(origin=origin)
    install_incident(monkeypatch, incident)
    data = client.get(f"/api/incidents/{CASE_ID}/report").json()
    assert data["provenance_counts"] == {origin: 1}
    assert data["data_provenance"] == origin
    assert data["runtime_verified"] is False
    assert data["decision"]["verdict"] == "UNRESOLVED"


@pytest.mark.parametrize("suffix", ["", "/markdown", "/print", "/html"])
def test_missing_incident_is_404_for_all_default_exports_without_template_fallback(client, monkeypatch, suffix):
    monkeypatch.setattr(dashboard_app, "get_current_incidents", lambda **_kw: [])
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)
    response = client.get(f"/api/incidents/IR-06/report{suffix}?scenario=MULTI")
    assert response.status_code == 404
    assert "scenario_template" not in response.text


def test_ip_prefix_alias_cannot_select_a_different_exact_incident(client, monkeypatch):
    incident, _ = observed_fixture()
    install_incident(monkeypatch, incident)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)
    response = client.get("/api/incidents/INC-10.77.20.20-0000000000/report")
    assert response.status_code == 404


def test_ambiguous_exact_ids_are_refused_without_synthesizing_a_report(client, monkeypatch):
    incident, _ = observed_fixture()
    monkeypatch.setattr(dashboard_app, "get_current_incidents", lambda **_kw: [incident, incident])
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)
    response = client.get(f"/api/incidents/{CASE_ID}/report")
    assert response.status_code == 409
    assert response.json()["detail"] == "AMBIGUOUS_INCIDENT_ID"


@pytest.mark.parametrize("incident_id", ["<script>unsafe</script>", "unsafe\"id", "x" * 161])
def test_invalid_template_ids_are_refused_before_generator_or_reflection(client, monkeypatch, incident_id):
    # Slashes would be route separators; a quote/angle-bracket key is sufficient
    # to exercise input reflected by legacy template renderers.
    incident_id = incident_id.replace("/", "_")
    monkeypatch.setattr(dashboard_app, "get_current_incidents", forbid_template)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)
    encoded = quote(incident_id, safe="")
    response = client.get(f"/api/incidents/{encoded}/report?source=template")
    assert response.status_code == 422
    assert response.json()["detail"] == "INVALID_INCIDENT_ID"
    assert incident_id not in response.text


def test_synthetic_observed_case_requires_explicit_opt_in(client, monkeypatch):
    incident, _ = observed_fixture(origin="SYNTHETIC")
    calls = install_incident(monkeypatch, incident)
    assert client.get(f"/api/incidents/{CASE_ID}/report").status_code == 404
    response = client.get(f"/api/incidents/{CASE_ID}/report?include_synthetic=true")
    assert response.status_code == 200
    data = response.json()
    assert data["data_provenance"] == "SYNTHETIC"
    assert data["runtime_verified"] is False
    assert data["decision"]["verdict"] == "UNRESOLVED"
    assert calls == [False, True]


def test_attached_synthetic_origin_cannot_be_hidden_by_a_mutated_normalized_label(client, monkeypatch):
    incident, _ = observed_fixture(origin="SYNTHETIC")
    incident.alerts[0].data_provenance = DataProvenance.RUNTIME
    install_incident(monkeypatch, incident)
    # The underlying source remains synthetic even if a cached object is relabelled.
    assert client.get(f"/api/incidents/{CASE_ID}/report").status_code == 404
    response = client.get(f"/api/incidents/{CASE_ID}/report?include_synthetic=true")
    assert response.status_code == 200
    assert response.json()["data_provenance"] == "SYNTHETIC"
    assert response.json()["runtime_verified"] is False


def test_normalized_runtime_label_cannot_promote_attached_unknown_source(client, monkeypatch):
    incident, _ = observed_fixture()
    incident.alerts[0].data_provenance = DataProvenance.RUNTIME
    install_incident(monkeypatch, incident)
    response = client.get(f"/api/incidents/{CASE_ID}/report")
    assert response.status_code == 200
    assert response.json()["data_provenance"] == "UNKNOWN"
    assert response.json()["runtime_verified"] is False


def test_explicit_template_selection_uses_only_the_synthetic_generator(client, monkeypatch):
    captured = []

    def template(incident_id, scenario="MULTI"):
        captured.append((incident_id, scenario))
        return SimpleNamespace(model_dump=lambda **_kw: {
            "scope": "scenario_template", "data_provenance": "SYNTHETIC",
            "runtime_verified": False,
        })

    def no_observed_read(*_args, **_kwargs):
        raise AssertionError("A template request must not inspect private input logs")

    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", template)
    monkeypatch.setattr(dashboard_app, "get_current_incidents", no_observed_read)
    response = client.get("/api/incidents/IR-06/report?source=template&scenario=BRUTEFORCE")
    assert response.status_code == 200
    assert response.json()["scope"] == "scenario_template"
    assert captured == [("IR-06", "BRUTEFORCE")]


@pytest.mark.parametrize("suffix", ["", "/markdown", "/print", "/html"])
def test_invalid_observed_evidence_returns_content_free_error(client, monkeypatch, suffix):
    incident, _ = observed_fixture()
    # Parsed/raw drift must not be silently reported as a verified raw reference.
    incident.alerts[0].raw_data["private_note"] = PRIVATE_MARKER + "_CHANGED"
    install_incident(monkeypatch, incident)
    response = client.get(f"/api/incidents/{CASE_ID}/report{suffix}")
    assert response.status_code == 409
    for forbidden in (PRIVATE_MARKER, PRIVATE_PATH, "ValidationError", "Traceback"):
        assert forbidden not in response.text


def test_absent_raw_input_is_explicitly_unverified_without_fabricated_digest(client, monkeypatch):
    incident, _ = observed_fixture()
    incident.alerts[0].raw_evidence = None
    install_incident(monkeypatch, incident)
    response = client.get(f"/api/incidents/{CASE_ID}/report")
    assert response.status_code == 200
    selected = response.json()["alerts"][0]
    assert selected["raw_event_ref"] is None
    assert selected["raw_reference_status"] == "NOT VERIFIED"
    assert response.json()["runtime_verified"] is False


@pytest.mark.parametrize("suffix", ["/markdown", "/print", "/html"])
def test_observed_exports_preserve_decision_and_do_not_expand_private_raw_fields(client, monkeypatch, suffix):
    incident, _ = observed_fixture()
    install_incident(monkeypatch, incident)
    response = client.get(f"/api/incidents/{CASE_ID}/report{suffix}")
    assert response.status_code == 200
    # Markdown escaping may protect punctuation in the displayed identifier.
    assert CASE_ID in response.text.replace("\\", "")
    assert "UNRESOLVED" in response.text
    assert PRIVATE_MARKER not in response.text
    assert PRIVATE_PATH not in response.text
    assert "SYNTHETIC — 시나리오 템플릿" not in response.text


@pytest.mark.parametrize("suffix", ["/print", "/html"])
def test_observed_html_escapes_event_controlled_text(client, monkeypatch, suffix):
    signature = "<script>alert('untrusted-report-text')</script>"
    incident, _ = observed_fixture(signature=signature)
    install_incident(monkeypatch, incident)
    response = client.get(f"/api/incidents/{CASE_ID}/report{suffix}")
    assert response.status_code == 200
    assert signature not in response.text
    assert "untrusted-report-text" in response.text.replace("\\", "")
    assert "&lt;script&gt;" in response.text or "&amp;lt;script&amp;gt;" in response.text
    assert PRIVATE_MARKER not in response.text


@pytest.mark.parametrize("source", ["automatic", "runtime", "TEMPLATE"])
def test_unknown_source_selector_is_rejected_before_any_log_or_template_lookup(client, monkeypatch, source):
    monkeypatch.setattr(dashboard_app, "get_current_incidents", forbid_template)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)
    assert client.get(f"/api/incidents/{CASE_ID}/report?source={source}").status_code == 422


def test_existing_exports_preserve_server_supplied_synthetic_investigation_bindings(client, monkeypatch):
    from html import escape

    from analyzer.investigation import AnalystDecision, EvidenceLink, build_investigation_report

    incident, _ = observed_fixture(origin="SYNTHETIC")
    install_incident(monkeypatch, incident)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_template)

    def with_server_fixture_metadata(incident_id, alerts):
        # This is a server-side SYNTHETIC adapter fixture, not a new client
        # evidence/decision input or an independently verified analyst verdict.
        link = EvidenceLink(evidence_id="SYNTHETIC-pcap-binding", kind="PCAP",
                            reference="opaque-fixture-pcap", alert_ids=(alerts[0].id,))
        decision = AnalystDecision(verdict="BENIGN", analyst="SYNTHETIC-reviewer",
                                   reasoning="Authorized harmless fixture marker.",
                                   alert_ids=(alerts[0].id,), evidence_ids=(link.evidence_id,))
        return build_investigation_report(incident_id, alerts, evidence_links=[link], decision=decision)

    monkeypatch.setattr(dashboard_app, "build_investigation_report", with_server_fixture_metadata)
    url = f"/api/incidents/{CASE_ID}/report"
    data = client.get(url, params={"include_synthetic": True}).json()
    markdown_response = client.get(url + "/markdown", params={"include_synthetic": True})
    assert markdown_response.status_code == 200
    assert data["rendered_markdown"] == markdown_response.text
    displayed = markdown_response.text.replace("\\", "")
    assert "Analyst: SYNTHETIC-reviewer" in displayed
    assert "Bound evidence IDs: SYNTHETIC-pcap-binding" in displayed
    assert "Bound alert IDs: " + incident.alerts[0].id in displayed
    assert data["data_provenance"] == "SYNTHETIC" and data["runtime_verified"] is False
    for suffix in ("/html", "/print"):
        response = client.get(url + suffix, params={"include_synthetic": True})
        assert response.status_code == 200
        assert escape(markdown_response.text) in response.text
        assert PRIVATE_MARKER not in response.text and PRIVATE_PATH not in response.text
