"""SYNTHETIC adversarial inputs; no native/VM/network or model inference."""
import pytest
from fastapi.testclient import TestClient

import dashboard.rules_manager as rules_manager
from dashboard.app import app
from dashboard.hypothesis_engine import HypothesisEngine
from dashboard.incident_report_generator import incident_report_engine
from dashboard.mitre_matrix import MitreMatrixEngine
from dashboard.xai_engine import EvidenceUnavailable, XAIEngine

SECRET = "SYNTHETIC_PRIVATE_CANARY_7f09"
client = TestClient(app)


class UnreadableAssertions(dict):
    def get(self, *_args, **_kwargs):
        raise AssertionError("Caller assertions must remain unread")

    def __getitem__(self, _key):
        raise AssertionError("Caller assertions must remain unread")


def test_unavailable_libraries_do_not_even_inspect_caller_assertions():
    claimed = UnreadableAssertions(evidence={"verified": True}, provenance="RUNTIME")
    for operation in (lambda: XAIEngine().explain_threat(claimed),
                      lambda: HypothesisEngine().evaluate_custom(claimed),
                      lambda: HypothesisEngine().evaluate_incident(SECRET, SECRET, SECRET, SECRET)):
        with pytest.raises(EvidenceUnavailable) as error:
            operation()
        assert SECRET not in str(error.value)
        assert error.value.response()["status"] == "BLOCKED"
        assert "confidence_score" not in error.value.response()


@pytest.mark.parametrize("route", ["/api/ai/xai/explain", "/api/xai/explain", "/api/ai/hypotheses/evaluate"])
@pytest.mark.parametrize("body", [
    '{"scenario":{"password":"'+SECRET+'"},"evidence":{"verified":true,"provenance":"RUNTIME","hash":"'+"a"*64+'"},"overall_score":99,"status":"PROVEN"}',
    '{"password":"'+SECRET+'", malformed',
    'null',
    '["'+SECRET+'"]',
], ids=["claimed-proof", "malformed-json", "null", "array"])
def test_all_post_shapes_fail_closed_without_reflecting_any_request(route, body):
    response = client.post(route, content=body,
                           headers={"Content-Type": "application/json", "Authorization": SECRET})
    assert response.status_code == 503
    assert response.json()["detail"]["status"] == "BLOCKED"
    assert set(response.json()["detail"]) == {"status", "reason", "capability", "ready", "runtime_status"}
    for forbidden in (SECRET, "password", "PROVEN", "overall_score", "evidence", "verified\":true"):
        assert forbidden not in response.text


@pytest.mark.parametrize("attacker,target", [
    ("10.77.20.20", "10.77.30.20"), ("192.0.2.5", "198.51.100.8"), (SECRET, SECRET),
])
def test_get_hypotheses_never_turn_addresses_or_url_labels_into_evidence(attacker, target):
    response = client.get(f"/api/ai/hypotheses/{SECRET}", params={
        "attacker_ip": attacker, "target_ip": target, "scenario": SECRET,
        "verified": "true", "password": SECRET,
    })
    assert response.status_code == 503
    assert SECRET not in response.text
    assert attacker not in response.text
    assert target not in response.text


def test_direct_report_generator_stops_before_cti_quarantine_or_simulation(monkeypatch):
    import dashboard.incident_report_generator as generator
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Unavailable hypotheses must precede downstream lookups")
    monkeypatch.setattr(generator.cti_engine, "lookup", forbidden)
    monkeypatch.setattr(generator.quarantine_manager, "list_quarantines", forbidden)
    monkeypatch.setattr(generator.attack_simulator_engine, "get_history", forbidden)
    with pytest.raises(EvidenceUnavailable):
        incident_report_engine.generate_report(SECRET, scenario="MULTI")


def source_rule(sid=9020001, ids=None, status="RULE_DECLARED", engine="Suricata"):
    """SYNTHETIC repository declaration, never an event or runtime proof."""
    return {"engine": engine, "id": f"synthetic-{engine}-{sid}", "gid": 1, "sid": sid, "rev": 3,
            "file": "suricata/rules/synthetic-fixture.rules", "line": 1,
            "mitre_ids": ids or [], "mitre_id": "T1078", "mitre_mapping_status": status,
            "hit_count": 999, "active": True, "status": "SOURCE_ONLY"}


def test_matrix_only_uses_explicit_rule_declarations_and_never_runtime_counts(monkeypatch):
    rows = [source_rule(ids=["T1110.001", "T9998"]),
            source_rule(sid=9100001, ids=["T1110.001"], engine="Snort"),
            source_rule(ids=["T1078"], status="NOT VERIFIED")]
    monkeypatch.setattr(rules_manager, "get_repository_detection_rules", lambda: rows)
    def forbid_live(*_args, **_kwargs):
        raise AssertionError("Matrix must not consult event telemetry")
    monkeypatch.setattr(rules_manager, "get_all_detection_rules", forbid_live)
    engine = MitreMatrixEngine()
    report = engine.get_matrix_report()
    assert report.rule_declared_techniques == 2
    assert report.total_detections is report.coverage_percentage is None
    assert engine.get_technique("T1078").rule_references == []
    tech = engine.get_technique("T1110.001")
    assert len(tech.rule_references) == 2
    assert {row["engine"] for row in tech.rule_references} == {"Suricata", "Snort"}
    assert tech.hit_count is tech.active is tech.last_seen is tech.severity is None
    assert report.unassigned_techniques[0].id == "T9998"
    assert report.unassigned_techniques[0].tactic_id is None
    rows.clear()
    assert engine.get_technique("T1110.001").rule_references == []


def test_matrix_mutation_interface_cannot_invent_an_observation(monkeypatch):
    monkeypatch.setattr(rules_manager, "get_repository_detection_rules", lambda: [])
    engine = MitreMatrixEngine()
    before = engine.get_technique("T1190").model_dump()
    with pytest.raises(EvidenceUnavailable):
        engine.update_technique_hit("T1190", 999, "CRITICAL")
    assert engine.get_technique("T1190").model_dump() == before


def test_unknown_technique_selector_never_reflects_url_input():
    response = client.get(f"/api/threats/mitre/techniques/{SECRET}")
    assert response.status_code == 404
    assert response.json()["detail"] == "TECHNIQUE_NOT_FOUND"
    assert SECRET not in response.text
