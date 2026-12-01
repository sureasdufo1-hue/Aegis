"""Repository catalogue API checks, not observed ATT&CK coverage acceptance."""
from fastapi.testclient import TestClient

from dashboard.app import app

client = TestClient(app)


def test_matrix_keeps_catalogue_without_runtime_heatmap_claims():
    response = client.get("/api/threats/mitre/matrix")
    assert response.status_code == 200
    data = response.json()
    assert data["framework_version"] == "v19.2"
    assert data["framework_version_basis"] == "APPROVED_BASELINE_NOT_CATALOGUE_VERIFICATION"
    assert data["scope"] == "REPOSITORY_CATALOGUE_AND_RULE_DECLARATIONS_ONLY"
    assert data["status"] == "SOURCE_ONLY"
    assert data["runtime_status"] == data["mapping_validation_status"] == "NOT VERIFIED"
    assert data["total_tactics"] == len(data["tactics"]) == 14
    assert data["tactics"][0]["id"] == "TA0043"
    assert data["tactics"][-1]["id"] == "TA0040"
    for key in ("coverage_percentage", "covered_tactics", "total_detections",
                "active_threat_techniques", "active_techniques"):
        assert data[key] is None
    assert data["total_techniques"] == sum(len(t["techniques"]) for t in data["tactics"]) + len(data["unassigned_techniques"])
    for tactic in data["tactics"]:
        for key in ("tactic_hit_count", "total_hits", "coverage_percentage", "has_active_threat"):
            assert tactic[key] is None
        for tech in tactic["techniques"]:
            assert tech["runtime_status"] == tech["mapping_validation_status"] == "NOT VERIFIED"
            for key in ("hit_count", "active", "severity", "last_seen"):
                assert tech[key] is None


def test_technique_detail_is_catalogue_and_explicit_declarations_only():
    data = client.get("/api/threats/mitre/techniques/T1190").json()
    assert data["name"] == "Exploit Public-Facing Application"
    assert data["tactic_id"] == "TA0001"
    assert data["hit_count"] is data["active"] is data["severity"] is None
    assert data["rule_declaration_status"] == "RULE_DECLARED"
    assert data["rule_references"]
    assert all(row["file"] and row["id"] for row in data["rule_references"])
    assert all(row["line"] is None or type(row["line"]) is int for row in data["rule_references"])


def test_no_seeded_ssh_syn_or_disabled_account_takeover_mapping():
    data = client.get("/api/threats/mitre/techniques/T1078").json()
    # Neither network SYN volume nor the disabled 100111 source supplies a
    # Valid Accounts declaration. Other explicit source declarations remain.
    assert not {9020001, 100111}.intersection(data["mapped_sids"])
    assert all(row["sid"] not in {9020001, 100111} for row in data["rule_references"])
    assert data["mapping_validation_status"] == data["runtime_status"] == "NOT VERIFIED"


def test_unknown_technique_is_not_synthesized():
    assert client.get("/api/threats/mitre/techniques/T9999").status_code == 404


def test_current_console_does_not_embed_legacy_heatmap():
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="mitre-matrix-section"' not in response.text
    assert "fetchMitreMatrix()" not in response.text
