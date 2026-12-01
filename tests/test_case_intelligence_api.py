"""Case intelligence delivery; synthetic fixtures never attest native detection."""
import pytest
from fastapi.testclient import TestClient
from test_current_case_linkage import NEW_CASE
from test_current_case_linkage import registry as current_registry
from test_retained_cases import bundle as bundle  # noqa: PLC0414
from test_retained_cases import registry

import dashboard.app as api


@pytest.fixture(autouse=True)
def isolated_cases():
    api.configure_console_cases(None)
    api.configure_console_live(None)
    yield
    api.configure_console_cases(None)
    api.configure_console_live(None)


def check_intelligence(detail):
    card = detail["intelligence"]
    assert card["case_id"] == detail["case"]["id"]
    assert card["scope"] == "RETAINED_CASE_INTELLIGENCE_ONLY"
    assert card["generator"] == "REVIEWED_CASE_PROJECTION"
    assert card["model_executed"] is False
    assert card["origin"] == "HISTORICAL_MEASURED"
    assert card["review"]["verdict"] == detail["case"]["verdict"]
    assert card["feedback"]["status"] == "PROPOSAL_ONLY"
    assert card["feedback"]["applied"] is False
    allowed = {detail["case"]["evidence_id"]}
    allowed.update(row["id"] for row in detail["alerts"])
    allowed.update(row["id"] for row in detail["evidence"])
    for row in [*card["facts"], *card["hypotheses"], *card["next_investigations"], card["feedback"]]:
        assert row["evidence_refs"] and set(row["evidence_refs"]) <= allowed
    assert card["unknowns"]
    assert "인텔리전스" in detail["report_markdown"]
    return card


def test_diagnostic_intelligence_keeps_traffic_and_classification_distinct():
    with TestClient(api.app) as client:
        detail = client.get("/api/console/cases/diagnostic-20261124").json()
        card = check_intelligence(detail)
        assert card["review"]["verdict"] == "BENIGN"
        assert card["review"]["classification_verdict"] == "FALSE_POSITIVE"
        assert card["review"]["analyst"] is None
        report = client.get("/api/reports/incident?case_id=diagnostic-20261124").json()
        assert report["intelligence"] == card
        assert report["report_markdown"] == detail["report_markdown"]


def test_retained_web_card_and_report_use_same_reviewed_case(bundle):
    api.configure_console_cases(registry(bundle))
    with TestClient(api.app) as client:
        before = client.get("/api/console/overview").json()["historical"]
        response = client.get("/api/console/cases/web-sql-20261125")
        assert response.status_code == 200
        detail = response.json()
        card = check_intelligence(detail)
        assert card["review"]["classification_verdict"] is None
        # This synthetic bundle deliberately supplies UNRESOLVED, unlike the
        # retained actual case. Projection must preserve the supplied decision.
        assert card["review"]["verdict"] == "UNRESOLVED"
        report = client.get("/api/reports/incident?case_id=web-sql-20261125").json()
        assert report["intelligence"] == card
        assert report["report_markdown"] == detail["report_markdown"]
        assert client.get("/api/console/overview").json()["historical"] == before
        assert response.headers["cache-control"] == "no-store"


def test_other_reviewed_cases_receive_common_cards_without_changing_their_decisions():
    with TestClient(api.app) as client:
        for case_id in ("recon-20261124", "web-sql-20261124"):
            detail = client.get("/api/console/cases/" + case_id).json()
            card = check_intelligence(detail)
            assert card["review"]["reasoning"] == detail["case"]["reasoning"]
            assert card["review"]["classification_verdict"] == detail["case"]["classification_verdict"]
            report = client.get("/api/reports/incident", params={"case_id": case_id}).json()
            assert report["intelligence"] == card
            assert report["report_markdown"] == detail["report_markdown"]


def test_explicit_new_web_case_has_common_intelligence_and_same_report(bundle):
    api.configure_console_cases(current_registry(bundle))
    with TestClient(api.app) as client:
        before = client.get("/api/console/overview").json()
        response = client.get("/api/console/cases/" + NEW_CASE)
        assert response.status_code == 200
        detail = response.json()
        card = check_intelligence(detail)
        assert card["case_id"] == NEW_CASE
        assert card["review"]["verdict"] == "UNRESOLVED"
        assert card["review"]["classification_verdict"] is None
        assert card["review"]["analyst"] is None
        assert "9010001" in " ".join(row["text"] for row in card["facts"])
        report = client.get("/api/reports/incident", params={"case_id": NEW_CASE}).json()
        assert report["intelligence"] == card
        assert report["report_markdown"] == detail["report_markdown"]
        after = client.get("/api/console/overview").json()
        assert after["historical"] == before["historical"]
        assert after.get("current") == before.get("current")
        assert after["collection"] == before["collection"]
        assert response.headers["cache-control"] == "no-store"


def test_invalid_source_blocks_case_and_intelligence_before_projection(bundle):
    api.configure_console_cases(registry(bundle))
    source = bundle["root"] / bundle["pins"]["eve"].relative_path
    source.write_bytes(b"PRIVATE_CORRUPTED_SOURCE\n")
    with TestClient(api.app) as client:
        for path in ("/api/console/cases/web-sql-20261125",
                     "/api/reports/incident?case_id=web-sql-20261125"):
            response = client.get(path)
            assert response.status_code == 503
            assert "PRIVATE_CORRUPTED_SOURCE" not in response.text
            assert "intelligence" not in response.json()
