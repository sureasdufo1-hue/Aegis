"""Constructed historical projections; no native telemetry or source admission."""
import json
from copy import deepcopy

import pytest

from dashboard.case_relations import (
    CaseRelationError,
    CaseRelationNotFound,
    CaseRelationQueryError,
    build_case_relations,
)


def snapshot():
    cases = []
    alerts = []
    for identity, day, src, dst, sid, verdict, classification, count in (
        ("web-old", "24", "10.77.20.20", "10.77.30.20", 9010001, "BENIGN", None, 1),
        ("web-new", "26", "10.77.20.20", "10.77.30.20", 9010001, "BENIGN", None, 1),
        ("diagnostic", "25", "10.77.20.20", "10.77.30.20", 9000020, "BENIGN", "FALSE_POSITIVE", 3),
        ("other-asset", "25", "10.77.20.30", "10.77.30.30", 9000010, "UNRESOLVED", None, 1),
    ):
        timestamp = f"2026-11-{day}T10:00:00Z"
        cases.append({"id": identity, "title": "Constructed " + identity,
            "observed_at": timestamp, "verdict": verdict, "classification_verdict": classification,
            "evidence_id": "EV-ANALYSIS-999", "origin": "HISTORICAL_MEASURED",
            "alert_count": count, "runtime_verified": False,
            "analyst": "Unit reviewer" if identity == "web-new" else None,
            "private_source": "PRIVATE_DO_NOT_EXPORT", "raw_data": {"payload": "PRIVATE_DO_NOT_EXPORT"}})
        for index in range(count):
            alerts.append({"id": f"{identity}-alert-{index}", "case_id": identity,
                "timestamp": timestamp, "src_ip": src, "dst_ip": dst,
                "engine": "Suricata", "sid": sid, "rev": 3 if sid == 9010001 else 2,
                "signature": "Observed rule " + str(sid), "origin": "HISTORICAL_MEASURED",
                "runtime_verified": False, "packet": "PRIVATE_DO_NOT_EXPORT",
                "full_log": "PRIVATE_DO_NOT_EXPORT"})
    return {"cases": cases, "alerts": alerts,
            "current": {"alerts": [{"secret": "PRIVATE_CURRENT_DO_NOT_EXPORT"}]}}


def test_asset_and_behavior_options_are_registered_counts_not_risk_or_live_metrics():
    source = snapshot()
    before = deepcopy(source)
    result = build_case_relations(source)
    assert result["scope"] == "RETAINED_CASE_RELATIONSHIPS_ONLY"
    assert result["origin"] == "HISTORICAL_MEASURED"
    assert result["model_executed"] is False and result["runtime_verified"] is False
    assert result["coverage"] == {"registered_case_count": 4, "registered_alert_count": 6,
        "matched_case_count": 4, "matched_alert_count": 6,
        "window_start": "2026-11-24T10:00:00Z", "window_end": "2026-11-26T10:00:00Z",
        "basis": "REGISTERED_RETAINED_CASES_ONLY"}
    target = next(row for row in result["assets"] if row["ip"] == "10.77.30.20")
    assert target["case_count"] == 3 and target["alert_count"] == 5
    assert target["target_case_count"] == 3 and target["source_case_count"] == 0
    behavior = next(row for row in result["behaviors"] if row["id"] == "Suricata:9010001")
    assert behavior["case_count"] == 2 and behavior["alert_count"] == 2
    assert behavior["revisions"] == [3] and behavior["label"] == "Observed rule 9010001"
    assert source == before and "PRIVATE" not in json.dumps(result)
    assert "risk_score" not in result and "current" not in result


def test_asset_and_behavior_filters_intersect_without_shrinking_options():
    source = snapshot()
    all_rows = build_case_relations(source)
    result = build_case_relations(source, asset="10.77.30.20", behavior="Suricata:9010001")
    assert [row["id"] for row in result["cases"]] == ["web-new", "web-old"]
    assert result["coverage"]["matched_alert_count"] == 2
    assert result["assets"] == all_rows["assets"] and result["behaviors"] == all_rows["behaviors"]
    assert result["filters"] == {"asset": "10.77.30.20", "behavior": "Suricata:9010001", "case_id": None}


def test_anchor_excludes_itself_and_explains_exact_shared_entities():
    result = build_case_relations(snapshot(), case_id="web-new")
    by_id = {row["id"]: row for row in result["cases"]}
    assert set(by_id) == {"web-old", "diagnostic"}
    assert by_id["web-old"]["relation_reasons"] == ["SAME_SOURCE", "SAME_DESTINATION", "SAME_BEHAVIOR"]
    assert by_id["diagnostic"]["relation_reasons"] == ["SAME_SOURCE", "SAME_DESTINATION"]
    assert by_id["diagnostic"]["review_reasons"] == ["CLASSIFICATION_REVIEW", "NO_ANALYST_RECORD"]
    assert all("web-new" != row["id"] for row in result["cases"])
    filtered = build_case_relations(snapshot(), case_id="web-new", behavior="Suricata:9000020")
    assert [row["id"] for row in filtered["cases"]] == ["diagnostic"]


def test_nonmatching_known_filter_intersection_is_a_measured_empty_selection():
    result = build_case_relations(snapshot(), asset="10.77.30.30", behavior="Suricata:9010001")
    assert result["cases"] == [] and result["coverage"]["matched_case_count"] == 0
    assert result["coverage"]["matched_alert_count"] == 0
    assert result["coverage"]["window_start"] is None and result["coverage"]["window_end"] is None
    assert len(result["assets"]) == 4 and len(result["behaviors"]) == 3


def test_empty_registered_snapshot_is_supported_without_current_fallback():
    result = build_case_relations({"cases": [], "alerts": [],
        "current": {"alerts": snapshot()["alerts"]}})
    assert result["cases"] == result["assets"] == result["behaviors"] == []
    assert result["coverage"]["registered_case_count"] == result["coverage"]["matched_alert_count"] == 0
    assert result["coverage"]["window_start"] is result["coverage"]["window_end"] is None


def test_review_reason_preserves_unresolved_and_does_not_change_verdict():
    row = next(row for row in build_case_relations(snapshot())["cases"] if row["id"] == "other-asset")
    assert row["verdict"] == "UNRESOLVED"
    assert row["review_reasons"] == ["UNRESOLVED_VERDICT", "NO_ANALYST_RECORD"]
    assert row["relation_reasons"] == []


def test_revisions_group_under_exact_engine_sid_and_latest_observed_signature():
    source = snapshot()
    source["alerts"][0].update(rev=2, signature="Earlier actual signature")
    source["alerts"][1].update(rev=5, signature="Later actual signature")
    result = build_case_relations(source)
    row = next(row for row in result["behaviors"] if row["id"] == "Suricata:9010001")
    assert row["revisions"] == [2, 5] and row["label"] == "Later actual signature"
    source["alerts"][1]["engine"] = "Snort"
    result = build_case_relations(source)
    assert {row["id"] for row in result["behaviors"]} >= {"Suricata:9010001", "Snort:9010001"}


@pytest.mark.parametrize("filters", [
    {"asset": "https://private.invalid/"}, {"asset": ""}, {"asset": ["10.77.30.20"]},
    {"behavior": "Suricata:0"}, {"behavior": "Suricata:4294967296"},
    {"behavior": "Unknown:9010001"}, {"behavior": "Suricata:9010001/private"},
    {"case_id": "../../private"}, {"case_id": ""}, {"case_id": True},
])
def test_malformed_filter_has_fixed_query_error(filters):
    with pytest.raises(CaseRelationQueryError, match="^CASE_RELATION_QUERY_INVALID$"):
        build_case_relations(snapshot(), **filters)


@pytest.mark.parametrize("filters", [
    {"asset": "10.77.30.99"}, {"behavior": "Suricata:9999999"}, {"case_id": "unregistered-case"},
])
def test_unknown_well_formed_identity_never_triggers_discovery(filters):
    with pytest.raises(CaseRelationNotFound, match="^CASE_RELATION_NOT_FOUND$"):
        build_case_relations(snapshot(), **filters)


@pytest.mark.parametrize("change", [
    "mixed-current-case", "mixed-current-alert", "orphan", "duplicate-alert", "duplicate-case",
    "wrong-case-count", "bad-timestamp", "bad-address", "bad-sid", "bad-revision", "bad-engine",
    "bad-verdict", "bad-classification", "runtime-promotion",
])
def test_corrupt_snapshot_has_no_partial_relationship_projection(change):
    source = snapshot()
    if change == "mixed-current-case":
        source["cases"][0]["origin"] = "CURRENT"
    elif change == "mixed-current-alert":
        source["alerts"][0]["origin"] = "SYNTHETIC"
    elif change == "orphan":
        source["alerts"][0]["case_id"] = "unregistered-case"
    elif change == "duplicate-alert":
        source["alerts"].append(deepcopy(source["alerts"][0]))
    elif change == "duplicate-case":
        source["cases"].append(deepcopy(source["cases"][0]))
    elif change == "wrong-case-count":
        source["cases"][0]["alert_count"] = 100
    elif change == "bad-timestamp":
        source["alerts"][0]["timestamp"] = "PRIVATE_INVALID_TIME"
    elif change == "bad-address":
        source["alerts"][0]["src_ip"] = "PRIVATE_INVALID_ADDRESS"
    elif change == "bad-sid":
        source["alerts"][0]["sid"] = True
    elif change == "bad-revision":
        source["alerts"][0]["rev"] = -1
    elif change == "bad-engine":
        source["alerts"][0]["engine"] = {"private": "PRIVATE_DO_NOT_EXPORT"}
    elif change == "bad-verdict":
        source["cases"][0]["verdict"] = {"private": "PRIVATE_DO_NOT_EXPORT"}
    elif change == "bad-classification":
        source["cases"][0]["classification_verdict"] = []
    else:
        source["alerts"][0]["runtime_verified"] = True
    with pytest.raises(CaseRelationError, match="^CASE_RELATIONS_UNAVAILABLE$"):
        build_case_relations(source)


def test_projection_has_no_io_or_side_effects(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Unexpected IO")
    with monkeypatch.context() as context:
        context.setattr("builtins.open", forbidden)
        result = build_case_relations(snapshot(), asset="10.77.30.20")
    assert result["coverage"]["matched_case_count"] == 3
