"""Synthetic selected-scope graph fixtures; never live or native evidence."""

from copy import deepcopy

import pytest
from test_fieldboard_shell import inside, section
from test_workspace_shell import NODE, asset, content, nodes, overview, run, source

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for dashboard graph contract")


def historical_model():
    cases = [{"id": identity, "title": title, "observed_at": timestamp, "alert_count": amount,
              "verdict": "BENIGN", "classification_verdict": classification, "origin": "HISTORICAL_MEASURED"}
             for identity, title, timestamp, amount, classification in [
                 ("case-sql-old", "보존 SQL 표식", "2026-11-24T23:20:13Z", 1, None),
                 ("case-ping", "진단 분류 검토", "2026-11-24T10:37:56Z", 3, "FALSE_POSITIVE"),
                 ("case-syn", "승인 SYN 관측", "2026-11-24T10:33:50Z", 1, None),
                 ("case-sql-new", "후속 SQL 표식", "2026-11-26T10:53:43Z", 1, None)]]
    alerts = [{"id": f"alert-{index}", "case_id": identity, "timestamp": timestamp, "engine": "Suricata",
               "sid": sid, "signature": signature, "origin": "HISTORICAL_MEASURED", "runtime_verified": False}
              for index, (identity, timestamp, sid, signature) in enumerate([
                  ("case-sql-old", "2026-11-24T23:20:13Z", 9010001, "SQL UNION pattern"),
                  ("case-ping", "2026-11-24T10:37:54Z", 9000020, "ICMP diagnostic"),
                  ("case-ping", "2026-11-24T10:37:55Z", 9000020, "ICMP diagnostic"),
                  ("case-ping", "2026-11-24T10:37:56Z", 9000020, "ICMP diagnostic"),
                  ("case-syn", "2026-11-24T10:33:50Z", 9000005, "Bounded SYN burst"),
                  ("case-sql-new", "2026-11-26T10:53:43Z", 9010001, "SQL UNION pattern")])]
    assets = [asset("soc-host"), asset("patch-host", sources=[source("patch", "HISTORICAL_MEASURED")]),
              asset("debian-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")])]
    return {"analytics": {"scope": "historical", "known": True, "casesKnown": True, "alerts": alerts, "cases": cases,
                          "status": "HISTORICAL_MEASURED", "queryStart": "2026-11-24T10:33:50Z", "queryEnd": "2026-11-26T10:53:43Z"},
            "overview": overview(*assets), "snapshot": {"cases": cases},
            "briefings": [{"asset_id": "patch-host", "status": "ACCEPTED"}, {"asset_id": "soc-host", "status": "UNAVAILABLE"}],
            "aiChecked": 1, "aiTotal": 2}


def chart(result, kind):
    return next(item for item in nodes(result["target"]) if item.get("attributes", {}).get("data-ed-chart") == kind)


def metric(result, kind):
    value = next(item for item in nodes(result["target"]) if item.get("attributes", {}).get("data-ed-metric") == kind)
    return next(item["textContent"] for item in nodes(value) if item.get("className") == "ed-metric-value")


def graph_points(value, key):
    return {item["attributes"][key]: int(item["attributes"]["data-value"])
            for item in nodes(value) if key in item.get("attributes", {})}


def test_selected_historical_metrics_daily_counts_rules_and_registered_origin_are_actual_aggregates():
    result = run(historical_model())
    assert {key: metric(result, key) for key in ["cases", "alerts", "assets", "ai"]} == {
        "cases": "4", "alerts": "6", "assets": "3", "ai": "1"}
    assert graph_points(chart(result, "daily"), "data-day") == {"2026-11-24": 5, "2026-11-26": 1}
    assert graph_points(chart(result, "rules"), "data-sid") == {"9000020": 3, "9010001": 2, "9000005": 1}
    assert graph_points(chart(result, "origins"), "data-origin") == {"HISTORICAL_MEASURED": 2, "NOT_VERIFIED": 1}
    assert "원천 관측 시각 · UTC" in inside(chart(result, "daily"))
    assert "제공되지 않은 날짜를 0건으로 채우지 않습니다" in inside(chart(result, "daily"))
    assert "등록부 기준" in inside(chart(result, "origins"))
    assert "검토 대기가 없다고 확정하지 않습니다" in content(result)
    assert result["modelUnchanged"] is True and result["effects"] == []


def test_plot_has_readable_data_tables_and_accessible_svg_description_without_html():
    result = run(historical_model())
    assert not any(key == "style" or key.lower().startswith("on")
                   for item in nodes(result["target"]) for key in item.get("attributes", {}))
    for kind in ["daily", "rules", "origins"]:
        panel = chart(result, kind)
        assert any(item.get("tag") == "details" for item in nodes(panel))
        assert any(item.get("tag") == "table" for item in nodes(panel))
    for kind in ["daily", "origins"]:
        svg = next(item for item in nodes(chart(result, kind)) if item.get("tag") == "svg")
        assert svg["attributes"]["role"] == "img" and svg["attributes"]["aria-label"]
        assert any(item.get("tag") == "title" and item["textContent"] for item in nodes(svg))
        assert any(item.get("tag") == "desc" and item["textContent"] for item in nodes(svg))
        assert svg["attributes"]["stroke"] == "none"


def test_utc_grouping_uses_actual_offset_and_never_fills_missing_days():
    model = historical_model()
    model["analytics"]["alerts"] = [deepcopy(model["analytics"]["alerts"][0])]
    model["analytics"]["alerts"][0]["timestamp"] = "2026-11-25T08:20:13+09:00"
    result = run(model)
    assert graph_points(chart(result, "daily"), "data-day") == {"2026-11-24": 1}
    assert "2026-11-25" not in inside(chart(result, "daily"))


@pytest.mark.parametrize("mutation", ["synthetic", "unverified", "invalid-time", "duplicate"])
def test_invalid_or_mixed_origin_alerts_fail_scope_closed_instead_of_silently_counting_zero(mutation):
    model = historical_model()
    if mutation == "synthetic":
        model["analytics"]["alerts"][0]["origin"] = "SYNTHETIC"
    elif mutation == "unverified":
        model["analytics"]["alerts"][0]["origin"] = "NOT_VERIFIED"
    elif mutation == "invalid-time":
        model["analytics"]["alerts"][0]["timestamp"] = "not-a-time"
    else:
        model["analytics"]["alerts"].append(deepcopy(model["analytics"]["alerts"][0]))
    result = run(model)
    assert metric(result, "alerts") == metric(result, "cases") == "--"
    assert graph_points(chart(result, "daily"), "data-day") == {}
    assert graph_points(chart(result, "rules"), "data-sid") == {}
    assert "미확인" in inside(chart(result, "daily"))
    assert metric(result, "assets") == "3"


def test_search_filters_exact_case_sid_signature_and_assets_without_recounting_charts():
    model = historical_model()
    model["search"] = "9010001"
    result = run(model)
    assert "선택 사례 4건 중 2건 표시" in inside(section(result, "records"))
    assert metric(result, "cases") == "4" and metric(result, "alerts") == "6"
    assert graph_points(chart(result, "daily"), "data-day") == {"2026-11-24": 5, "2026-11-26": 1}
    model["search"] = "debian-host"
    filtered = run(model)
    assert "등록 자산 3개 중 1개 표시" in inside(section(filtered, "assets"))
    assert metric(filtered, "assets") == "3"
    search = next(item for item in nodes(filtered["target"]) if item.get("attributes", {}).get("data-dashboard-search") == "true")
    assert search["attributes"]["id"] == "enterprise-dashboard-search"
    assert search["attributes"]["value"] == "debian-host"


def current_alert(linked=False):
    row = {"id": "wazuh-alerts-4.x-2026.11.27:doc1", "timestamp": "2026-11-27T03:00:00Z", "manager_timestamp": "2026-11-27T03:00:01Z",
           "engine": "Suricata", "sid": "9010001", "signature": "Current reviewed source", "runtime_verified": False,
           "origin": "CURRENT_REVIEWED_SOURCE_COMMITMENT", "admission_basis": "EXACT_CALLER_REVIEWED_METADATA_AND_INDEPENDENT_SOURCE_COMMITMENT",
           "case_id": "case-sql-new" if linked else None, "investigation_available": linked, "raw_event_ref": "sha256:" + "a" * 64,
           "evidence_manifest_sha256": "b" * 64, "siem": {"index": "wazuh-alerts-4.x-2026.11.27", "document_id": "doc1"}}
    if linked:
        row.update(source_ingest_mode="ONLINE", investigation_binding={"basis": "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE",
            "case_id": row["case_id"], "index": row["siem"]["index"], "document_id": "doc1", "metadata_sha256": "c" * 64,
            "raw_event_ref": row["raw_event_ref"], "evidence_manifest_sha256": row["evidence_manifest_sha256"], "source_timestamp": row["timestamp"]})
    return row


@pytest.mark.parametrize("status", ["STALE", "NOT_VERIFIED", "QUERY_FAILED"])
def test_unknown_current_never_uses_provided_historical_snapshot_as_metrics_or_plot_fallback(status):
    model = historical_model()
    model["analytics"] = {"scope": "current", "known": False, "status": status, "alerts": [], "cases": [], "casesKnown": False}
    result = run(model)
    assert metric(result, "cases") == metric(result, "alerts") == "--"
    assert "case-sql-old" not in inside(section(result, "records"))
    assert graph_points(chart(result, "daily"), "data-day") == {}
    assert graph_points(chart(result, "origins"), "data-origin") == {"HISTORICAL_MEASURED": 2, "NOT_VERIFIED": 1}


def test_valid_current_numeric_sid_string_aggregates_but_case_metric_stays_unknown_and_link_is_exact():
    model = historical_model()
    model["analytics"] = {"scope": "current", "known": True, "status": "QUERY_CONNECTED", "alerts": [current_alert(True)], "cases": [], "casesKnown": False}
    result = run(model)
    assert metric(result, "alerts") == "1" and metric(result, "cases") == "--"
    assert graph_points(chart(result, "rules"), "data-sid") == {"9010001": 1}
    actions = [item for item in nodes(section(result, "records")) if item.get("tag") == "button"]
    assert len(actions) == 1 and actions[0]["attributes"]["data-current-alert-id"] == current_alert()["id"]
    assert "data-case-id" not in actions[0]["attributes"]
    model["analytics"]["alerts"][0]["investigation_binding"]["case_id"] = "foreign-case"
    unlinked = run(model)
    assert not any("data-current-alert-id" in item.get("attributes", {}) for item in nodes(section(unlinked, "records")))


def test_known_current_empty_is_zero_only_for_selected_alerts_not_for_unknown_case_inventory():
    model = historical_model()
    model["analytics"] = {"scope": "current", "known": True, "status": "QUERY_CONNECTED", "alerts": [], "cases": [], "casesKnown": False}
    result = run(model)
    assert metric(result, "alerts") == "0" and metric(result, "cases") == "--"
    assert "표시 경보가 0건" in inside(chart(result, "daily"))
    model["analytics"]["alerts"] = [current_alert()]
    model["analytics"]["alerts"][0]["origin"] = "HISTORICAL_MEASURED"
    wrong_origin = run(model)
    assert metric(wrong_origin, "alerts") == "--"
    assert not any(item.get("attributes", {}).get("data-current-alert-id") for item in nodes(wrong_origin["target"]))


def test_incident_verdict_and_classification_are_separate_without_false_positive_rate():
    result = run(historical_model())
    records = inside(section(result, "records"))
    assert "사건 판정" in records and "분류 검토" in records
    assert records.count("BENIGN") == 4 and records.count("FALSE_POSITIVE") == 1
    assert "미확인" in records and "오탐률" not in records
