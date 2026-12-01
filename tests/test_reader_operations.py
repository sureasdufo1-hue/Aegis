"""Synthetic metadata projections; no live reader, permission or clock proof."""
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone

import pytest

from dashboard.reader_operations import build_reader_operations

NOW = datetime(2026, 11, 28, 15, 0, 1, tzinfo=UTC)
INDEX = "wazuh-alerts-4.x-2026.11.28"


def snapshot(now=NOW, *, native_status="QUERY_CONNECTED", age=1, rows=True):
    end = now - timedelta(seconds=age)
    observed = end + timedelta(milliseconds=1)

    def stamp(value):
        return value.isoformat().replace("+00:00", "Z")

    query = {"start": stamp(end - timedelta(minutes=15)), "end": stamp(end), "requested_at": stamp(end),
             "observed_at": stamp(observed), "indices": [INDEX], "complete": True, "limit": 100,
             "returned_count": int(rows), "total": int(rows), "withheld_count": int(rows), "admitted_count": 0}
    return {"meta": {"scope": "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY", "runtime_verified": False,
                     "live_connected": native_status == "QUERY_CONNECTED"},
            "collection": {"status": native_status, "last_observed_at": stamp(observed)},
            "current": {"query": query, "expires_at": stamp(end + timedelta(seconds=60)), "alerts": []},
            "received": {"scope": "CURRENT_UNREVIEWED_METADATA_ONLY", "status": "CONNECTED",
                         "rows": [{"manager_timestamp": stamp(end), "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False}] if rows else []}}


def project(value=None, **changes):
    parameters = {"now": NOW, "live_snapshot": snapshot() if value is None else value,
                  "review_expires_at": NOW + timedelta(hours=2), "reviewed_indices": (INDEX,), "configured": True}
    parameters.update(changes)
    return build_reader_operations(**parameters)


def test_kst_next_calendar_day_does_not_require_next_utc_index_or_change_inputs():
    value = snapshot(); before = deepcopy(value)
    result = project(value)
    assert result["status"] == "CONNECTED"
    assert result["calendar"] == {"utc_day": "2026-11-28", "kst_day": "2026-11-29", "kst_utc_offset": "+09:00",
                                  "utc_day_index": INDEX, "utc_day_in_scope": True,
                                  "query_days_utc": ["2026-11-28"], "unreviewed_query_days_utc": []}
    assert result["query"]["indices"] == [INDEX] and result["query"]["window_seconds"] == 900
    assert result["query"]["limit"] == 100 and result["freshness"]["ttl_seconds"] == 60
    assert result["freshness"]["last_received_manager_at"] == value["received"]["rows"][0]["manager_timestamp"]
    assert result["next_steps"] == [] and result["actions_created"] == 0 and result["automatic_changes"] is False
    assert value == before


def test_utc_rollover_reports_missing_exact_scope_without_granting_it():
    now = datetime(2026, 11, 29, 0, 0, 10, tzinfo=UTC)
    result = project(snapshot(now), now=now, review_expires_at=now + timedelta(hours=1))
    assert result["status"] == "CONNECTED"  # Connection to the exact old index only.
    assert result["calendar"]["utc_day_index"] == "wazuh-alerts-4.x-2026.11.29"
    assert result["calendar"]["utc_day_in_scope"] is False
    assert result["calendar"]["query_days_utc"] == ["2026-11-28", "2026-11-29"]
    assert result["calendar"]["unreviewed_query_days_utc"] == ["2026-11-29"]
    assert result["query"]["indices"] == [INDEX]
    assert result["next_steps"] == ["REVIEW_EXACT_INDEX_SCOPE"]


def test_review_expiry_bounds_remaining_time_before_cache_ttl():
    expiry = NOW + timedelta(seconds=10)
    result = project(review_expires_at=expiry)
    assert result["status"] == "CONNECTED" and result["freshness"]["ttl_seconds"] == 60
    assert result["freshness"]["effective_expires_at"] == "2026-11-28T15:00:11Z"
    assert result["freshness"]["remaining_seconds"] == 10
    assert result["review"]["status"] == "ACTIVE"


def test_exact_review_expiry_is_stale_without_reusing_current_received_rows():
    value = snapshot()
    result = project(value, review_expires_at=NOW)
    assert result["status"] == "STALE" and result["review"]["status"] == "EXPIRED"
    assert result["freshness"]["last_successful_query_at"] == value["collection"]["last_observed_at"]
    assert result["freshness"]["last_received_manager_at"] is None
    assert result["freshness"]["remaining_seconds"] == 0
    assert "REVIEW_TRUSTED_CONFIGURATION" in result["next_steps"] and "OPEN_RETAINED_WORK" in result["next_steps"]
    assert "REFRESH_BOUNDED_QUERY" not in result["next_steps"]


def test_cache_expiry_and_raw_stale_never_display_old_receipts_as_current():
    value = snapshot(age=60)
    expired = project(value)
    assert expired["status"] == "STALE" and expired["freshness"]["remaining_seconds"] == 0
    assert expired["freshness"]["last_received_manager_at"] is None
    assert expired["query"] is not None and "REFRESH_BOUNDED_QUERY" in expired["next_steps"]
    stale = project(snapshot(native_status="STALE"))
    assert stale["status"] == "STALE" and stale["freshness"]["last_received_manager_at"] is None
    assert stale["freshness"]["remaining_seconds"] is None


# Intentionally naive: a review expiry without a timezone must fail closed.
@pytest.mark.parametrize("expiry", [None, datetime(2026, 11, 28, 16, 0)])  # noqa: DTZ001
def test_missing_or_naive_review_expiry_never_becomes_connected(expiry):
    result = project(review_expires_at=expiry)
    assert result["status"] == "UNAVAILABLE" and result["review"]["status"] == "UNKNOWN"
    assert result["freshness"]["last_received_manager_at"] is None
    assert "REVIEW_TRUSTED_CONFIGURATION" in result["next_steps"]


def test_empty_success_does_not_invent_a_received_timestamp():
    result = project(snapshot(rows=False))
    assert result["status"] == "CONNECTED"
    assert result["freshness"]["last_successful_query_at"] is not None
    assert result["freshness"]["last_received_manager_at"] is None


def test_not_configured_or_unqueried_does_not_adopt_an_old_snapshot():
    disabled = project(configured=False)
    assert disabled["status"] == "NOT_VERIFIED" and disabled["review"]["status"] == "NOT_CONFIGURED"
    assert disabled["query"] is None and disabled["freshness"]["last_received_manager_at"] is None
    unqueried = build_reader_operations(now=NOW, live_snapshot=None, configured=True,
                                       reviewed_indices=(INDEX,), review_expires_at=NOW + timedelta(hours=1))
    assert unqueried["status"] == "NOT_VERIFIED" and unqueried["query"] is None
    assert unqueried["freshness"]["ttl_seconds"] is None


def test_failed_query_leaves_unknowns_and_does_not_reflect_credentials_or_paths():
    value = snapshot(native_status="QUERY_FAILED")
    value["current"].update(query=None, expires_at=None, error_code="PRIVATE_TOKEN_AND_PATH")
    value["collection"]["last_observed_at"] = None
    value["received"]["rows"] = []
    value.update(credentials="PRIVATE_TOKEN_AND_PATH", full_log="PRIVATE_RAW_PAYLOAD", config_path="C:/PRIVATE_PATH")
    result = project(value)
    assert result["status"] == "UNAVAILABLE" and result["query"] is None
    assert all(item is None for item in result["freshness"].values())
    assert "CHECK_READER_CONNECTION" in result["next_steps"]
    encoded = json.dumps(result)
    assert "PRIVATE_" not in encoded and "full_log" not in encoded and "credentials" not in encoded and "config_path" not in encoded


@pytest.mark.parametrize("mutation", ["unknown_index", "wildcard", "unknown_ttl", "too_long_ttl", "missing_query", "last_query_mismatch", "wrong_scope", "unreviewed_row"])
def test_inconsistent_metadata_fails_closed_without_raw_error_reflection(mutation):
    value = snapshot()
    if mutation == "unknown_index":
        value["current"]["query"]["indices"] = ["wazuh-alerts-4.x-2026.11.29"]
    elif mutation == "wildcard":
        value["current"]["query"]["indices"] = ["PRIVATE_PATH*"]
    elif mutation == "unknown_ttl":
        value["current"]["expires_at"] = None
    elif mutation == "too_long_ttl":
        value["current"]["expires_at"] = (NOW + timedelta(hours=5)).isoformat()
    elif mutation == "missing_query":
        value["current"]["query"] = None
    elif mutation == "last_query_mismatch":
        value["collection"]["last_observed_at"] = NOW.isoformat()
    elif mutation == "wrong_scope":
        value["meta"]["scope"] = "PRIVATE_PATH"
    else:
        value["received"]["rows"][0]["counts_as_accepted_alert"] = True
    result = project(value)
    assert result["status"] == "UNAVAILABLE" and result["query"] is None
    assert "PRIVATE_" not in json.dumps(result)


def test_overview_wrapper_and_explicit_timezone_preserve_same_utc_semantics():
    value = snapshot()
    value["meta"].update(scope="HISTORICAL_MEASURED_EVIDENCE_ONLY", current_scope="CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY")
    result = project(value, now=NOW.astimezone(timezone(timedelta(hours=9))))
    assert result["status"] == "CONNECTED" and result["observed_at_utc"] == "2026-11-28T15:00:01Z"
    assert project(value, now=NOW.replace(tzinfo=None))["status"] == "UNAVAILABLE"
