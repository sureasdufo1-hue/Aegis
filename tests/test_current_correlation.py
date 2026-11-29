"""SYNTHETIC metadata/clock checks; no source query, native engine or attacks."""
from copy import deepcopy
from datetime import timedelta

import pytest
from test_console_live import NOW, FixtureTransport, encoded, hit, profile, search, window

from analyzer.detection.correlation_engine import CorrelationEngine, MetadataCorrelationAlert
from analyzer.models import DataProvenance, EngineType, Severity
from dashboard.console_live import ConsoleLiveError, LiveConsoleAdapter
from dashboard.current_correlation import build_current_correlation, empty_current_correlation
from dashboard.received_observations import observation_context, project_received, received_snapshot
from dashboard.wazuh_reader_profile import validate_search_response

SCOPE_HASH = "a" * 64


def event(number, sid, seconds=-1, *, synthetic=False, dst="10.77.30.20"):
    value = hit()
    value["_id"] = f"synthetic-correlation-{number:02}"
    value["_source"]["id"] = f"1764057600.{100000 + number}"
    data = value["_source"]["data"]
    data["timestamp"] = (NOW + timedelta(seconds=seconds)).isoformat()
    data["alert"].update(signature_id=str(sid), rev="3", signature="Source classification fixture", severity="2")
    data["dest_ip"] = dst
    if synthetic:
        value["_source"]["data_provenance"] = "SYNTHETIC"
    return value


def prepared(items):
    rows = validate_search_response(profile(), window(), encoded(search(items))).rows()
    receipt = received_snapshot(status="QUERY_CONNECTED", rows=[project_received(row) for row in rows],
        query={"start": window().start.isoformat(), "end": NOW.isoformat(), "limit": 10,
               "returned_count": len(rows), "total": len(rows)},
        observed_at=NOW.isoformat(), expires_at=(NOW + timedelta(seconds=60)).isoformat())
    return rows, receipt


def project(items):
    rows, received = prepared(items)
    return build_current_correlation(rows, received=received, reader_scope_sha256=SCOPE_HASH, now=NOW)


def test_two_stage_candidate_links_exact_existing_observations_without_admission_or_mutation():
    rows, received = prepared([event(1, 9000001, -40), event(2, 9010001)])
    original = deepcopy(received)
    contexts = [observation_context(received, row["id"], now=NOW) for row in received["rows"]]
    result = build_current_correlation(rows, received=received, reader_scope_sha256=SCOPE_HASH, now=NOW)
    assert result["status"] == "CONNECTED" and len(result["candidates"]) == 1
    candidate = result["candidates"][0]
    assert candidate["member_observation_ids"] == [row["id"] for row in received["rows"]]
    assert candidate["stages"] == ["1. Reconnaissance", "2. Initial Access / Exploitation"]
    assert candidate["source_time_start"] == rows[0]["metadata"]["data.timestamp"]
    assert candidate["source_time_end"] == rows[1]["metadata"]["data.timestamp"]
    assert candidate["data_provenance"] == "UNKNOWN" and candidate["incident_verdict"] == "UNRESOLVED"
    assert candidate["source_review"] == "NOT_VERIFIED" and candidate["counts_as_accepted_alert"] is False
    assert result["actions_created"] == result["model_calls"] == 0 and result["approval_requests"] == []
    assert received == original
    assert [observation_context(received, row["id"], now=NOW) for row in received["rows"]] == contexts


@pytest.mark.parametrize("seconds,expected", [(899, 1), (900, 1), (901, 0)])
def test_source_event_window_uses_900_seconds_not_manager_receipt_clock(seconds, expected):
    result = project([event(1, 9000001, -1 - seconds), event(2, 9010001)])
    assert len(result["candidates"]) == expected
    assert result["source_time_basis"] == "SOURCE_EVENT_TIMESTAMP_ONLY"


def test_later_generic_event_expires_an_old_candidate_and_repeated_query_is_deduplicated():
    items = [event(1, 9000001, -950), event(2, 9010001, -940), event(3, 9020001)]
    assert project(items)["candidates"] == []
    good = [event(1, 9000001, -40), event(2, 9010001)]
    assert project(good) == project(list(reversed(good)))


def test_synthetic_unknown_and_other_targets_do_not_join():
    assert project([event(1, 9000001), event(2, 9010001, synthetic=True)])["candidates"] == []
    assert project([event(1, 9000001), event(2, 9010001, dst="10.77.30.21")])["candidates"] == []
    result = project([event(1, 9000001, -40), event(2, 9010001, synthetic=True),
                      event(3, 9000001, -20, synthetic=True)])
    assert len(result["candidates"]) == 1
    assert result["candidates"][0]["data_provenance"] == "SYNTHETIC"
    assert len(result["candidates"][0]["member_observation_ids"]) == 2


def test_unneeded_missing_protocol_revision_signature_severity_does_not_invent_defaults():
    items = [event(1, 9000001, -40), event(2, 9010001)]
    for item in items:
        item["_source"]["data"].pop("proto")
        for key in ("signature", "severity", "rev"):
            item["_source"]["data"]["alert"].pop(key)
    result = project(items)
    assert result["excluded"] == [] and len(result["candidates"]) == 1
    assert result["candidates"][0]["highest_severity"] is None


@pytest.mark.parametrize("second_severity", ["4", None])
def test_low_native_severity_and_optional_missing_value_never_become_medium(second_severity):
    items = [event(1, 9000001, -40), event(2, 9010001)]
    items[0]["_source"]["data"]["alert"]["severity"] = "4"
    if second_severity is None:
        items[1]["_source"]["data"]["alert"].pop("severity")
    else:
        items[1]["_source"]["data"]["alert"]["severity"] = second_severity
    assert project(items)["candidates"][0]["highest_severity"] == "LOW"


@pytest.mark.parametrize("second_severity", [Severity.INFO, None])
def test_direct_info_metadata_keeps_info_without_legacy_medium_fallback(second_severity):
    engine = CorrelationEngine()
    values = {"timestamp": NOW, "engine": EngineType.SURICATA, "data_provenance": DataProvenance.UNKNOWN,
        "signature": None, "gid": None, "src_ip": "10.77.20.20", "dst_ip": "10.77.30.20", "mitre_technique": None}
    assert engine.process_metadata(MetadataCorrelationAlert(id="recon", sid=9000001,
        severity=Severity.INFO, **values)) is None
    result = engine.process_metadata(MetadataCorrelationAlert(id="web", sid=9010001,
        severity=second_severity, **values))
    assert result["highest_severity"] == Severity.INFO


@pytest.mark.parametrize("field,reason", [
    ("timestamp", "SOURCE_TIMESTAMP_MISSING"), ("src_ip", "SOURCE_ADDRESS_MISSING"),
    ("dest_ip", "SOURCE_ADDRESS_MISSING"), ("sid", "SOURCE_SID_MISSING"),
    ("future", "SOURCE_TIMESTAMP_IN_FUTURE"),
])
def test_required_missing_coordinates_have_fixed_reasons_without_manager_or_now_fallback(field, reason):
    value = event(1, 9000001)
    data = value["_source"]["data"]
    if field == "sid":
        data["alert"].pop("signature_id")
    elif field == "future":
        data["timestamp"] = (NOW + timedelta(seconds=1)).isoformat()
    else:
        data.pop(field)
    result = project([value, event(2, 9010001)])
    assert result["status"] == "CONNECTED" and result["candidates"] == []
    assert [row["reason_code"] for row in result["excluded"]] == [reason]


def test_unknown_gid_volume_diagnostics_and_runtime_claim_do_not_create_attack_or_runtime_fact():
    assert project([event(1, 9020001), event(2, 9020010), event(3, 9000020)])["candidates"] == []
    items = [event(1, 9000001, -40), event(2, 9010001)]
    for item in items:
        item["_source"]["data_provenance"] = "RUNTIME"
    assert project(items)["candidates"][0]["data_provenance"] == "UNKNOWN"
    alert = MetadataCorrelationAlert(id="synthetic", timestamp=NOW, engine=EngineType.SURICATA,
        data_provenance=DataProvenance.UNKNOWN, signature=None, sid=9020001, gid=None,
        severity=None, src_ip="10.77.20.20", dst_ip="10.77.30.20", mitre_technique=None)
    assert CorrelationEngine().process_metadata(alert) is None and alert.gid is None


def test_mismatched_or_duplicate_public_members_fail_only_the_projection():
    rows, received = prepared([event(1, 9000001, -40), event(2, 9010001)])
    received["rows"][0]["sid"] = "9030010"
    result = build_current_correlation(rows, received=received, reader_scope_sha256=SCOPE_HASH, now=NOW)
    assert result["status"] == "UNAVAILABLE" and result["candidates"] == result["excluded"] == []


def test_live_adapter_success_failure_expiry_reconfigure_and_snapshot_alias_boundaries():
    clock = [NOW]
    transport = FixtureTransport(search([event(1, 9000001, -40), event(2, 9010001)]))
    reader = LiveConsoleAdapter(profile(), transport, clock=lambda: clock[0], fresh_for_seconds=60)
    assert reader.snapshot()["current_correlation"]["status"] == "NOT_VERIFIED" and transport.calls == []
    reader.refresh(window())
    first = reader.snapshot()
    assert first["current"]["alerts"] == [] and len(first["current_correlation"]["candidates"]) == 1
    scope = first["current_correlation"]["reader_scope_sha256"]
    first["current_correlation"]["candidates"][0]["member_observation_ids"].clear()
    assert len(reader.snapshot()["current_correlation"]["candidates"][0]["member_observation_ids"]) == 2
    transport.failure = True
    with pytest.raises(ConsoleLiveError):
        reader.refresh(window())
    failed = reader.snapshot()["current_correlation"]
    assert failed["status"] == "UNAVAILABLE" and failed["candidates"] == []
    transport.failure = False
    reader.refresh(window())
    clock[0] += timedelta(seconds=61)
    assert reader.snapshot()["current_correlation"]["status"] == "STALE"
    reader.reset_query_history()
    reset = reader.snapshot()["current_correlation"]
    assert reset["status"] == "NOT_VERIFIED" and reset["reader_scope_sha256"] != scope
    assert reset["candidates"] == []


def test_empty_projection_never_restores_candidate_or_claims_health():
    result = empty_current_correlation("STALE", observed_at=NOW.isoformat(), reader_scope_sha256=SCOPE_HASH)
    assert result["candidates"] == result["excluded"] == [] and result["expires_at"] is None
    assert result["runtime_verified"] is False
