"""Synthetic event/DOM checks, separate from native ELK delivery evidence."""
from copy import deepcopy
from datetime import timedelta
from hashlib import sha256

import pytest
from test_elk_logs_shell import NODE, fixture, run, text
from test_elk_reader_contract import NOW

from dashboard.elk_correlation import build_elk_correlation
from dashboard.elk_observations import ElkObservationCache


def snapshot(sids=(9000001, 9010001), *, changes=None):
    data, _, _ = fixture()
    original = data["events"][0]
    events = []
    for index, sid in enumerate(sids):
        event = deepcopy(original)
        event.update(id=sha256(str(index).encode()).hexdigest(), source_ip="10.77.20.20",
            destination_ip="10.77.30.20", native_level=16, rule_id="100100",
            suricata={"contract": "SURICATA_ALERT_COORDINATES_V1",
                "timestamp": (NOW - timedelta(seconds=30 - index)).isoformat().replace("+00:00", "Z"),
                "sid": sid, "rev": 1})
        event["event_id"] = event["id"]
        event["source_record_sha256"] = sha256(("record-" + str(index)).encode()).hexdigest()
        if changes:
            changes(event, index)
        events.append(event)
    cache = ElkObservationCache()
    receipt = cache.publish(events, observed_at=NOW, review_expires_at=NOW + timedelta(minutes=5))
    data.update(events=events, count=len(events), total=len(events), investigation_observations=receipt)
    data["current_correlation"] = build_elk_correlation({**data, "rows": events}, now=NOW)
    return data


def test_existing_engine_two_stages_with_no_level_to_severity_or_verdict_promotion():
    value = snapshot()["current_correlation"]
    assert value["status"] == "CONNECTED"
    assert len(value["activity_groups"]) == len(value["candidates"]) == 1
    candidate = value["candidates"][0]
    assert candidate["stages"] == ["1. Reconnaissance", "2. Initial Access / Exploitation"]
    assert candidate["highest_severity"] is None
    assert candidate["data_provenance"] == "UNKNOWN"
    assert candidate["counts_as_accepted_alert"] is False and candidate["incident_verdict"] == "UNRESOLVED"
    assert value["model_calls"] == value["actions_created"] == 0


def test_user_agent_sql_diagnostic_are_grouped_without_manufacturing_two_attack_stages():
    data = snapshot((9000011, 9010001, 9000020))
    value = data["current_correlation"]
    assert len(value["activity_groups"]) == 1 and len(value["activity_groups"][0]["member_observation_ids"]) == 3
    assert value["candidates"] == []
    assert build_elk_correlation({**data, "rows": data["events"]}, now=NOW) == value


@pytest.mark.parametrize("tail,expected", [("000", "CONNECTED"), ("001", "EXCLUDED")])
def test_native_nine_digit_padding_is_exact_and_real_nanoseconds_are_never_truncated(tail, expected):
    def change(event, index):
        event["suricata"]["timestamp"] = "2026-11-29T11:59:30.743298" + tail + "Z"
    value = snapshot(changes=change)["current_correlation"]
    if expected == "CONNECTED":
        assert len(value["activity_groups"]) == len(value["candidates"]) == 1
        assert value["activity_groups"][0]["source_time_start"].endswith("743298000Z")
    else:
        assert value["activity_groups"] == []
        assert {row["reason_code"] for row in value["excluded"]} == {"SOURCE_TIMESTAMP_PRECISION_UNSUPPORTED"}


@pytest.mark.parametrize("field,other", [("agent_id", "002"), ("manager_name", "other-manager"),
    ("source_binding_id", "other-binding"), ("profile_sha256", "e" * 64),
    ("destination_ip", "10.77.30.21"), ("provenance", "SYNTHETIC")])
def test_source_and_destination_partitions_do_not_borrow_another_stage(field, other):
    value = snapshot(changes=lambda event, index: event.update({field: other}) if index else None)["current_correlation"]
    assert value["status"] == "CONNECTED" and len(value["activity_groups"]) == 2
    assert value["candidates"] == []


@pytest.mark.parametrize("age", [901, -1])
def test_only_current_source_time_is_used_even_when_manager_and_ingest_times_are_current(age):
    def change(event, index):
        event["suricata"]["timestamp"] = (NOW - timedelta(seconds=age)).isoformat()
    value = snapshot(changes=change)["current_correlation"]
    assert value["activity_groups"] == value["candidates"] == []
    assert {item["reason_code"] for item in value["excluded"]} == {"SOURCE_TIMESTAMP_OUTSIDE_CURRENT_WINDOW"}


def test_legacy_missing_coordinates_are_excluded_without_using_manager_time_or_wazuh_rule_id():
    data = snapshot(changes=lambda event, index: event.pop("suricata"))
    value = data["current_correlation"]
    assert value["status"] == "CONNECTED" and value["activity_groups"] == []
    assert {item["reason_code"] for item in value["excluded"]} == {"SOURCE_COORDINATES_MISSING"}


@pytest.mark.parametrize("mutation", ["partial", "binding", "expiry", "omission"])
def test_partial_rebound_expired_or_omitted_snapshot_never_keeps_a_prior_group(mutation):
    data = snapshot()
    if mutation == "partial":
        data["total"] += 1
    elif mutation == "binding":
        data["investigation_observations"]["rows"][0]["source_record_sha256"] = "f" * 64
    elif mutation == "omission":
        data["investigation_observations"]["omitted_unbound_rows"] = 1
    value = build_elk_correlation({**data, "rows": data["events"]}, now=NOW + timedelta(seconds=60) if mutation == "expiry" else NOW)
    assert value["status"] == "UNAVAILABLE" and value["activity_groups"] == value["candidates"] == []


@pytest.mark.skipif(NODE is None, reason="Node.js required")
def test_dom_connects_group_to_explicit_original_observation_registration_and_expires():
    data = snapshot()
    value = run(data=data)
    assert not value.get("rejected"), value
    rendered = text(value["root"])
    assert "함께 살펴볼 ELK 관측" in rendered and "다단계 상관 후보 1개" in rendered
    assert "이 원관측 조사 접수" in rendered and "침해 미판정" in rendered
    assert value["requests"] == []
    expired = run(data=data, action="expire-saved")
    assert "9000001" not in text(expired["root"])


@pytest.mark.skipif(NODE is None, reason="Node.js required")
def test_dom_opens_native_nine_digit_original_context_without_writing_work():
    def change(event, index):
        event["suricata"]["timestamp"] = "2026-11-29T11:59:30.743298000Z"
    data = snapshot(changes=change)
    _, work, _ = fixture()
    cache = ElkObservationCache()
    receipt = cache.publish(data["events"], observed_at=NOW, review_expires_at=NOW + timedelta(minutes=5))
    identity = receipt["rows"][0]["id"]
    context = {**work["context"], "source": cache.context(identity, now=NOW), "existing_work_id": None}
    subject = {"subject_type": "observation", "subject_id": identity, "origin": "unverified"}
    value = run(action="register", data=data, subject=subject,
        responses=[{"status": 200, "body": work["list"]}, {"status": 200, "body": context}])
    assert not value.get("rejected"), value
    assert value["work"]["context"] == context and value["work"]["registrationSource"] == "ELK"
    assert all(request["method"] == "GET" for request in value["requests"])
    assert "EVE 원천 기록 시각·SID/rev" in text(value["workRoot"])
    assert "네트워크 발생시각·탐지 SID·PCAP는 미제공" not in text(value["workRoot"])


@pytest.mark.skipif(NODE is None, reason="Node.js required")
@pytest.mark.parametrize("mutation", ["member", "accepted", "severity", "source"])
def test_dom_rejects_rebound_members_and_promoted_candidate(mutation):
    data = snapshot()
    group, candidate = data["current_correlation"]["activity_groups"][0], data["current_correlation"]["candidates"][0]
    if mutation == "member":
        group["member_observation_ids"][0] = "obs-" + "f" * 64
    elif mutation == "accepted":
        candidate["counts_as_accepted_alert"] = True
    elif mutation == "severity":
        candidate["highest_severity"] = "CRITICAL"
    elif mutation == "source":
        group["agent_id"] = "999"
    assert run(data=data)["rejected"] is True
