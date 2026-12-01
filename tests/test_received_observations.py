"""Synthetic metadata contracts, not runtime/source acceptance."""
from copy import deepcopy
from datetime import timedelta

import pytest
from test_console_live import NOW, FixtureTransport, adapter, hit, search, window

from dashboard.received_observations import observation_context


def connected(payload=None):
    reader = adapter(FixtureTransport(search() if payload is None else payload))
    reader.refresh(window())
    return reader, reader.snapshot()["received"]


def test_unreviewed_rows_are_visible_without_relaxing_accepted_current_rows():
    reader, received = connected()
    assert reader.snapshot()["current"]["alerts"] == []
    row = received["rows"][0]
    assert received["status"] == "CONNECTED" and received["query"]["partial"] is False
    assert row["source_review"] == "NOT_VERIFIED" and row["counts_as_accepted_alert"] is False
    assert row["manager_alert_id"] == hit()["_source"]["id"]
    assert row["id"].startswith("obs-") and len(row["id"]) == 68
    assert "full_log" not in str(received) and "payload" not in row


def test_native_identity_is_stable_but_source_context_detects_metadata_changes():
    _, first = connected()
    subject = first["rows"][0]["id"]
    old = observation_context(first, subject, now=NOW)
    later = deepcopy(first)
    later["observed_at"] = (NOW + timedelta(seconds=1)).isoformat()
    later["expires_at"] = (NOW + timedelta(seconds=61)).isoformat()
    assert observation_context(later, subject, now=NOW + timedelta(seconds=1))["source_context_sha256"] == old["source_context_sha256"]
    payload = search()
    payload["hits"]["hits"][0]["_source"]["data"]["alert"]["signature"] = "different fixture"
    _, changed = connected(payload)
    assert changed["rows"][0]["id"] == subject
    assert observation_context(changed, subject, now=NOW)["source_context_sha256"] != old["source_context_sha256"]


@pytest.mark.parametrize("marker", ["SYNTHETIC", "UNKNOWN"])
def test_negative_markers_are_preserved_only_in_unreviewed_intake(marker):
    payload = search()
    payload["hits"]["hits"][0]["_source"]["data_provenance"] = marker
    reader, received = connected(payload)
    row = received["rows"][0]
    assert row["synthetic_marker_present"] is (marker == "SYNTHETIC")
    assert row["unknown_marker_present"] is (marker == "UNKNOWN")
    assert reader.snapshot()["current"]["alerts"] == []
    context = observation_context(received, row["id"], now=NOW)
    assert context["origin"] == "unverified" and context["signals"] == []
    assert context["native_facts"]["incident_verdict"] == "UNRESOLVED"


def test_expired_failed_and_never_queried_rows_cannot_create_new_work_context():
    reader, received = connected()
    subject = received["rows"][0]["id"]
    with pytest.raises(ValueError):
        observation_context(received, subject, now=NOW + timedelta(seconds=61))
    assert reader.snapshot(now=NOW + timedelta(seconds=61))["received"]["rows"] == []
    with pytest.raises(ValueError):
        observation_context(reader.snapshot(now=NOW + timedelta(seconds=61))["received"], subject, now=NOW)
    transport = FixtureTransport(); reader = adapter(transport); reader.refresh(window()); transport.failure = True
    with pytest.raises(ValueError):
        reader.refresh(window())
    assert reader.snapshot()["received"]["rows"] == []
    assert adapter(FixtureTransport()).snapshot()["received"]["status"] == "NOT_VERIFIED"


def test_incomplete_response_is_not_rendered_as_complete_or_zero():
    payload = search(); payload["hits"]["total"]["value"] = 11
    reader = adapter(FixtureTransport(payload))
    with pytest.raises(ValueError):
        reader.refresh(window())
    result = reader.snapshot()["received"]
    assert result["status"] == "UNAVAILABLE" and result["query"] is None and result["rows"] == []


@pytest.mark.parametrize("private_text", ["password=SYNTHETIC_PRIVATE_VALUE", "C:\\Users\\fixture\\private\\credentials.json", " padded fixture signature "])
def test_unreviewed_signature_is_suppressed_before_public_view_and_work(private_text):
    payload = search()
    payload["hits"]["hits"][0]["_source"]["data"]["alert"]["signature"] = private_text
    _, received = connected(payload)
    row = received["rows"][0]
    assert row["signature"] is None and row["signature_withheld"] is True
    assert private_text not in str(received)
    context = observation_context(received, row["id"], now=NOW)
    assert private_text not in str(context)


def test_unsafe_native_identifier_never_reaches_the_public_projection():
    payload = search(); payload["hits"]["hits"][0]["_id"] = "password=SYNTHETIC_PRIVATE_VALUE"
    reader = adapter(FixtureTransport(payload))
    with pytest.raises(ValueError):
        reader.refresh(window())
    assert "SYNTHETIC_PRIVATE_VALUE" not in str(reader.snapshot())
