"""Synthetic reader attempt history; no live API, events, credentials or clock."""
import json
from datetime import timedelta

import pytest
from test_console_live import INDEX, NOW, FixtureTransport, commitment, profile

from dashboard.console_live import ConsoleLiveError, LiveConsoleAdapter
from dashboard.reader_operations import build_reader_operations
from dashboard.wazuh_reader_profile import QueryWindow, ReaderProfile


def current_window(now):
    return QueryWindow(now - timedelta(minutes=15), now, now, 10)


def reader(clock, transport=None, *, admissions=()):
    source = FixtureTransport() if transport is None else transport
    return LiveConsoleAdapter(profile(), source, clock=lambda: clock[0], fresh_for_seconds=60,
                             admissions=admissions), source


def project(adapter, now):
    return build_reader_operations(now=now, live_snapshot=adapter.snapshot(now),
        review_expires_at=now + timedelta(hours=1), reviewed_indices=adapter.profile.indices, configured=True)


def test_new_reader_has_empty_process_local_history_without_querying():
    clock = [NOW]
    adapter, source = reader(clock)
    history = adapter.snapshot()["reader_query_history"]
    assert history == {"schema_version": 1, "scope": "PROCESS_LOCAL_READER_QUERY_HISTORY_ONLY",
        "last_attempt_status": "NOT_VERIFIED", "last_attempt_at": None, "last_successful_query_at": None,
        "last_failure_at": None, "last_failure_code": None, "persistence": "PROCESS_MEMORY_ONLY",
        "runtime_verified": False, "current_data_restored": False}
    assert source.calls == []
    assert project(adapter, NOW)["query_history"] == history


def test_success_failure_recovery_preserves_success_history_but_never_old_current_events():
    clock = [NOW]
    adapter, source = reader(clock, admissions=(commitment(),))
    adapter.refresh(current_window(clock[0]))
    success = adapter.snapshot()["reader_query_history"]["last_successful_query_at"]
    assert len(adapter.snapshot()["current"]["alerts"]) == 1
    clock[0] += timedelta(seconds=10)
    source.failure = True
    with pytest.raises(ConsoleLiveError):
        adapter.refresh(current_window(clock[0]))
    snapshot = adapter.snapshot()
    history = snapshot["reader_query_history"]
    assert history["last_attempt_status"] == "FAILED"
    assert history["last_successful_query_at"] == success
    assert history["last_failure_at"] == history["last_attempt_at"]
    assert history["last_failure_code"] == "CURRENT_READER_QUERY_REJECTED"
    assert snapshot["collection"]["status"] == "QUERY_FAILED"
    assert snapshot["current"]["alerts"] == [] and snapshot["current"]["query"] is None
    assert snapshot["current"]["expires_at"] is None and snapshot["collection"]["metrics"]["alerts"] is None
    assert snapshot["received"]["rows"] == []
    operation = project(adapter, clock[0])
    assert operation["status"] == "UNAVAILABLE"
    assert operation["freshness"]["last_successful_query_at"] == success
    assert operation["freshness"]["last_received_manager_at"] is None
    failed_at = history["last_failure_at"]
    clock[0] += timedelta(seconds=10)
    source.failure = False
    adapter.refresh(current_window(clock[0]))
    recovered = adapter.snapshot()["reader_query_history"]
    assert recovered["last_attempt_status"] == "SUCCEEDED" and recovered["last_failure_at"] == failed_at
    assert recovered["last_failure_code"] == "CURRENT_READER_QUERY_REJECTED"
    assert recovered["last_successful_query_at"] != success
    assert project(adapter, clock[0])["status"] == "CONNECTED"
    assert "SYNTHETIC_PRIVATE_TRANSPORT_EXCEPTION" not in json.dumps(operation)
    assert profile().username not in json.dumps(history)


def test_failure_before_any_success_has_no_fabricated_prior_connection():
    clock = [NOW]
    adapter, source = reader(clock)
    source.failure = True
    with pytest.raises(ConsoleLiveError):
        adapter.refresh(current_window(NOW))
    history = project(adapter, NOW)["query_history"]
    assert history["last_attempt_status"] == "FAILED"
    assert history["last_successful_query_at"] is None
    assert history["last_attempt_at"] == history["last_failure_at"]


def test_ttl_expiry_keeps_operation_times_without_current_alerts_or_implicit_refresh():
    clock = [NOW]
    adapter, source = reader(clock, admissions=(commitment(),))
    adapter.refresh(current_window(NOW))
    original = adapter.snapshot()["reader_query_history"]
    calls = len(source.calls)
    clock[0] += timedelta(seconds=61)
    snapshot = adapter.snapshot()
    assert snapshot["collection"]["status"] == "STALE" and snapshot["current"]["alerts"] == []
    assert snapshot["reader_query_history"] == original and len(source.calls) == calls
    assert project(adapter, clock[0])["status"] == "STALE"


@pytest.mark.parametrize("change", ["profile", "transport", "explicit-reset", "new-instance"])
def test_reconfiguration_does_not_carry_events_or_history_to_another_reader(change):
    clock = [NOW]
    adapter, source = reader(clock, admissions=(commitment(),))
    adapter.refresh(current_window(NOW))
    if change == "profile":
        adapter.profile = ReaderProfile("other_console_reader", "other_console_role", (INDEX,), 10)
    elif change == "transport":
        adapter._transport = FixtureTransport()
    elif change == "explicit-reset":
        adapter.reset_query_history()
    else:
        adapter, _ = reader(clock)
    calls = len(source.calls)
    snapshot = adapter.snapshot()
    assert snapshot["collection"]["status"] == "NOT_VERIFIED"
    assert snapshot["reader_query_history"]["last_attempt_status"] == "NOT_VERIFIED"
    assert snapshot["reader_query_history"]["last_successful_query_at"] is None
    assert snapshot["current"]["alerts"] == [] and len(source.calls) == calls


def test_returned_history_is_a_copy_and_does_not_mutate_the_adapter():
    clock = [NOW]
    adapter, _ = reader(clock)
    adapter.refresh(current_window(NOW))
    snapshot = adapter.snapshot()
    snapshot["reader_query_history"]["last_successful_query_at"] = None
    assert adapter.snapshot()["reader_query_history"]["last_successful_query_at"] is not None


def test_clock_regression_resets_history_and_event_receipt_instead_of_publishing_future_times():
    clock = [NOW]
    adapter, source = reader(clock, admissions=(commitment(),))
    adapter.refresh(current_window(NOW))
    clock[0] -= timedelta(seconds=1)
    calls = len(source.calls)
    snapshot = adapter.snapshot()
    assert snapshot["collection"]["status"] == "NOT_VERIFIED"
    assert snapshot["current"]["alerts"] == [] and snapshot["current"]["query"] is None
    assert snapshot["reader_query_history"]["last_attempt_status"] == "NOT_VERIFIED"
    assert snapshot["reader_query_history"]["last_successful_query_at"] is None
    assert len(source.calls) == calls


def test_unknown_failure_clock_preserves_only_known_pair_and_recovers_coherent_history():
    for prior_failure in (False, True):
        clock = [NOW]
        adapter, source = reader(clock, admissions=(commitment(),))
        adapter.refresh(current_window(clock[0]))
        if prior_failure:
            clock[0] += timedelta(seconds=1)
            source.failure = True
            with pytest.raises(ConsoleLiveError):
                adapter.refresh(current_window(clock[0]))
            source.failure = False
            clock[0] += timedelta(seconds=1)
            adapter.refresh(current_window(clock[0]))
        before = adapter.snapshot()["reader_query_history"]
        pair = before["last_failure_at"], before["last_failure_code"]
        clock[0] += timedelta(seconds=1)
        samples = 0

        def failure_clock():
            nonlocal samples
            samples += 1
            if samples == 1:
                return clock[0]
            raise OSError("SYNTHETIC_PRIVATE_CLOCK_EXCEPTION")

        source.failure = True
        adapter._clock = failure_clock
        with pytest.raises(ConsoleLiveError):
            adapter.refresh(current_window(clock[0]))
        adapter._clock = lambda: clock[0]
        failed = adapter.snapshot()
        assert failed["collection"]["status"] == "QUERY_FAILED"
        assert failed["current"]["query"] is None and failed["current"]["alerts"] == []
        assert failed["reader_query_history"]["last_attempt_status"] == "FAILED"
        assert (failed["reader_query_history"]["last_failure_at"], failed["reader_query_history"]["last_failure_code"]) == pair
        source.failure = False
        clock[0] += timedelta(seconds=1)
        adapter.refresh(current_window(clock[0]))
        history = project(adapter, clock[0])["query_history"]
        assert history["last_attempt_status"] == "SUCCEEDED"
        assert (history["last_failure_at"], history["last_failure_code"]) == pair
        assert (history["last_failure_at"] is None) == (history["last_failure_code"] is None)
        assert "SYNTHETIC_PRIVATE_CLOCK_EXCEPTION" not in json.dumps(failed)


def test_malformed_optional_history_does_not_override_current_connection_or_expose_values():
    clock = [NOW]
    adapter, _ = reader(clock)
    adapter.refresh(current_window(NOW))
    snapshot = adapter.snapshot()
    snapshot["reader_query_history"]["last_failure_code"] = "SYNTHETIC_PRIVATE_CANARY"
    operation = build_reader_operations(now=NOW, live_snapshot=snapshot,
        review_expires_at=NOW + timedelta(hours=1), reviewed_indices=profile().indices, configured=True)
    assert operation["status"] == "CONNECTED"
    assert operation.get("query_history") is None
    assert "SYNTHETIC_PRIVATE_CANARY" not in json.dumps(operation)
