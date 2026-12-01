"""Readiness describes configuration and cached history, never live acceptance."""
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from analyzer.ai.providers.mock_provider import MockLLMProvider
from dashboard.service_readiness import build_service_readiness

NOW = datetime(2026, 11, 27, 12, tzinfo=UTC)


def build(**changes):
    return build_service_readiness(now=NOW, reader_snapshot=None, reader_review_expires=None,
                                   provider=None, case_briefings=None, asset_briefings=None, **changes)


def cached_service(*, generation=False, count=1):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Health must not invoke a source, provider or model")

    return SimpleNamespace(_provider_session=forbidden if generation else None, _lock=threading.RLock(),
                           _drafts={str(index): object() for index in range(count)}, get=forbidden,
                           _prepare=forbidden, health_check=forbidden)


def test_unconfigured_is_disabled_not_ready():
    result = build()
    assert result["ai_copilot_ready"] is False
    assert result["ai"]["generation_configured"] is False
    assert result["ai"]["model_readiness"] == "DISABLED"
    assert result["reader"]["configured"] is False and result["reader"]["connected"] is False


def test_retained_history_can_be_cached_while_generation_is_disabled():
    result = build_service_readiness(now=NOW, reader_snapshot=None, reader_review_expires=None,
        provider=None, case_briefings=cached_service(), asset_briefings=cached_service(count=2))
    assert result["ai_copilot_ready"] is False
    assert result["ai"]["retained_history"] == {"case_cached_drafts": 1, "asset_cached_drafts": 2,
                                                "status": "CACHED_NOT_REVALIDATED"}
    assert result["ai"]["model_probed"] is False and result["ai"]["model_executed"] is False


@pytest.mark.parametrize("provider", [object(), MockLLMProvider()])
def test_provider_configuration_never_claims_live_ready(provider):
    result = build_service_readiness(now=NOW, reader_snapshot=None, reader_review_expires=None,
        provider=provider, case_briefings=None, asset_briefings=None)
    assert result["ai_copilot_ready"] is None and result["ai"]["model_readiness"] == "NOT_VERIFIED"
    assert result["ai"]["provider_kind"] == ("SYNTHETIC" if isinstance(provider, MockLLMProvider) else "CONFIGURED_UNPROBED")


def test_native_provider_session_is_only_configuration_and_is_not_entered():
    result = build_service_readiness(now=NOW, reader_snapshot=None, reader_review_expires=None,
        provider=None, case_briefings=cached_service(generation=True), asset_briefings=None)
    assert result["ai"]["generation_configured"] is True and result["ai_copilot_ready"] is None
    assert result["ai"]["provider_kind"] == "CONFIGURED_UNPROBED"


@pytest.mark.parametrize("cached,connected,review_offset,expected", [
    ("QUERY_CONNECTED", True, 60, "QUERY_CONNECTED"), ("QUERY_CONNECTED", True, -1, "STALE"),
    ("QUERY_CONNECTED", False, 60, "NOT_VERIFIED"), ("QUERY_FAILED", False, 60, "QUERY_FAILED"),
    ("STALE", False, 60, "STALE"), ([], True, 60, "NOT_VERIFIED"),
])
def test_cached_reader_state_and_operator_review_are_independent(cached, connected, review_offset, expected):
    snapshot = {"meta": {"live_connected": connected}, "collection": {
        "status": cached, "last_observed_at": NOW.isoformat()}}
    result = build_service_readiness(now=NOW, reader_snapshot=snapshot,
        reader_review_expires=NOW + timedelta(seconds=review_offset), provider=None,
        case_briefings=None, asset_briefings=None)
    assert result["reader"]["configured"] is True
    assert result["reader"]["cached_status"] == expected
    assert result["reader"]["connected"] is (expected == "QUERY_CONNECTED")
    assert result["reader"]["cache_only"] is True and result["reader"]["runtime_verified"] is False


def test_missing_review_or_malformed_service_stays_unknown():
    result = build_service_readiness(now=NOW, reader_snapshot={"meta": {"live_connected": True},
        "collection": {"status": "QUERY_CONNECTED"}}, reader_review_expires=None, provider=None,
        case_briefings=object(), asset_briefings=None)
    assert result["reader"]["connected"] is False and result["reader"]["review_status"] == "UNKNOWN"
    assert result["ai_copilot_ready"] is None
    assert result["ai"]["retained_history"]["case_cached_drafts"] is None
    assert result["ai"]["retained_history"]["status"] == "UNKNOWN"
