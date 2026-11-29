"""Configuration/cache indicators for health, with no source or model probes."""
from __future__ import annotations

from datetime import UTC, datetime

from analyzer.ai.providers.mock_provider import MockLLMProvider

_READER_STATUSES = frozenset({"NOT_VERIFIED", "QUERY_CONNECTED", "STALE", "QUERY_FAILED"})


def _utc(value):
    if type(value) is not datetime or value.tzinfo is None:
        return None
    try:
        return value.astimezone(UTC) if value.utcoffset() is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _observed_time(value):
    if type(value) is not str or len(value) > 80:
        return None
    try:
        observed = _utc(datetime.fromisoformat(value))
        return observed.isoformat().replace("+00:00", "Z") if observed else None
    except ValueError:
        return None


def _session_configured(service):
    if service is None:
        return False
    try:
        return callable(service._provider_session)
    except (AttributeError, TypeError, RuntimeError):
        return None


def _draft_count(service):
    if service is None:
        return 0
    try:
        lock = service._lock
        if not lock.acquire(blocking=False):
            return None
        try:
            drafts = service._drafts
            return len(drafts) if type(drafts) is dict and len(drafts) <= 256 else None
        finally:
            lock.release()
    except (AttributeError, TypeError, RuntimeError):
        return None


def build_service_readiness(*, now, reader_snapshot: dict | None, reader_review_expires: datetime | None,
                            provider, case_briefings, asset_briefings) -> dict:
    """A configured capability or retained cache never proves live readiness."""
    current, expires = _utc(now), _utc(reader_review_expires)
    configured = reader_snapshot is not None
    status, review, last = "NOT_CONFIGURED", "NOT_CONFIGURED", None
    if configured:
        review = "UNKNOWN" if current is None or expires is None else "ACTIVE" if current < expires else "EXPIRED"
        status = "NOT_VERIFIED"
        if type(reader_snapshot) is dict:
            collection, meta = reader_snapshot.get("collection"), reader_snapshot.get("meta")
            if type(collection) is dict and type(meta) is dict:
                candidate = collection.get("status")
                if type(candidate) is str and candidate in _READER_STATUSES:
                    status = candidate
                if status == "QUERY_CONNECTED" and meta.get("live_connected") is not True:
                    status = "NOT_VERIFIED"
                last = _observed_time(collection.get("last_observed_at"))
        if review == "EXPIRED":
            status = "STALE"
        elif review != "ACTIVE":
            status = "NOT_VERIFIED"
    case_configured, asset_configured = _session_configured(case_briefings), _session_configured(asset_briefings)
    generation_configured = provider is not None or case_configured is True or asset_configured is True
    configuration_unknown = case_configured is None or asset_configured is None
    kind = ("SYNTHETIC" if isinstance(provider, MockLLMProvider) and not (case_configured or asset_configured) else
            "CONFIGURED_UNPROBED" if generation_configured else "UNKNOWN" if configuration_unknown else "DISABLED")
    case_count, asset_count = _draft_count(case_briefings), _draft_count(asset_briefings)
    history_status = ("UNKNOWN" if case_count is None or asset_count is None else
                      "CACHED_NOT_REVALIDATED" if case_count + asset_count > 0 else
                      "NOT_CONFIGURED" if case_briefings is None and asset_briefings is None else "NO_CACHED_DRAFTS")
    return {
        "reader": {"configured": configured, "cached_status": status, "review_status": review,
                   "connected": status == "QUERY_CONNECTED", "cache_only": True,
                   "last_observed_at": last,
                   "review_expires_at": expires.isoformat().replace("+00:00", "Z") if expires else None,
                   "runtime_verified": False},
        "ai": {"generation_configured": None if configuration_unknown and not generation_configured else generation_configured,
               "provider_kind": kind, "model_readiness": "DISABLED" if kind == "DISABLED" else "NOT_VERIFIED",
               "case_generation_configured": case_configured, "asset_generation_configured": asset_configured,
               "retained_history": {"case_cached_drafts": case_count, "asset_cached_drafts": asset_count,
                                    "status": history_status},
               "model_probed": False, "model_executed": False},
        "ai_copilot_ready": None if generation_configured or configuration_unknown else False,
    }
