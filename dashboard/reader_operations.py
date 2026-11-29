"""Pure daily-operation metadata over an existing bounded reader snapshot.

This does not read a clock, refresh a reader, inspect configuration files or
change date membership, permissions or review expiry. Unknown values stay null.
"""
from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta, timezone

from dashboard.wazuh_reader_profile import MAX_HITS, MAX_WINDOW_SECONDS

SCOPE = "READ_ONLY_READER_OPERATIONS_ONLY"
_INDEX = re.compile(r"wazuh-alerts-4\.x-(\d{4}\.\d{2}\.\d{2})")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})")
_KST = timezone(timedelta(hours=9))
_HISTORY_KEYS = {"schema_version", "scope", "last_attempt_status", "last_attempt_at", "last_successful_query_at",
                 "last_failure_at", "last_failure_code", "persistence", "runtime_verified", "current_data_restored"}
_LIMITATIONS = [
    "연결 상태는 검토된 날짜·조건의 읽기 조회에 한정하며 전체 SIEM·센서·패킷 가시성의 정상 판정이 아닙니다.",
    "UTC index 날짜와 한국 달력 날짜는 다를 수 있습니다. 새 날짜 index·계정·권한은 자동으로 추가하지 않습니다.",
    "날짜 포함 여부는 전달받은 검토 구성과의 일치이며 해당 index의 존재·현재 권한·수집 완전성을 증명하지 않습니다.",
    "마지막 선택 수신 시각은 유효한 반환 metadata의 Manager 시각 중 최신값이며 전체 SIEM 마지막 수신 시각이 아닙니다.",
    "TTL은 응답이 제시한 조회 유효기간에서 계산합니다. 검토 기한이 더 이르면 먼저 만료하며 알 수 없는 값은 null입니다.",
    "수집·검토 만료는 이미 접수한 업무를 삭제하지 않습니다. 보존 업무·초안·검토·보고서 읽기는 현재 수집 상태와 별도입니다.",
    "만료 해제·날짜 범위 변경은 운영자의 명시적인 신뢰 구성 검토가 필요합니다. 무기한 연장·자동 권한 확대는 수행하지 않습니다.",
]


def _need(condition):
    if not condition:
        raise ValueError("READER_OPERATIONS_METADATA_UNAVAILABLE")


def _utc(value):
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None)
    return value.astimezone(UTC)


def _stamp(value):
    _need(type(value) is str and len(value) <= 64 and _TIME.fullmatch(value) is not None)
    return _utc(datetime.fromisoformat(value))


def _iso(value):
    return value.isoformat().replace("+00:00", "Z") if value is not None else None


def _indices(value):
    _need(type(value) in {list, tuple} and 1 <= len(value) <= 32 and len(set(value)) == len(value))
    for index in value:
        _need(type(index) is str and _INDEX.fullmatch(index) is not None)
        year, month, day = map(int, index.removeprefix("wazuh-alerts-4.x-").split("."))
        date(year, month, day)
    return list(value)


def _empty(now=None):
    utc_day = now.date().isoformat() if now else None
    return {"schema_version": 1, "scope": SCOPE, "status": "UNAVAILABLE", "observed_at_utc": _iso(now),
            "calendar": {"utc_day": utc_day, "kst_day": now.astimezone(_KST).date().isoformat() if now else None,
                         "kst_utc_offset": "+09:00", "utc_day_index": "wazuh-alerts-4.x-" + now.strftime("%Y.%m.%d") if now else None,
                         "utc_day_in_scope": None, "query_days_utc": [], "unreviewed_query_days_utc": []},
            "review": {"status": "UNKNOWN", "expires_at_utc": None}, "query": None,
            "freshness": {"last_successful_query_at": None, "last_received_manager_at": None,
                          "effective_expires_at": None, "ttl_seconds": None, "remaining_seconds": None},
            "next_steps": ["REVIEW_TRUSTED_CONFIGURATION", "OPEN_RETAINED_WORK"],
            "limitations": list(_LIMITATIONS), "actions_created": 0, "automatic_changes": False}


def _query(snapshot, reviewed):
    current = snapshot.get("current")
    _need(type(current) is dict)
    query = current.get("query")
    if query is None:
        return None, None
    _need(type(query) is dict and query.get("complete") is True and type(query.get("limit")) is int and 1 <= query["limit"] <= MAX_HITS)
    indices = _indices(query.get("indices"))
    _need(set(indices).issubset(reviewed))
    start, end, requested, observed = (_stamp(query.get(key)) for key in ("start", "end", "requested_at", "observed_at"))
    _need(start < end <= requested <= observed and (end - start).total_seconds() <= MAX_WINDOW_SECONDS)
    return {"start": _iso(start), "end": _iso(end), "requested_at": _iso(requested), "observed_at": _iso(observed),
            "indices": indices, "window_seconds": (end - start).total_seconds(), "limit": query["limit"], "complete": True}, (start, end, requested, observed)


def _last_received(snapshot, start, end, observed):
    received = snapshot.get("received")
    if not (type(received) is dict and received.get("scope") == "CURRENT_UNREVIEWED_METADATA_ONLY" and received.get("status") == "CONNECTED"):
        return None
    rows = received.get("rows")
    _need(type(rows) is list and len(rows) <= MAX_HITS)
    times = []
    for row in rows:
        _need(type(row) is dict and row.get("source_review") == "NOT_VERIFIED" and row.get("counts_as_accepted_alert") is False)
        stamp = _stamp(row.get("manager_timestamp"))
        _need(start <= stamp <= end <= observed)
        times.append(stamp)
    return max(times) if times else None


def _query_history(value, now):
    _need(type(value) is dict and set(value) == _HISTORY_KEYS and type(value["schema_version"]) is int and
          value["schema_version"] == 1 and value["scope"] == "PROCESS_LOCAL_READER_QUERY_HISTORY_ONLY" and
          value["last_attempt_status"] in {"NOT_VERIFIED", "SUCCEEDED", "FAILED"} and
          value["persistence"] == "PROCESS_MEMORY_ONLY" and value["runtime_verified"] is False and
          value["current_data_restored"] is False and value["last_failure_code"] in {None, "CURRENT_READER_QUERY_REJECTED"})
    times = {}
    for key in ("last_attempt_at", "last_successful_query_at", "last_failure_at"):
        times[key] = _stamp(value[key]) if value[key] is not None else None
        _need(times[key] is None or times[key] <= now)
    attempted, succeeded, failed = (times[key] for key in ("last_attempt_at", "last_successful_query_at", "last_failure_at"))
    if value["last_attempt_status"] == "NOT_VERIFIED":
        _need(attempted is succeeded is failed is None and value["last_failure_code"] is None)
    elif value["last_attempt_status"] == "SUCCEEDED":
        _need(attempted is not None and succeeded is not None and attempted <= succeeded and
              (failed is None or failed <= attempted))
    else:
        _need(value["last_failure_code"] == "CURRENT_READER_QUERY_REJECTED" and
              attempted is not None and failed is not None and attempted <= failed and
              (succeeded is None or succeeded <= attempted))
    _need(failed is None or value["last_failure_code"] == "CURRENT_READER_QUERY_REJECTED")
    return dict(value)


def _attach_query_history(result, snapshot, now):
    if type(snapshot) is not dict or "reader_query_history" not in snapshot:
        return
    try:
        history = _query_history(snapshot["reader_query_history"], now)
        native_status = snapshot["collection"]["status"]
        _need(native_status != "QUERY_FAILED" or history["last_attempt_status"] == "FAILED")
        query = snapshot.get("current", {}).get("query")
        if native_status == "QUERY_CONNECTED" or native_status == "STALE" and query is not None:
            _need(history["last_attempt_status"] == "SUCCEEDED" and type(query) is dict and
                  history["last_successful_query_at"] is not None and
                  _stamp(history["last_successful_query_at"]) == _stamp(query.get("observed_at")))
        result["query_history"] = history
        if history["last_successful_query_at"] is not None:
            result["freshness"]["last_successful_query_at"] = history["last_successful_query_at"]
    except Exception:  # noqa: BLE001 - Optional diagnostic history cannot override valid current query state.
        result["query_history"] = None


def build_reader_operations(*, now: datetime, live_snapshot: dict | None,
                            review_expires_at: datetime | None,
                            reviewed_indices: tuple[str, ...] = (), configured: bool = False) -> dict:
    """Project only allowlisted operational facts; no I/O or raw-text reflection.

    ``live_snapshot`` may be the native adapter snapshot or the merged overview
    carrying its explicit ``meta.current_scope``. ``reviewed_indices`` comes
    only from trusted configuration, never an HTTP selection or next-day guess.
    """
    result = _empty()
    try:
        observed_now = _utc(now)
        result = _empty(observed_now)
        _need(type(configured) is bool)
        if not configured:
            result.update(status="NOT_VERIFIED", next_steps=["REVIEW_TRUSTED_CONFIGURATION", "OPEN_RETAINED_WORK"])
            result["review"]["status"] = "NOT_CONFIGURED"
            return result
        _need(type(reviewed_indices) is tuple)
        reviewed = _indices(reviewed_indices)
        result["calendar"]["utc_day_in_scope"] = result["calendar"]["utc_day_index"] in reviewed
        expiry = _utc(review_expires_at) if review_expires_at is not None else None
        review_status = "UNKNOWN" if expiry is None else "EXPIRED" if observed_now >= expiry else "ACTIVE"
        result["review"] = {"status": review_status, "expires_at_utc": _iso(expiry)}
        if live_snapshot is None:
            result["status"] = "STALE" if review_status == "EXPIRED" else "UNAVAILABLE" if review_status == "UNKNOWN" else "NOT_VERIFIED"
        else:
            _need(type(live_snapshot) is dict)
            meta, collection = live_snapshot.get("meta"), live_snapshot.get("collection")
            _need(type(meta) is dict and type(collection) is dict and meta.get("runtime_verified") is False and
                  (meta.get("scope") == "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY" or
                   meta.get("scope") == "HISTORICAL_MEASURED_EVIDENCE_ONLY" and meta.get("current_scope") == "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY"))
            native_status = collection.get("status")
            _need(native_status in {"QUERY_CONNECTED", "NOT_VERIFIED", "STALE", "QUERY_FAILED"})
            query, times = _query(live_snapshot, reviewed)
            result["query"] = query
            result["status"] = {"QUERY_CONNECTED": "CONNECTED", "NOT_VERIFIED": "NOT_VERIFIED", "STALE": "STALE", "QUERY_FAILED": "UNAVAILABLE"}[native_status]
            if times is not None:
                start, end, _requested, response_observed = times
                last = _stamp(collection.get("last_observed_at"))
                _need(last == response_observed)
                result["freshness"]["last_successful_query_at"] = _iso(response_observed)
                days = [start.date().isoformat()]
                if start.date() != end.date():
                    days.append(end.date().isoformat())
                result["calendar"]["query_days_utc"] = days
                result["calendar"]["unreviewed_query_days_utc"] = [day for day in days if "wazuh-alerts-4.x-" + day.replace("-", ".") not in reviewed]
                raw_expiry = live_snapshot["current"].get("expires_at")
                cache_expiry = _stamp(raw_expiry) if raw_expiry is not None else None
                base = min(end, response_observed)
                if cache_expiry is not None:
                    ttl = (cache_expiry - base).total_seconds()
                    _need(0 < ttl <= 300)
                    result["freshness"]["ttl_seconds"] = ttl
                effective = min(cache_expiry, expiry) if cache_expiry is not None and expiry is not None else None
                result["freshness"]["effective_expires_at"] = _iso(effective)
                if result["status"] == "CONNECTED":
                    _need(meta.get("live_connected") is True and cache_expiry is not None)
                    if observed_now < response_observed or observed_now < end or effective is not None and observed_now >= effective:
                        result["status"] = "STALE"
                if result["status"] == "CONNECTED" and review_status == "ACTIVE":
                    result["freshness"]["last_received_manager_at"] = _iso(_last_received(live_snapshot, start, end, response_observed))
                    result["freshness"]["remaining_seconds"] = max(0, (effective - observed_now).total_seconds())
                elif effective is not None and observed_now >= effective:
                    result["freshness"]["remaining_seconds"] = 0
            elif result["status"] == "CONNECTED":
                raise ValueError("READER_OPERATIONS_QUERY_REQUIRED")
        if review_status == "EXPIRED":
            result["status"] = "STALE"
        elif review_status == "UNKNOWN":
            result["status"] = "UNAVAILABLE"
        steps = []
        if review_status != "ACTIVE":
            steps.append("REVIEW_TRUSTED_CONFIGURATION")
        if not result["calendar"]["utc_day_in_scope"] or result["calendar"]["unreviewed_query_days_utc"]:
            steps.append("REVIEW_EXACT_INDEX_SCOPE")
        if review_status == "ACTIVE" and result["status"] in {"STALE", "NOT_VERIFIED"}:
            steps.append("REFRESH_BOUNDED_QUERY")
        if review_status == "ACTIVE" and result["status"] == "UNAVAILABLE":
            steps.append("CHECK_READER_CONNECTION")
        if result["status"] != "CONNECTED":
            steps.append("OPEN_RETAINED_WORK")
            result["freshness"]["last_received_manager_at"] = None
        result["next_steps"] = steps
        _attach_query_history(result, live_snapshot, observed_now)
        return result
    except Exception:  # noqa: BLE001 - Never reflect private configuration or a malformed snapshot.
        return _empty(observed_now if "observed_now" in locals() else None)
