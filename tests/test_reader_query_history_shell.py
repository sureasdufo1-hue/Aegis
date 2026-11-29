"""Synthetic reader history UI; no connection failure, reader or model is run."""
from copy import deepcopy

import pytest
import test_operational_continuity_shell as shell

pytestmark = pytest.mark.skipif(shell.NODE is None, reason="Node.js required")


def failure(*, prior_success=True):
    value = shell.reader()
    value.update(status="UNAVAILABLE", query=None)
    success = "2026-11-29T00:59:00Z" if prior_success else None
    value["freshness"] = {key: None for key in value["freshness"]}
    value["freshness"]["last_successful_query_at"] = success
    value["query_history"] = {
        "schema_version": 1, "scope": "PROCESS_LOCAL_READER_QUERY_HISTORY_ONLY",
        "last_attempt_status": "FAILED", "last_attempt_at": "2026-11-29T00:59:58Z",
        "last_successful_query_at": success, "last_failure_at": "2026-11-29T00:59:59Z",
        "last_failure_code": "CURRENT_READER_QUERY_REJECTED", "persistence": "PROCESS_MEMORY_ONLY",
        "runtime_verified": False, "current_data_restored": False,
    }
    return value


def test_failed_refresh_keeps_historical_success_without_current_data_or_retry():
    value = failure()
    before = deepcopy(value)
    result = shell.run(reader=value)
    assert not result.get("rejected"), result
    content = shell.text(result["readerRoot"])
    for phrase in ("마지막 성공 조회", "최근 시도 실패 · 현재 자료 사용 불가", "시도 시작", "최근 실패 관측",
                   "현재 자료의 유효성을 증명하지 않습니다", "재구성하면 초기화"):
        assert phrase in content
    assert result["requests"] == [] and value == before


def test_first_failure_never_invents_a_successful_connection():
    result = shell.run(reader=failure(prior_success=False))
    assert not result.get("rejected"), result
    content = shell.text(result["readerRoot"])
    assert "성공 조회 미확인" in content and "최근 시도 실패" in content
    assert result["requests"] == []


def test_recovered_query_retains_old_failure_as_history_only():
    value = shell.reader()
    value["query_history"] = failure()["query_history"]
    value["query_history"].update(last_attempt_status="SUCCEEDED", last_attempt_at="2026-11-29T00:59:59Z",
                                  last_successful_query_at=value["freshness"]["last_successful_query_at"])
    result = shell.run(reader=value)
    assert not result.get("rejected"), result
    assert "최근 시도 성공" in shell.text(result["readerRoot"])
    assert result["requests"] == []


@pytest.mark.parametrize("change", [
    lambda row: row.update(last_attempt_status="HEALTHY"),
    lambda row: row.update(last_failure_code="RAW_ERROR_SENTINEL"),
    lambda row: row.update(raw_error="RAW_ERROR_SENTINEL"),
    lambda row: row.update(last_failure_at="2026-11-29T01:00:01Z"),
    lambda row: row.update(current_data_restored=True),
])
def test_invalid_or_content_bearing_history_is_rejected_without_displaying_it(change):
    value = failure()
    change(value["query_history"])
    result = shell.run(reader=value)
    assert result.get("rejected") is True
    assert "RAW_ERROR_SENTINEL" not in str(result)
    assert result["requests"] == []
