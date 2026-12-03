"""Unit tests for LiveCaseTriageStore (persistent analyst verdicts & handover notes)."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from analyzer.live_case_triage import LiveCaseTriageStore


def test_triage_upsert_and_revision_increment(tmp_path: Path):
    clock = lambda: datetime(2026, 12, 3, 1, 30, 0, tzinfo=UTC)
    store = LiveCaseTriageStore(tmp_path / "live_case_triage.json", clock=clock)

    rec1 = store.upsert(
        case_id="CASE-PUB-80-94-92-179",
        attacker_ip="80.94.92.179",
        status="IN_PROGRESS",
        analyst_note="Cowrie 봇넷 정찰 확인, 영구 차단 검토 중",
    )
    assert rec1["revision"] == 1
    assert rec1["status"] == "IN_PROGRESS"

    rec2 = store.upsert(
        case_id="CASE-PUB-80-94-92-179",
        status="CONTAINED",
        analyst_note="manual_perm_v4 영구 차단 완료",
    )
    assert rec2["revision"] == 2
    assert rec2["attacker_ip"] == "80.94.92.179"
    assert store.load_all()["CASE-PUB-80-94-92-179"]["status"] == "CONTAINED"


@pytest.mark.parametrize(
    "kwargs,expected_err",
    [
        ({"case_id": "../bad", "status": "OPEN"}, "INVALID_CASE_ID"),
        ({"case_id": "CASE-1", "status": "DELETED"}, "INVALID_TRIAGE_STATUS"),
        ({"case_id": "CASE-1", "status": "OPEN", "attacker_ip": "not-an-ip"}, "INVALID_ATTACKER_IP"),
    ],
)
def test_triage_rejects_invalid_inputs(tmp_path: Path, kwargs: dict, expected_err: str):
    store = LiveCaseTriageStore(tmp_path / "live_case_triage.json")
    with pytest.raises(ValueError, match=expected_err):
        store.upsert(**kwargs)
