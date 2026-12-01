"""Synthetic saved-answer/proposal counters; no current-source/model claims."""
from dashboard.investigation_followup import summarize_saved_followup


def work(wid, status, questions):
    return {"work_id": wid, "status": status, "investigation_checklist": {
        "items": [{"status": item} for item in questions]}}


def test_only_active_saved_records_count_and_evidence_recorded_is_not_a_pass():
    rows = [work("active", "WAITING", ["UNKNOWN", "EVIDENCE_RECORDED"]),
            work("new", "NEW", ["NOT_STARTED", "IN_PROGRESS"]), work("closed", "CLOSED", ["UNKNOWN"])]
    summary = summarize_saved_followup(rows, candidate_records=[{"work_id": "active"}, {"work_id": "closed"}],
                                       candidates_status="AVAILABLE")
    assert summary["question_counts"] == {"saved": 4, "not_started": 1, "in_progress": 1, "evidence_recorded": 1, "unknown": 1}
    assert summary["unresolved_work_ids"] == ["active", "new"]
    assert summary["candidate_count"] == 1 and summary["proposal_work_ids"] == ["active"]
    assert "NOT_CURRENT_REVIEW" in summary["question_scope"] and summary["actions_created"] == 0


def test_missing_candidate_store_is_unknown_not_zero_and_never_hides_saved_questions():
    rows = [work("active", "NEW", ["UNKNOWN", "UNKNOWN"])]
    summary = summarize_saved_followup(rows)
    assert summary["candidate_count"] is None and summary["candidates_status"] == "NOT_CONFIGURED"
    assert summary["question_counts"]["unknown"] == 2
    failed = summarize_saved_followup(rows, candidates_status="PARTIAL")
    assert failed["candidate_count"] is None and failed["unresolved_work_ids"] == ["active"]


def test_existing_question_counts_remain_ai_checklist_only_with_manual_record_answers():
    manual = {"work_id": "manual-only", "status": "WAITING", "record_investigation": {
        "items": [{"status": "UNKNOWN"}, {"status": "EVIDENCE_RECORDED"}]}}
    summary = summarize_saved_followup([manual, work("ai-questions", "NEW", ["UNKNOWN"])])
    assert summary["question_counts"] == {"saved": 1, "not_started": 0, "in_progress": 0,
                                          "evidence_recorded": 0, "unknown": 1}
    assert summary["unresolved_work_ids"] == ["ai-questions"]
