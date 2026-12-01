"""Synthetic model record-plan checklist compatibility; no model/native calls."""
from copy import deepcopy

import pytest
from test_observation_checklist import basis, work

from dashboard.investigation_checklist import (
    ChecklistInvalid,
    admit_basis,
    apply_responses,
    checklist_view,
    validate_stored,
)


@pytest.mark.parametrize("with_target", [False, True])
def test_model_record_inquiry_survives_frozen_basis_answers_and_report_without_legacy_defaults(with_target):
    from analyzer.ai.observation_briefing import READ_ONLY_RECORD_INQUIRY_V1
    from analyzer.investigation import _md
    from dashboard.investigation_checklist import checklist_markdown

    selected = work()
    legacy = basis(selected)
    payload = {"binding": legacy["binding"], "questions": [
        {key: item[key] for key in ("question", "reason", "evidence_refs")} for item in legacy["items"]]}
    inquiry = {"contract": READ_ONLY_RECORD_INQUIRY_V1, "record_type": "등록 자산의 주소 변경 이력 기록",
               "correlate_by": "관측 주소와 자료 기록 시각", "purpose": "등록 후보와 현재 관측의 신원을 구분합니다."}
    payload["questions"][0].update(investigation=inquiry, reason=inquiry["purpose"])
    if with_target:
        payload["questions"][0]["target"] = {"id": "C1", "label": "등록 주소 연결 후보", "field": "src_ip",
            "address": "10.77.20.20", "role": "REGISTERED_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY",
            "source_sha256": "a" * 64, "reference_sha256s": {"O1": "a" * 64, "A1": "b" * 64}}
    admitted = admit_basis(payload, selected["context"]["source_context_sha256"], selected["context"]["subject_id"])
    assert admitted["basis_sha256"] != legacy["basis_sha256"]
    assert admitted["items"][0]["question_id"] != legacy["items"][0]["question_id"]
    assert admitted["items"][0]["investigation"] == inquiry
    answered = apply_responses(admitted, [{"question_id": item["question_id"], "status": "UNKNOWN",
        "answer": "현재 연결 근거가 없어 미확인입니다.", "answer_evidence_refs": []} for item in admitted["items"]])
    selected["investigation_checklist"] = answered
    assert validate_stored(answered, selected["context"]) == answered
    report = checklist_markdown(checklist_view(selected, admitted, retained_observation_current=True))
    assert inquiry["record_type"] in report and inquiry["correlate_by"] in report
    assert report.count(_md(inquiry["purpose"])) == 1
    assert "모델 제안 · 미실행" in report
    assert "investigation" not in legacy["items"][0] and validate_stored(legacy, selected["context"]) == legacy
    broken = deepcopy(answered)
    broken["items"][0]["investigation"]["correlate_by"] = "변경된 기록 연결 기준"
    with pytest.raises(ChecklistInvalid):
        validate_stored(broken, selected["context"])


@pytest.mark.parametrize("change", [
    lambda row: row.update(reason="모델 목적 원문과 다른 앱의 설명입니다."),
    lambda row: row["investigation"].update(contract="UNKNOWN_CONTRACT"),
    lambda row: row["investigation"].update(correlate_by=[]),
    lambda row: row["investigation"].update(record_type=""),
    lambda row: row["investigation"].update(extra="Unregistered extension"),
])
def test_record_inquiry_rejects_invalid_fields_or_changed_purpose_alias(change):
    from analyzer.ai.observation_briefing import READ_ONLY_RECORD_INQUIRY_V1

    selected = work()
    legacy = basis(selected)
    question = {key: legacy["items"][0][key] for key in ("question", "reason", "evidence_refs")}
    question["investigation"] = {"contract": READ_ONLY_RECORD_INQUIRY_V1,
        "record_type": "등록 자산의 주소 변경 이력 기록", "correlate_by": "관측 주소와 자료 기록 시각",
        "purpose": question["reason"]}
    change(question)
    with pytest.raises(ChecklistInvalid, match="^WORK_QUESTIONS_INVALID$"):
        admit_basis({"binding": legacy["binding"], "questions": [question]},
                    selected["context"]["source_context_sha256"], selected["context"]["subject_id"])
