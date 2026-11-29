"""Synthetic retained inspection history over existing DOM fixtures; model dispatch0."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
from test_briefing_security_preservation import audit
from test_briefing_security_shell import blocked, run_case

ROOT = Path(__file__).resolve().parents[1]
CASE = runpy.run_path(str(ROOT / "tests/test_case_briefing_shell.py"))
ASSET = runpy.run_path(str(ROOT / "tests/test_integrated_assets_shell.py"))
OBS = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
pytestmark = pytest.mark.skipif(CASE["NODE"] is None, reason="Existing Node DOM fixtures require Node.js")
KINDS = ("case", "asset", "observation")
CASE_HARNESS = CASE["HARNESS"].replace(
    "JSON.stringify({section:elements.get('case-ai-briefing')})",
    "JSON.stringify({section:elements.get('case-ai-briefing'),view:a.state.briefing.data})",
)


def history(target):
    unknown = audit("9" * 64, output=True)
    unknown.update(model_executed=None, execution_outcome="UNKNOWN")
    return {"schema_version": 1, "scope": "LOCAL_AI_INSPECTION_HISTORY_ONLY", "status": "AVAILABLE",
            "binding_status": "RETAINED_ATTEMPTS_ONLY", "raw_content_saved": False, "history_only": True,
            "records": [
                {"record_id": "INSP-11111111-1111-4111-8111-111111111111",
                 "recorded_at_utc": "2026-11-29T01:01:00.123456Z", **target, "inspection": audit(None)},
                {"record_id": "INSP-22222222-2222-4222-8222-222222222222",
                 "recorded_at_utc": "2026-11-29T01:02:00+00:00", **target, "inspection": unknown},
            ]}


def render(kind="case", *, mutate=None, absent=False, null_history=False, no_draft=False, current=False):
    if kind == "case":
        value = CASE["sample"].__wrapped__()
        envelope = value["envelope"]
        target = {"subject_type": kind, "subject_id": value["detail"]["case"]["id"], "work_id": None}
    elif kind == "asset":
        value = ASSET["sample"].__wrapped__()
        envelope = value["envelope"] = ASSET["reviewed"](value)
        target = {"subject_type": kind, "subject_id": value["detail"]["asset"]["id"], "work_id": None}
    else:
        value, intelligence = OBS["sample"]()
        envelope = OBS["briefing"](value, intelligence, review=True)
        row = value["detail"]["work"]
        target = {"subject_type": kind, "subject_id": row["context"]["subject_id"], "work_id": row["work_id"]}
    if no_draft:
        envelope.update(status="unavailable", briefing_draft=None, generation_available=False,
                        review_writable=False, error="MODEL_UNAVAILABLE")
    original = deepcopy(envelope["briefing_draft"])
    if not absent:
        records = history(target)
        if mutate is not None:
            mutate(records)
        envelope["security_inspection_history"] = None if null_history else records
    if current:
        envelope["security_inspection"] = audit(None)
    if kind == "case":
        result = subprocess.run([CASE["NODE"], "-e", CASE_HARNESS, str(CASE["SCRIPT"])], input=json.dumps(value),
                                capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
        assert result.returncode == 0, result.stderr
        result = json.loads(result.stdout)
        panel, view, requests = result.get("section"), result.get("view"), []
    elif kind == "asset":
        result = ASSET["run"](value)
        panel, view, requests = result.get("detail"), result.get("briefing", {}).get("data"), result.get("requests")
        assert result.get("report") == value["detail"]["report_markdown"]
    else:
        result = OBS["run"]("read", record=value, responses=[OBS["ok"](intelligence), OBS["ok"](envelope)])
        panel, view, requests = result["panel"], result["view"]["ai"]["data"], result["requests"]
        assert result["work"] == value["detail"]
    assert not result.get("rejected"), result
    assert view["draft"] == original  # Optional history cannot rewrite/hide the current draft or its review.
    assert all(item["method"] == "GET" for item in requests)
    assert len(requests) == (2 if kind == "observation" else 0)
    return view, CASE["text"](panel), panel


@pytest.mark.parametrize("kind", KINDS)
def test_retained_input_and_output_unknown_history_is_separate_and_never_dispatches(kind):
    view, content, _ = render(kind)
    assert view["securityInspectionHistory"]["binding_status"] == "RETAINED_ATTEMPTS_ONLY"
    for label in ("보존된 AI 차단 요청 이력", "과거 요청", "현재 초안의 검사·원천 실측·사람의 승인",
                  "입력 검사 · 모델 전송 전 차단", "출력 검사 · 모델 전송 후 수용 차단",
                  "입력 SHA-256: 미확보", "실행 완료 여부 미확인", "2026-11-29T01:01:00.123456Z"):
        assert label in content
    assert "securityInspection" not in view  # No historical BLOCK becomes the current memory annotation.
    assert view["securityInspectionHistory"]["records"][1]["inspection"]["input_sha256"] == "9" * 64


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("field", ["subject_type", "subject_id", "work_id"])
def test_foreign_subject_or_work_is_isolated_to_the_history_panel(kind, field):
    def mutate(value):
        value["records"][0][field] = "asset" if field == "subject_type" and kind != "asset" else (
            "case" if field == "subject_type" else "PRIVATE_FOREIGN_SUBJECT" if field == "subject_id" else
            "ffffffff-ffff-4fff-8fff-ffffffffffff")
    view, content, _ = render(kind, mutate=mutate)
    assert view["securityInspectionHistoryError"] is True and "securityInspectionHistory" not in view
    assert "보존된 차단 이력을 확인하지 못했습니다" in content and "PRIVATE_FOREIGN_SUBJECT" not in content


@pytest.mark.parametrize("mutation", ["raw-top", "raw-record", "raw-inspection", "wrong-scope", "current-binding",
                                     "empty-object", "bad-record-id", "duplicate-id", "non-utc", "too-many", "unavailable-with-rows"])
def test_malformed_history_never_reflects_raw_values_or_hides_a_valid_draft(mutation):
    def mutate(value):
        if mutation == "raw-top": value["raw_response"] = "PRIVATE_RAW_CONTENT"
        elif mutation == "raw-record": value["records"][0]["prompt"] = "PRIVATE_RAW_CONTENT"
        elif mutation == "raw-inspection": value["records"][0]["inspection"]["secret"] = "PRIVATE_RAW_CONTENT"
        elif mutation == "wrong-scope": value["scope"] = "AI_GATEWAY_COMPLETE"
        elif mutation == "current-binding": value["binding_status"] = "CURRENT"
        elif mutation == "empty-object": value.clear()
        elif mutation == "bad-record-id": value["records"][0]["record_id"] = "11111111-1111-4111-8111-111111111111"
        elif mutation == "duplicate-id": value["records"][1]["record_id"] = value["records"][0]["record_id"]
        elif mutation == "non-utc": value["records"][0]["recorded_at_utc"] = "2026-11-29T10:01:00+09:00"
        elif mutation == "too-many": value["records"] = [deepcopy(value["records"][0]) for _ in range(11)]
        else: value["status"] = "UNAVAILABLE"
    view, content, _ = render(mutate=mutate)
    assert view["securityInspectionHistoryError"] is True
    assert "PRIVATE_RAW_CONTENT" not in content and "보존된 차단 이력을 확인하지 못했습니다" in content


def test_null_optional_history_is_not_silently_treated_as_absent():
    view, content, _ = render(null_history=True)
    assert view["securityInspectionHistoryError"] is True
    assert "보존된 차단 이력을 확인하지 못했습니다" in content


def test_ten_distinct_receipts_are_displayed_as_a_bounded_return_not_a_total():
    def mutate(value):
        first = value["records"][0]
        value["records"] = [{**deepcopy(first), "record_id": f"INSP-11111111-1111-4111-8111-{number:012x}"}
                            for number in range(1, 11)]
    view, content, _ = render(mutate=mutate)
    assert len(view["securityInspectionHistory"]["records"]) == 10
    assert "최대10건 중 10건" in content and "전체 요청 수가 아닙니다" in content


@pytest.mark.parametrize("status,label", [
    ("AVAILABLE", "이 대상의 보존된 차단 요청 이력은 0건"),
    ("NOT_CONFIGURED", "차단 이력 보존 경로가 설정되지 않았습니다"),
    ("UNAVAILABLE", "차단 요청이 없었다는 뜻은 아닙니다"),
])
def test_empty_and_unconfigured_or_unavailable_are_not_confused(status, label):
    view, content, _ = render(mutate=lambda value: value.update(status=status, records=[]))
    assert view["securityInspectionHistory"]["status"] == status and label in content


@pytest.mark.parametrize("kind", KINDS)
def test_retained_history_is_readable_without_a_new_draft_or_model(kind):
    view, content, _ = render(kind, no_draft=True)
    assert view["draft"] is None and view["generationAvailable"] is False
    assert "보존된 AI 차단 요청 이력" in content and "모델 전송 후 수용 차단" in content


def test_history_absence_keeps_legacy_view_and_current_block_annotation_separate():
    view, content, _ = render(absent=True)
    assert "securityInspectionHistory" not in view and "securityInspectionHistoryError" not in view
    assert "보존된 AI 차단 요청 이력" not in content
    view, content, _ = render(current=True)
    assert view["securityInspection"]["phase"] == "INPUT"
    assert "모델 전송 전 입력 차단" in content and "보존된 AI 차단 요청 이력" in content


@pytest.mark.parametrize("preservation", [
    {"scope": "LOCAL_APP_RECORD_ONLY", "status": "UNAVAILABLE"},
    None,
    {"scope": "FULL_WORM_APPROVAL", "status": "AVAILABLE"},
    {"scope": "LOCAL_APP_RECORD_ONLY", "status": "AVAILABLE", "raw": "PRIVATE_UNKNOWN_VALUE"},
], ids=["unavailable", "null", "wrong-scope", "extra-key"])
def test_preservation_failure_or_bad_schema_keeps_the_valid_block_and_previous_same_input_draft(preservation):
    response = blocked("a" * 64)
    response["body"]["security_inspection_preservation"] = preservation
    original, result = run_case(response)
    assert result["briefing"]["securityInspection"] == response["body"]["security_inspection"]
    assert result["briefing"]["data"]["draft"] == original["envelope"]["briefing_draft"]
    content = CASE["text"](result["panel"])
    assert "차단은 유지했으나 로컬 이력 보존을 확인하지 못했습니다." in content
    assert "모델 전송 전 입력 차단" in content and "PRIVATE_UNKNOWN_VALUE" not in content
    assert len(result["requests"]) == 1 and result["requests"][0]["body"] == "{}"


def test_optional_preservation_status_does_not_add_a_success_or_source_approval_claim():
    for status in (None, "AVAILABLE", "NOT_CONFIGURED"):
        response = blocked("a" * 64)
        if status is not None:
            response["body"]["security_inspection_preservation"] = {"scope": "LOCAL_APP_RECORD_ONLY", "status": status}
        original, result = run_case(response)
        assert result["briefing"]["data"]["draft"] == original["envelope"]["briefing_draft"]
        assert result["briefing"]["securityInspection"]["model_executed"] is False
        content = CASE["text"](result["panel"])
        assert "차단은 유지했으나 로컬 이력 보존을 확인하지 못했습니다." not in content
        assert "모델 전송 전 입력 차단" in content
        assert len(result["requests"]) == 1 and result["requests"][0]["body"] == "{}"
