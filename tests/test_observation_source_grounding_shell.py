"""Synthetic source-ID disclosure and timing UI; not native model or SLA proof."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from analyzer.ai.providers.native_metrics import native_performance

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")


def sample():
    record, intelligence = BASE["sample"](); envelope = BASE["briefing"](record, intelligence)
    draft = envelope["briefing_draft"]
    draft["context_summary"] = {"grounding_policy": "OBS_SOURCE_GROUNDING_V1", "summary_method": "SOURCE_DERIVED_SELECTION",
        "questions_method": "MODEL_GENERATED_READ_ONLY_QUESTIONS"}
    draft["model_info"].update(grounding_policy="OBS_SOURCE_GROUNDING_V1", wire_format="COMPACT_SOURCE_IDS",
        summary_mode="SOURCE_FACT_ID_SELECTION", questions_mode="GENERATED_READ_ONLY_QUESTIONS", output_adapter="SOURCE_ID_PROJECTION_NO_TEXT_REWRITE")
    return record, intelligence, envelope


def test_source_selected_summary_and_two_model_questions_are_labeled_separately():
    record, intelligence, envelope = sample()
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    content = BASE["text"](result["panel"])
    assert "원천 필드로 정리한 관측 요약 · 선택 ID 해석" in content
    assert "모델이 작성한 두 조사 질문" in content and "앱이 고정 질문으로 대체하지 않았습니다" in content
    assert result["view"]["ai"]["data"]["draft"]["briefing"]["questions"] == envelope["briefing_draft"]["briefing"]["questions"]
    assert [row["method"] for row in result["requests"]] == ["GET", "GET"]


@pytest.mark.parametrize("field,value", [("wire_format", "UNKNOWN"), ("grounding_policy", "MADE_UP"), ("summary_mode", "FREE_FACT_INFERENCE")])
def test_wrong_mode_marker_never_displays_current_draft(field, value):
    record, intelligence, envelope = sample(); envelope["briefing_draft"]["model_info"][field] = value
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None and result["work"] == record["detail"]


def test_native_timings_preserve_zero_and_unknown_without_claiming_sla_or_pure_transport():
    record, intelligence, envelope = sample()
    performance = native_performance({"load_duration": 0, "prompt_eval_count": 0, "prompt_eval_duration": 1000000,
        "eval_count": 20, "eval_duration": 1000000000}, client_request_ms=1200, identity_before_ms=0)
    envelope["briefing_draft"]["model_info"]["performance"] = performance
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    content = BASE["text"](result["panel"])
    assert "요청·응답 구간" in content and "1200.00 ms" in content and "0.00 ms" in content and "미제공" in content
    assert "모델 입력 처리" in content and "모델 생성" in content and "SLA·모델 품질의 통과 판정이 아닙니다" in content
    invalid = deepcopy(envelope); invalid["briefing_draft"]["model_info"]["performance"]["derived"]["eval_ms"] = "PRIVATE_TEST_TEXT"
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](invalid)])
    assert "PRIVATE_TEST_TEXT" not in BASE["text"](result["panel"]) and result["view"]["ai"]["data"]["draft"] is not None


def test_optional_offline_reference_distinguishes_selected_and_other_compared_sid_counts():
    record, intelligence = BASE["sample"](); row = record["detail"]["work"]
    row["context"]["native_facts"]["observation"].update(sid="9020010", rev="3")
    intelligence["observation"].update(sid="9020010", rev="3")
    comparison = {"schema_version": 1, "scope": "RETAINED_OBSERVATION_SNORT_OFFLINE_REFERENCE_ONLY", "status": "AVAILABLE",
        "work_id": row["work_id"], "observation_id": row["context"]["subject_id"], "source_context_sha256": row["context"]["source_context_sha256"],
        "binding_scope": "SAME_RULE_REVISION_OFFLINE_REFERENCE", "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
        "incident_verdict": "UNRESOLVED", "model_coverage": "NOT_INCLUDED_IN_EXISTING_AI_INPUT_OR_OUTPUT",
        "engine": {"name": "Snort", "version": "3.12.2.0", "daq_version": "3.0.27", "role": "SECONDARY_OFFLINE_VALIDATION"},
        "rules": {"suricata_sid": 9020010, "suricata_rev": 3, "snort_sid": 9100041, "snort_rev": 1},
        "evidence": {"id": "EV-SNORT-011", "summary_path": "evidence/EV-SNORT-011/summary.json", "summary_sha256": "f" * 64},
        "cases": [{"id": identity, "threshold_position": "AT_THRESHOLD" if index else "BELOW_THRESHOLD",
            "pcap_origin": "RETAINED_RUNTIME_PCAP_PREFIX", "processing": "OFFLINE_REPLAY", "pcap_sha256": "a" * 64, "pcap_bytes": 1000,
            "pcap_record_count": 10 + index, "expected_alert_count": index, "observed_alert_count": index,
            "other_alert_count": 0, "other_alert_scope": "OUTSIDE_9100040_AND_9100041", "other_compared_rule_alert_count": 1,
            "total_alert_count": index + 1, "native_exit_code": 0} for index, identity in enumerate(("post9", "post10"))],
        "reason_codes": [], "limitations": [], "actions_created": 0, "approval_requests": [], "case_verdict_changed": False, "model_calls": 0}
    intelligence["offline_snort_comparison"] = comparison
    result = BASE["run"]("intelligence", record=record, responses=[BASE["ok"](intelligence)])
    content = BASE["text"](result["panel"])
    assert "선택 SID 기대/실제 0/0 · 전체 경보 1 · 다른 비교 SID 경보 1" in content
    assert "같은 패킷·사건이라는 연결은 확인하지 않았습니다" in content and "기존 AI 입력·출력·검토에는 포함되지 않았습니다" in content
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])
    comparison["rules"]["snort_sid"] = 9100040
    rejected = BASE["run"]("intelligence", record=record, responses=[BASE["ok"](intelligence)])
    assert "이 주석만 미확인" in BASE["text"](rejected["panel"]) and rejected["view"]["data"] is not None
