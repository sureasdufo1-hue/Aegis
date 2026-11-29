"""Synthetic candidate snapshot DOM checks; no native model or application calls."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_feedback_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Node.js required")
SHA = "6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6"


def sample():
    record, envelope, candidate = BASE["fixture"](candidate=True)
    envelope["playbook"]["sha256"] = candidate["playbook"]["sha256"] = SHA
    return record, envelope, candidate


def snapshot(panel):
    return next(item for item in BASE["nodes"](panel)
                if item.get("attributes", {}).get("aria-label") == "후보 작성 당시 동결 질문과 답")


def test_frozen_candidate_questions_are_a_read_only_table_with_the_same_pinned_document():
    record, envelope, candidate = sample()
    original = deepcopy((record, envelope))
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    section = snapshot(result["panel"]); content = BASE["text"](section)
    for item in candidate["questions"]:
        assert item["question"] in content and item["answer"] in content and item["question_id"] in content
    for phrase in ("세부 대상 문단: 미지정", "앱의 검토 대상 제안", "3. 저장된 답에서 PLAYBOOK_UPDATE 후보까지",
                   "4. 향후 비교 기준", "절차 문서화 자체의 금지가 아닙니다", "현재 자산 신원·실제 침해·운영 효과"):
        assert phrase in content
    assert len([item for item in BASE["nodes"](section) if item.get("tag") == "tr"]) == 3
    assert not any(item.get("tag") in {"input", "textarea", "select", "button", "script", "img", "iframe"}
                   for item in BASE["nodes"](section))
    link = next(item for item in BASE["nodes"](section) if item.get("tag") == "a")
    assert link["attributes"]["href"] == "/api/console/playbooks/04-observation-reviewed-followup?sha256=" + SHA
    assert result["work"] == record["detail"] and (record, envelope) == original
    assert all(item["method"] == "GET" for item in result["requests"])


def test_stale_candidate_displays_its_frozen_answers_instead_of_the_current_answers():
    record, envelope, candidate = sample()
    record["detail"]["work"]["revision"] = 2
    record["detail"]["history"].append({**deepcopy(record["detail"]["history"][0]), "revision": 2})
    envelope.update(work_revision=2, basis_sha256="f" * 64)
    envelope["candidates"][0]["binding_status"] = "STALE"
    envelope["questions"] = deepcopy(envelope["questions"])
    envelope["questions"][0]["answer"] = "CURRENT ANSWER NOT THE FROZEN CANDIDATE"
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    content = BASE["text"](snapshot(result["panel"]))
    assert candidate["questions"][0]["answer"] in content and "CURRENT ANSWER NOT THE FROZEN CANDIDATE" not in content
    assert "현재 결속 표시 STALE" in content and "후보 당시 개정 1" in content
    assert result["feedback"]["data"]["candidates"][0]["record"] == candidate


def test_different_current_playbook_never_gets_labeled_as_the_candidates_pinned_document():
    record, envelope, _ = sample()
    envelope["playbook"]["sha256"] = "f" * 64
    envelope["candidates"][0]["binding_status"] = "STALE"
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    section = snapshot(result["panel"])
    assert "동일 원문 다운로드 링크를 제공하지 않습니다" in BASE["text"](section)
    assert not any(item.get("tag") == "a" for item in BASE["nodes"](section))


def test_no_candidate_does_not_add_a_review_snapshot_or_change_the_existing_read_contract():
    record, envelope, _ = BASE["fixture"]()
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    assert "후보 작성 당시 검토 대조" not in BASE["text"](result["panel"])
    assert result["feedback"]["data"] == envelope and result["work"] == record["detail"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
