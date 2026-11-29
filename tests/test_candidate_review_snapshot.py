"""Synthetic read-only candidate snapshots; no proposal or source admission."""
import hashlib
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from analyzer.investigation import _md
from dashboard.investigation_followup import (
    _SECTION_REFERENCE_SHA,
    _SECTION_TITLES,
    append_candidate_review_snapshots,
    append_observation_feedback,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = runpy.run_path(str(ROOT / "tests/test_observation_feedback_shell.py"))


def sample():
    _, envelope, record = FIXTURES["fixture"](candidate=True)
    record["playbook"]["sha256"] = _SECTION_REFERENCE_SHA
    envelope["playbook"]["sha256"] = _SECTION_REFERENCE_SHA
    return envelope, record


def test_candidate_snapshot_preserves_all_prior_bytes_and_only_reads_frozen_answers():
    envelope, record = sample()
    envelope["questions"] = []
    before = deepcopy(envelope)
    original = "# 기존 보고서\n\nUNCHANGED TRAILING SPACE  \n"
    result = append_candidate_review_snapshots(original, envelope)
    assert result.encode().startswith(original.encode()) and envelope == before
    assert result.index("## 후보 작성 당시 검토 대조") >= len(original)
    for item in record["questions"]:
        assert _md(item["question"]) in result and _md(item["answer"]) in result
        assert item["question_id"] in result
    assert "세부 대상 문단: 미지정" in result and "앱의 검토 대상 제안" in result
    assert _md(_SECTION_TITLES[0]) in result and _md(_SECTION_TITLES[1]) in result
    assert "절차 문서화 자체의 금지가 아닙니다" in result
    assert "현재 자산 신원·실제 침해·운영 효과" in result and "조치를 승인하지 않습니다" in result
    assert "applied=false" in result and "NOT_VERIFIED" in result and "UNRESOLVED" in result


@pytest.mark.parametrize("status", ["CURRENT", "STALE", "UNAVAILABLE"])
def test_currentness_does_not_relabel_the_candidate_creation_snapshot(status):
    envelope, record = sample()
    envelope["candidates"][0]["binding_status"] = status
    original = deepcopy(record)
    result = append_candidate_review_snapshots("BASE\n", envelope)
    assert "현재 결속 표시: " + status in result
    assert "작성 당시 업무 개정: " + str(record["work_revision"]) in result
    assert record == original and "원 후보·로컬 검토·핀 문서를 변경하지 않았습니다" in result


def test_section_titles_only_describe_the_exact_known_playbook_bytes():
    path = ROOT / "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md"
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _SECTION_REFERENCE_SHA
    assert all("## " + title in raw.decode() for title in _SECTION_TITLES)
    envelope, record = sample()
    record["playbook"]["sha256"] = "3" * 64
    result = append_candidate_review_snapshots("BASE", envelope)
    assert "문단 제안은 미제공" in result and _md(_SECTION_TITLES[0]) not in result


@pytest.mark.parametrize("current_sha", [None, "f" * 64])
def test_download_never_substitutes_a_current_document_for_the_candidate_pin(current_sha):
    envelope, record = sample()
    envelope["playbook"]["sha256"] = current_sha
    result = append_candidate_review_snapshots("BASE", envelope)
    assert "후보 문서 SHA-256: " + record["playbook"]["sha256"] in result
    assert "[후보에 결속된 보충문서 내려받기]" not in result
    assert "동일 원문 다운로드 링크를 제공하지 않습니다" in result


def test_download_and_markdown_table_are_safe_literal_projections():
    envelope, record = sample()
    record["questions"][0]["answer"] = "<script>TEST ONLY</script> | cell\r\n[link](https://example.invalid)\rLITERAL\\nTEST"
    result = append_candidate_review_snapshots("BASE", envelope)
    assert f"/api/console/playbooks/04-observation-reviewed-followup?sha256={_SECTION_REFERENCE_SHA}" in result
    assert "<script>" not in result and "\\| cell<br>" in result
    assert result.count("<br>") == 2 and "LITERAL\\\\nTEST" in result
    assert _md("[link](https://example.invalid)") in result
    table_rows = [line for line in result.splitlines() if line.startswith("| ")]
    assert len(table_rows) == 3  # Heading and exactly two frozen question rows.


def test_no_candidate_or_other_candidate_kind_does_not_append_a_snapshot():
    original = "AUTH REPORT\n\n  "
    assert append_candidate_review_snapshots(original, {"candidates": []}) == original
    envelope, record = sample()
    record["scope"] = "OTHER_CASE_CANDIDATE"
    assert append_candidate_review_snapshots(original, envelope) == original


def test_no_candidate_feedback_retains_the_previous_exact_return_bytes():
    envelope = {"basis_status": "NOT_ACCEPTED", "basis_sha256": None, "playbook": None, "candidates": []}
    expected = ("# Existing auth\n\n\n## 검토 답변과 개선 후보\n\n"
                "원천 미검토 관측의 조사 절차 개선 후보입니다. 원천 승인·현재 침해 판정·운영 적용·재시험 성공이 아닙니다.\n\n"
                "후보 작성 근거 상태: NOT\\_ACCEPTED\n현재 후속 근거 SHA-256: 미확인\n\n"
                "표시할 등록 후보가 없습니다. 근거 불가용·저장소 미구성을 후보 전체 0건이나 개선 완료로 해석하지 않습니다.\n")
    assert append_observation_feedback("# Existing auth\n", envelope).encode() == expected.encode()


def test_existing_feedback_body_precedes_the_new_snapshot_appendix():
    envelope, _ = sample()
    report = append_observation_feedback("ORIGINAL\n", envelope)
    assert report.startswith("ORIGINAL\n\n\n## 검토 답변과 개선 후보")
    assert report.index("향후 수용 기준") < report.index("## 후보 작성 당시 검토 대조")
