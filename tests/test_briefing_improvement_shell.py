"""Synthetic native-briefing candidate UI contracts, not model or Lab evidence."""
import json
import runpy
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for candidate UI")
LEGACY = runpy.run_path(str(ROOT / "tests/test_case_feedback_shell.py"))
BRIEFING = runpy.run_path(str(ROOT / "tests/test_case_briefing_shell.py"))
NEW_CASE = "web-sql-20261126-01"

HARNESS = LEGACY["HARNESS"].replace(
    "createCaseImprovement,resetCaseImprovements,state};",
    "createCaseImprovement,resetCaseImprovements,state,loadCaseBriefing,saveCaseBriefingReview,generateCaseBriefing,AI_CASES,IMPROVEMENT_CASES};",
).replace(
    "if(input.aiPending)a.state.aiMutations.add(input.detail.case.id);",
    """if(input.aiPending)a.state.aiMutations.add(input.detail.case.id);
  if(input.briefing)a.state.briefing=input.briefing;
  if(input.snapshot)a.state.snapshot=input.snapshot;
  if(input.nativePending)a.state.briefingMutations.add(input.detail.case.id);
  if(input.candidatePending)a.state.improvementMutations.add(input.detail.case.id);
  if(input.action==='briefing-load')await a.loadCaseBriefing();
  if(input.action==='briefing-review')await a.saveCaseBriefingReview();
  if(input.action==='briefing-generate')await a.generateCaseBriefing();""",
).replace(
    "const section=a.state.detail.intelligence?a.caseImprovementSection():null;",
    """await new Promise(resolve=>setImmediate(resolve));
  const section=a.state.detail.intelligence?a.caseImprovementSection():null;""",
).replace(
    "report:a.state.detail.report_markdown,reportPreview:elements.get('case-report-markdown').textContent",
    """report:a.state.detail.report_markdown,reportPreview:elements.get('case-report-markdown').textContent,
   legacyAIAllowed:a.AI_CASES.has(input.detail.case.id),candidateAllowed:a.IMPROVEMENT_CASES.has(input.detail.case.id),briefing:a.state.briefing""",
)


def run(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js")],
                            input=json.dumps(value), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def accepted_review(sample, review_id):
    draft = sample["envelope"]["briefing_draft"]
    return {"review_id": review_id, "case_id": NEW_CASE, "draft_sha256": draft["draft_sha256"],
            "input_sha256": draft["input_sha256"], "runtime_proof_sha256": draft["runtime_identity"]["proof_sha256"],
            "decision": "ACCEPT", "recorded_at_utc": "2026-11-27T01:00:00Z", "reviewer": "합성 검토자",
            "reason": "합성 UI 계약 확인", "corrected_summary": None, "principal_trust": "LOCAL_SELF_REPORTED",
            "scope": "INVESTIGATION_DRAFT_REVIEW_ONLY", "case_verdict_changed": False,
            "actions_created": 0, "knowledge_promoted": False}


@pytest.fixture
def sample():
    case = BRIEFING["sample"].__wrapped__()
    value = LEGACY["fixture"].__wrapped__()
    value["detail"] = case["detail"]
    value["detail"]["intelligence"]["facts"] = [{"text": "합성 근거", "evidence_refs": ["EV-E2E-007"]}]
    value["snapshot"] = case["snapshot"]
    value["envelope"]["case_id"] = NEW_CASE
    draft = case["envelope"]["briefing_draft"]
    review_id = value["envelope"]["basis"]["review_id"]
    review = accepted_review(case, review_id)
    value["envelope"]["basis"]["draft_sha256"] = draft["draft_sha256"]
    value["briefing"] = {"caseId": NEW_CASE, "loading": False, "data": {
        "status": "draft", "draft": deepcopy(draft), "review": deepcopy(review),
        "writable": True, "generationAvailable": True},
        "form": {"decision": "ACCEPT", "reviewer": "합성 검토자", "reason": "합성 검토 계약", "corrected_summary": ""}}
    value["briefing_reply"] = case["envelope"]
    draft.update(review=review, review_status="ACCEPTED")
    return value


def candidate(sample):
    value = LEGACY["candidate"](sample)
    value["evidence_refs"] = ["EV-E2E-007"]
    return value


def test_new_case_candidate_scope_stays_separate_from_legacy_ai_analysis(sample):
    sample["envelope"]["candidates"] = [candidate(sample)]
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["candidateAllowed"] is True and result["legacyAIAllowed"] is False
    assert result["requests"] == []
    content = LEGACY["text"](result["section"])
    assert "PROPOSAL_ONLY" in content and "적용 전" in content and "LOCAL_SELF_REPORTED" in content


def test_new_case_explicit_candidate_post_uses_own_basis_once_and_keeps_full_ai_report(sample):
    reply = deepcopy(sample["envelope"])
    reply.update(candidates=[candidate(sample)], report_markdown="# 합성 원 조사\n## AI 조사 브리핑\n원 초안\n## 검토에 연결된 개선 후보\n")
    sample.update(action="create-twice", responses=[{"status": 200, "body": reply}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "POST"
    assert result["requests"][0]["url"] == f"/api/console/cases/{NEW_CASE}/improvements"
    assert json.loads(result["requests"][0]["body"]) == {"draft_sha256": sample["envelope"]["basis"]["draft_sha256"],
        "review_id": sample["envelope"]["basis"]["review_id"], "kind": "PLAYBOOK_UPDATE"}
    assert result["report"] == reply["report_markdown"] == result["reportPreview"]


@pytest.mark.parametrize("change", ["tuning", "wrong-playbook"])
def test_new_web_rejects_diagnostic_kind_and_playbook(sample, change):
    if change == "tuning":
        sample["envelope"]["basis"]["allowed_kinds"] = ["DETECTION_TUNING"]
    else:
        row = candidate(sample)
        row["playbook"]["path"] = "playbooks/01_port_scan_investigation.md"
        sample["envelope"]["candidates"] = [row]
    assert run(sample).get("rejected") is True


def test_native_briefing_review_inflight_blocks_candidate_dispatch(sample):
    sample.update(action="create", nativePending=True)
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["requests"] == []
    assert not any(row["tag"] == "form" for row in LEGACY["nodes"](result["section"]))


def test_different_displayed_native_review_cannot_borrow_candidate_basis(sample):
    sample["briefing"]["data"]["review"]["review_id"] = "22222222-2222-4222-8222-222222222222"
    sample["envelope"]["candidates"] = [candidate(sample)]
    sample["action"] = "create"
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["requests"] == [] and "PROPOSAL_ONLY" in LEGACY["text"](result["section"])
    assert "일치해야 등록" in LEGACY["text"](result["section"])


def test_native_briefing_reload_reads_new_candidate_basis_without_post(sample):
    reply = deepcopy(sample["briefing_reply"])
    sample.update(action="briefing-load", responses=[{"status": 200, "body": reply},
        {"status": 200, "body": sample["envelope"]}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert [row["method"] for row in result["requests"]] == ["GET", "GET"]
    assert result["requests"][0]["url"].endswith("/ai-briefing")
    assert result["requests"][1]["url"].endswith("/improvements")
    assert result["improvements"]["data"]["basis"] == sample["envelope"]["basis"]


def test_native_review_save_refreshes_candidate_basis_from_latest_review(sample):
    reply = deepcopy(sample["briefing_reply"])
    review_id = "33333333-3333-4333-8333-333333333333"
    reply["briefing_draft"]["review"]["review_id"] = review_id
    reply["report_markdown"] = "# 합성 원 조사\nAI와 최근 검토\n"
    refreshed = deepcopy(sample["envelope"])
    refreshed["basis"]["review_id"] = review_id
    sample.update(action="briefing-review", responses=[{"status": 200, "body": reply},
        {"status": 200, "body": refreshed}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert [row["method"] for row in result["requests"]] == ["POST", "GET"]
    assert result["requests"][0]["url"].endswith("/ai-briefing/review")
    assert result["requests"][1]["url"].endswith("/improvements")
    assert result["improvements"]["data"]["basis"]["review_id"] == review_id


def test_candidate_write_inflight_blocks_briefing_generation_and_review(sample):
    for action in ("briefing-generate", "briefing-review"):
        result = run({**sample, "action": action, "candidatePending": True})
        assert not result.get("rejected"), result
        assert result["requests"] == []


def test_new_case_conflict_never_reposts_without_fresh_get(sample):
    sample.update(action="create-twice", responses=[{"status": 409, "body": {"detail": "synthetic"}}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 1 and result["improvements"]["data"] is None
