"""Synthetic fixed-guide UI checks; no model, source or durable-store proof."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
OBSERVATION = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
AUTH = runpy.run_path(str(ROOT / "tests/test_auth_briefing_summary_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,loadWorkObservationIntelligence,requestWorkObservationBriefing,useWorkObservationGuide};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work,row=input.detail.work;
 a.state.view='work';w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=input.detail.writable;
 w.editForm={...a.newWorkForm(row),actor:'KEEP ACTOR',reason:'KEEP UNSAVED INVESTIGATION',...(input.form||{})};
 w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED AI ANSWER'};
 await a.loadWorkObservationIntelligence();
 if(input.action==='ai-failed')await a.requestWorkObservationBriefing('read');
 w.observationFeedback={KEEP:'EXISTING CANDIDATE STATE'};
 const data=w.observationIntel?.data;
 const binding={questionId:input.questionId||data?.next_questions[0]?.id,workId:row.work_id,
  revision:String(row.revision),sha:data?.context_sha256};
 if(input.action==='revision')row.revision+=1;
 if(input.action==='context')data.context_sha256='9'.repeat(64);
 if(input.action==='source')row.context.source_context_sha256='9'.repeat(64);
 if(input.action==='selected')w.selected='22222222-2222-4222-8222-222222222222';
 if(input.action==='needs-refresh')w.needsRefresh=true;
 if(input.action==='pending')w.observationMutations.add(row.work_id);
 if(input.action==='unwritable')w.writable=false;
 if(input.action!=='view')a.useWorkObservationGuide(binding.questionId,binding.workId,binding.revision,binding.sha);
 if(input.action==='duplicate')a.useWorkObservationGuide(binding.questionId,binding.workId,binding.revision,binding.sha);
 a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({form:w.editForm,work:w.detail,view:w.observationIntel,notice:w.notice,requests,
  panel:element('work-observation-intelligence'),questionsDirty:w.questionsDirty,questionResponses:w.questionResponses,
  feedback:w.observationFeedback}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def sample():
    record, intelligence, _ = AUTH["sample"]()
    record["detail"]["work"]["source_binding_status"] = "UNAVAILABLE"
    intelligence["next_questions"] = [{"id": "auth-source", "text": "같은 호스트의 전후 인증 분류는 어떤 기록으로 확인하나요?",
                                       "reference_ids": ["O1"]}]
    return record, intelligence


def run(action="use", *, record=None, intelligence=None, responses=None, **extra):
    default_record, default_intelligence = sample()
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
        input=json.dumps({"action": action, "detail": (record or default_record)["detail"],
                          "responses": responses or [OBSERVATION["ok"](intelligence or default_intelligence)], **extra}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def guide_buttons(panel):
    return [item for item in nodes(panel) if item.get("attributes", {}).get("data-work-action") == "observation-guide-use"]


def test_model_off_fixed_guide_only_appends_to_existing_input_and_never_saves_or_accepts():
    record, intelligence = sample()
    result = run(record=record, intelligence=intelligence, form={"next_action": "KEEP EXACT EXISTING TEXT  "})
    assert result["form"]["next_action"].startswith("KEEP EXACT EXISTING TEXT  \n\n[고정 조사 안내 auth-source /")
    for expected in (intelligence["context_sha256"], record["detail"]["work"]["context"]["source_context_sha256"],
                     "참고 근거: O1", "새 증거 등록·조치 승인이 아닙니다"):
        assert expected in result["form"]["next_action"]
    assert result["form"]["actor"] == "KEEP ACTOR" and result["form"]["reason"] == "KEEP UNSAVED INVESTIGATION"
    assert result["work"] == record["detail"] and result["feedback"] == {"KEEP": "EXISTING CANDIDATE STATE"}
    assert result["questionsDirty"] is True and result["questionResponses"] == {"KEEP": "UNSAVED AI ANSWER"}
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/intelligence")
    assert "고정 조사 안내 · 모델 사용 안 함" in text(result["panel"])
    assert "원천 사실을 확정" in text(result["panel"]) and "명시적으로 저장" in text(result["panel"])
    assert guide_buttons(result["panel"])[0]["disabled"] is False


def test_failed_ai_draft_is_not_needed_and_is_never_replaced_with_fixed_guide():
    record, intelligence = sample()
    failed = OBSERVATION["briefing"](record, intelligence, draft=False)
    failed.update(status="unavailable", error="OBSERVATION_PREVIOUS_GENERATION_FAILED", generation_available=False)
    result = run("ai-failed", record=record, responses=[OBSERVATION["ok"](intelligence), OBSERVATION["ok"](failed)])
    assert "[고정 조사 안내" in result["form"]["next_action"]
    assert result["view"]["ai"]["data"]["draft"] is None and result["view"]["ai"]["data"]["generationAvailable"] is False
    assert all(request["method"] == "GET" for request in result["requests"])
    assert result["work"] == record["detail"]


def test_same_guide_is_not_appended_twice_and_limit_failure_keeps_existing_text():
    result = run("duplicate", form={"next_action": "KEEP"})
    assert result["form"]["next_action"].count("[고정 조사 안내") == 1
    assert "이미 있습니다" in result["notice"] and len(result["requests"]) == 1
    limited = run(form={"next_action": "K" * 995})
    assert limited["form"]["next_action"] == "K" * 995 and "1,000자" in limited["notice"]
    assert all(request["method"] == "GET" for request in limited["requests"])


@pytest.mark.parametrize("action", ["revision", "context", "source", "selected", "needs-refresh", "pending", "unwritable"])
def test_changed_or_busy_work_cannot_reuse_a_previously_displayed_guide(action):
    result = run(action, form={"next_action": "KEEP UNSAVED TEXT"})
    assert result["form"]["next_action"] == "KEEP UNSAVED TEXT"
    assert result["form"]["reason"] == "KEEP UNSAVED INVESTIGATION"
    assert result["feedback"] == {"KEEP": "EXISTING CANDIDATE STATE"}
    assert all(request["method"] == "GET" for request in result["requests"])


def test_closed_work_and_unknown_question_cannot_be_changed_by_fixed_guide():
    record, intelligence = sample()
    record["detail"]["work"]["status"] = "CLOSED"
    result = run(record=record, intelligence=intelligence, form={"next_action": "KEEP CLOSED"})
    assert result["form"]["next_action"] == "KEEP CLOSED" and guide_buttons(result["panel"])[0]["disabled"] is True
    assert result["work"]["work"]["status"] == "CLOSED"
    unknown = run(questionId="not-in-current-guidance", form={"next_action": "KEEP"})
    assert unknown["form"]["next_action"] == "KEEP" and "다시 조회" in unknown["notice"]


def test_fixed_guide_is_auth_only_and_unsafe_html_remains_literal_text():
    record, intelligence = OBSERVATION["sample"]()
    result = run(record=record, intelligence=intelligence, form={"next_action": "KEEP NONAUTH"})
    assert result["form"]["next_action"] == "KEEP NONAUTH" and not guide_buttons(result["panel"])
    assert "고정 조사 안내 · 모델 사용 안 함" not in text(result["panel"])
    record, intelligence = sample()
    intelligence["next_questions"][0]["text"] = "<script>TEST ONLY literal guidance</script> 어떤 기록으로 확인하나요?"
    before = deepcopy(intelligence)
    result = run(record=record, intelligence=intelligence)
    assert intelligence == before and "<script>TEST ONLY literal guidance</script>" in result["form"]["next_action"]
    assert not any(item.get("tag") in {"script", "iframe", "img"} for item in nodes(result["panel"]))
