"""Synthetic DOM/transport boundaries; never native inference or source approval."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
from test_briefing_security_preservation import audit

ROOT = Path(__file__).resolve().parents[1]
ASSET = runpy.run_path(str(ROOT / "tests/test_integrated_assets_shell.py"))
CASE = runpy.run_path(str(ROOT / "tests/test_case_briefing_shell.py"))
OBS = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
pytestmark = pytest.mark.skipif(ASSET["NODE"] is None, reason="Existing Node DOM harness requires Node.js")


def blocked(input_sha256, *, output=False):
    value = audit(input_sha256, output=output)
    return {"status": 403, "body": {"detail": "AI_DISPATCH_OUTPUT_BLOCKED" if output else "AI_DISPATCH_INPUT_BLOCKED",
                                     "security_inspection": value}}


CASE_HARNESS = ASSET["HARNESS"].split("vm.runInContext(source.split(marker)[0]+`")[0] + r'''
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={state,newBriefingView,validateBriefingEnvelope,generateCaseBriefing,renderCaseBriefing};
})();`,context);
(async()=>{try{
 const a=context.contract;
 a.state.scope='historical';a.state.selectedCase=input.detail.case.id;
 a.state.detail=input.detail;a.state.snapshot=input.snapshot;
 a.state.briefing=a.newBriefingView(input.detail.case.id);
 a.state.briefing.data=a.validateBriefingEnvelope(input.envelope,input.detail);
 a.state.briefing.form.reason='UNSAVED LOCAL REVIEW';
 await a.generateCaseBriefing();
 a.renderCaseBriefing();
 process.stdout.write(JSON.stringify({briefing:a.state.briefing,requests,panel:elements.get('case-ai-briefing')}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def run_case(response):
    value = CASE["sample"].__wrapped__()
    # Avoid the separate fixed case-improvement loader: this tests generation only.
    value = json.loads(json.dumps(value).replace("web-sql-20261126-01", "web-security-fixture"))
    result = subprocess.run([ASSET["NODE"], "-e", CASE_HARNESS, str(ASSET["SCRIPT"])],
        input=json.dumps({**value, "responses": [response]}), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return value, data


@pytest.mark.parametrize("sha,output,preserved", [("a" * 64, False, True), ("9" * 64, False, False), ("a" * 64, True, False)])
def test_case_preserves_old_view_only_for_same_input_not_dispatched(sha, output, preserved):
    original, result = run_case(blocked(sha, output=output))
    if preserved:
        assert result["briefing"]["data"]["draft"] == original["envelope"]["briefing_draft"]
        assert result["briefing"]["form"]["reason"] == "UNSAVED LOCAL REVIEW"
    else:
        assert result["briefing"]["data"] is None
    assert len(result["requests"]) == 1 and result["requests"][0]["body"] == "{}"
    expected = "모델 출력 수용 차단" if output else "모델 전송 전 입력 차단"
    assert expected in CASE["text"](result["panel"])
    assert result["briefing"]["securityInspection"]["phase"] == ("OUTPUT" if output else "INPUT")


@pytest.mark.parametrize("same_input,output", [(True, False), (False, False), (True, True)])
def test_asset_preserves_review_and_report_only_before_dispatch_for_same_input(same_input, output):
    value = ASSET["sample"].__wrapped__(); value["envelope"] = ASSET["reviewed"](value)
    old = deepcopy(value["envelope"])
    digest = old["briefing_draft"]["input_sha256"] if same_input else "9" * 64
    value.update(action="generate-twice", responses=[blocked(digest, output=output)],
                 form={"reviewer": "Synthetic", "reason": "PRESERVE LOCAL TEXT"})
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    if same_input and not output:
        assert result["briefing"]["data"]["draft"] == old["briefing_draft"]
        assert result["briefing"]["form"]["reason"] == "PRESERVE LOCAL TEXT"
        assert result["report"] == value["detail"]["report_markdown"]
    else:
        assert result["briefing"]["data"] is None and result["report"] is None
    assert len(result["requests"]) == 1 and result["requests"][0]["body"] == "{}"
    assert "보안 패턴 검사" in ASSET["content"](result["detail"])


OBS_HARNESS = OBS["HARNESS"].replace(
    "if(input.action==='generate'){const pending=",
    "if(input.action==='generate'){w.questions=input.questions;w.questionResponses=input.responsesDraft;const pending=",
).replace("questionResponses:w.questionResponses,questionsDirty:w.questionsDirty",
          "questionResponses:w.questionResponses,questionsDirty:w.questionsDirty,questions:w.questions")


@pytest.mark.parametrize("same_input,output", [(True, False), (False, False), (True, True)])
def test_observation_keeps_accepted_question_answers_only_for_same_input_preflight_block(same_input, output):
    record, intel = OBS["sample"](); old = OBS["briefing"](record, intel, review=True)
    row = record["detail"]["work"]
    questions = OBS["CHECKLIST"]["questions"]()
    questions.update(work_id=row["work_id"], work_revision=row["revision"],
        source_context_sha256=row["context"]["source_context_sha256"],
        source_binding_status=row["source_binding_status"], basis_scope="RETAINED_OBSERVATION_AI_REVIEW_ONLY")
    questions["checklist"]["binding"].update(case_id=row["context"]["subject_id"],
        source_sha256=row["context"]["source_context_sha256"], draft_sha256="1" * 64,
        input_sha256="f" * 64, runtime_proof_sha256="2" * 64,
        review_id=old["briefing_draft"]["review"]["review_id"])
    question = questions["checklist"]["items"][0]
    question.update(status="UNKNOWN", answer="PRESERVED ANSWER", evidence_refs=["O1"], answer_evidence_refs=[])
    value = {"action": "generate", "detail": record["detail"], "questions": questions,
             "responsesDraft": {question["question_id"]: {"status": "UNKNOWN", "answer": "PRESERVED ANSWER", "answer_evidence_refs": []}},
             "responses": [OBS["ok"](intel), OBS["ok"](old),
                           blocked(old["briefing_draft"]["input_sha256"] if same_input else "9" * 64, output=output)]}
    result = subprocess.run([ASSET["NODE"], "-e", OBS_HARNESS, str(ASSET["SCRIPT"]), str(ROOT / "dashboard/static/investigation-work.js")],
        input=json.dumps(value), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout); assert not data.get("rejected"), data
    if same_input and not output:
        assert data["view"]["ai"]["data"]["draft"] == old["briefing_draft"]
        assert data["questionResponses"] == value["responsesDraft"] and data["questions"] == questions
    else:
        assert data["view"]["ai"]["data"] is None and data["questionResponses"] is None
    assert data["questionsDirty"] is False and data["work"] == record["detail"]
    assert [row["method"] for row in data["requests"]] == ["GET", "GET", "POST"]


def test_invalid_audit_cannot_restore_an_old_accepted_view_or_reflect_unknown_text():
    response = blocked("a" * 64); response["body"]["security_inspection"]["reason_codes"] = ["PRIVATE_REJECTED_CONTENT"]
    _original, result = run_case(response)
    assert result["briefing"]["data"] is None
    assert "PRIVATE_REJECTED_CONTENT" not in CASE["text"](result["panel"])
