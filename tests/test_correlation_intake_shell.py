"""Synthetic DOM/context requests; no measured collection or automatic writes."""
import json
import subprocess

import pytest
import test_current_correlation_shell as shared

pytestmark = pytest.mark.skipif(shared.NODE is None, reason="Node.js required")
HARNESS = shared.HARNESS.replace("renderCurrentCorrelation,selectCurrentCorrelation};",
    "renderCurrentCorrelation,selectCurrentCorrelation,openCorrelationWorkRegistration};")
HARNESS = HARNESS.replace(" a.renderCurrentCorrelation();\n process.stdout", """
 if(input.action==='contextual' && candidate){
  if(input.dirty)a.state.work.questionsDirty=true;
  const pending=a.openCorrelationWorkRegistration(input.badCandidate?'corr-'+'f'.repeat(64):candidate.candidate_id,
   input.badMember?'obs-'+'f'.repeat(64):candidate.member_observation_ids[0]);
  if(input.expireDuring)a.expireReceived(4);
  await pending;
 }
 a.renderCurrentCorrelation();
 process.stdout""")


def run(**kwargs):
    data = shared.snapshot()
    registration = shared.RECEIVED["registration"](data["received"])
    if kwargs.pop("existing", False):
        registration["context"]["existing_work_id"] = registration["detail"]["work"]["work_id"]
    else:
        registration["context"]["existing_work_id"] = None
    responses = [{"status":200,"body":registration["list"]}, {"status":200,"body":registration["context"]}]
    result = subprocess.run([shared.NODE, "-e", HARNESS, str(shared.ROOT/"dashboard/static/console.js"),
        str(shared.ROOT/"dashboard/static/investigation-work.js")], input=json.dumps({"snapshot":data,
        "action":"contextual","responses":responses, **kwargs}), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode==0, result.stderr
    output=json.loads(result.stdout); assert not output.get("rejected"),output
    return output,data


def test_selected_candidate_context_prepares_single_observation_form_without_posts():
    result,data=run(); form=result["work"]["createForm"]; candidate=data["current_correlation"]["candidates"][0]
    assert candidate["candidate_id"] in form["reason"] and "SYNTHETIC" in form["reason"]
    assert "로컬 접수 메모" in form["reason"] and "같은 공격·침해·원천 실측 승인을 뜻하지" in form["reason"]
    assert all(identity in form["next_action"] for identity in candidate["member_observation_ids"])
    assert "다른 관측은 자동 접수하지" in form["next_action"] and len(form["next_action"])<=1000
    assert result["work"]["subject"]["subject_id"]==candidate["member_observation_ids"][0]
    assert all(r["method"]=="GET" and r["body"] is None for r in result["requests"])
    assert result["acceptedIds"]==result["acceptedBefore"]


@pytest.mark.parametrize("flag", ["badCandidate","badMember","dirty"])
def test_invalid_selection_or_unsaved_questions_never_start_context_fetch(flag):
    result,_=run(**{flag:True})
    assert result["requests"]==[] and result["work"]["context"] is None
    if flag=="dirty": assert result["work"]["questionsDirty"] is True


def test_expiry_while_context_get_is_pending_does_not_seed_old_candidate_notes():
    result,_=run(expireDuring=True)
    form=result["work"].get("createForm") or {}
    assert not form.get("reason") and not form.get("next_action")
    assert result["work"]["writable"] is False
    assert all(r["method"]=="GET" for r in result["requests"])


def test_existing_work_is_never_rewritten_with_a_new_candidate_note():
    result,_=run(existing=True)
    assert not result["work"]["createForm"]["reason"] and not result["work"]["createForm"]["next_action"]
    assert all(r["method"]=="GET" for r in result["requests"])


def test_prepared_note_survives_existing_api_save_and_report_as_local_context_only(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from analyzer.investigation import _md
    from dashboard.investigation_work import WorkStore
    from dashboard.investigation_work_api import WorkConsole

    result,data=run(); source=result["work"]["context"]["source"]; form=result["work"]["createForm"]
    console=WorkConsole(case_source=lambda _id: None, asset_source=lambda *_args: None,
        case_report=lambda _id: "", asset_report=lambda *_args: "", observation_source=lambda _id: source)
    console.configure(WorkStore(tmp_path/"work.json"))
    app=FastAPI(); app.include_router(console.router)
    headers={"Origin":"http://127.0.0.1:8878","X-Aegis-Review":"local"}
    payload={"subject_type":"observation","subject_id":source["subject_id"],"origin":"unverified",
             "actor":"SYNTHETIC local analyst","reason":form["reason"],"next_action":form["next_action"]}
    with TestClient(app,base_url="http://127.0.0.1:8878",client=("127.0.0.1",12345)) as client:
        response=client.post("/api/console/investigation-work",json=payload,headers=headers)
        assert response.status_code==200, response.text
        stored=response.json()["work"]
        assert stored["context"]==source and stored["actions_created"]==0 and stored["approval_requests"]==[]
        assert stored["reason"]==form["reason"] and stored["next_action"]==form["next_action"]
        assert len(client.get("/api/console/investigation-work").json()["works"])==1
        report=client.get("/api/console/investigation-work/"+stored["work_id"]+"/report").json()["report_markdown"]
        assert _md(data["current_correlation"]["candidates"][0]["candidate_id"]) in report
        assert _md("다른 관측은 자동 접수하지 않았습니다") in report
