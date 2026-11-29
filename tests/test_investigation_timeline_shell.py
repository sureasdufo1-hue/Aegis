"""Synthetic timeline UI boundaries; no native runtime, network, or model calls."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard.investigation_timeline import timeline_view

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,"
    "loadWorkTimeline,updateWorkTimeline,saveWorkTimeline,cancelWorkTimelineRead,validateWorkTimeline};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work,row=input.detail.work;
 a.state.view='work';w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=input.detail.writable;
 w.editForm={...a.newWorkForm(row),actor:'Local display name',reason:'Record comparison',...(input.form||{})};
 if(input.action==='late-read'){
  const pending=a.loadWorkTimeline();a.cancelWorkTimelineRead();w.selected=input.other;resolveDeferred();await pending;
 }else if(input.action!=='initial')await a.loadWorkTimeline();
 if(input.select)a.updateWorkTimeline('selection','',input.other,true);
 if(input.edit){
  a.updateWorkTimeline('assessment_reason',input.assessmentReason||'Only these preserved observations were compared.');
  a.updateWorkTimeline('verdict',input.verdict||'UNRESOLVED');
  a.updateWorkTimeline('evidence','',row.work_id,true);
 }
 if(input.note)a.updateWorkTimeline('note',input.note,input.other);
 if(input.action==='dirty-read')await a.loadWorkTimeline();
 if(input.action==='dirty-switch')await a.loadInvestigationWorkDetail(input.other);
 if(input.action==='dirty-work-save')await a.saveInvestigationWork('edit');
 if(input.action==='changed-revision'){w.detail={...w.detail,work:{...row,revision:row.revision+1}};a.updateWorkTimeline('verdict','BENIGN');}
 if(input.action==='questions-dirty'){w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED'};}
 if(input.action==='click-save'){
  const rendered=element('iw-timeline-save');
  const target={dataset:{workAction:rendered.attributes['data-work-action']},
   closest(selector){return selector.includes('data-work-action')?this:null;}};
  listeners.click({target});listeners.click({target});
  for(let tick=0;tick<64&&w.saving;tick++)await Promise.resolve();
 }
 if(['save','conflict','closed','questions-dirty','changed-revision'].includes(input.action)){
  const pending=a.saveWorkTimeline();await a.saveWorkTimeline();await pending;
 }
 if(input.action==='late-save'){
  const pending=a.saveWorkTimeline();a.cancelWorkTimelineRead();w.selected=input.other;resolveDeferred();await pending;
 }
 a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({timeline:w.timeline,detail:w.detail,form:w.editForm,selected:w.selected,
  questionsDirty:w.questionsDirty,questionResponses:w.questionResponses,notice:w.notice,error:w.error,
  requests,root:element('investigation-work-root'),pending:[...w.mutations]}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''
WIRED_HARNESS = HARNESS.replace(
    "vm.runInContext(source.split(marker)[0]+`",
    "const listeners={};context.document.addEventListener=(name,listener)=>{listeners[name]=listener;};\n"
    "vm.runInContext(source.split(marker)[0]+source.slice(source.indexOf(marker),"
    "source.indexOf('    document.addEventListener(\"input\", event => {'))+`"
)


def run(value):
    harness = WIRED_HARNESS if value.get("action") == "click-save" else HARNESS
    result = subprocess.run([NODE, "-e", harness, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps(value), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def sample():
    """Actual DTO builder, entirely synthetic registered-work inputs."""
    data = BASE["sample"].__wrapped__()
    anchor = data["detail"]["work"]
    anchor["entry_sha256"] = "1" * 64
    other = deepcopy(anchor)
    other["work_id"] = "22222222-2222-4222-8222-222222222222"
    other["entry_sha256"] = "2" * 64
    other["context"]["subject_id"] = "earlier-fixture"
    other["context"]["title"] = "Earlier <script>literal fixture</script>"
    other["context"]["observed_at"] = "2026-11-26T01:00:00Z"
    other["context"]["source_context_sha256"] = "b" * 64
    envelope = timeline_view(anchor, [anchor, other], {anchor["work_id"]: "CURRENT"})
    envelope["authority"] = deepcopy(data["detail"]["authority"])
    data.update(timeline=envelope, other=other["work_id"])
    return data


def request(data, action="read", **values):
    return {"detail": data["detail"], "other": data["other"], "action": action,
            "responses": [{"status": 200, "body": data["timeline"]}], **values}


def test_initial_panel_does_not_query_or_generate_and_get_is_explicit():
    data = sample()
    initial = run(request(data, "initial"))
    assert initial["requests"] == []
    assert "조사 타임라인 열기" in text(initial["root"])
    result = run(request(data))
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/timeline")
    assert "LOCAL_SELF_REPORTED" not in text(initial["root"]) or "자체 기재" in text(initial["root"])
    assert "기존 AI 초안이 이 타임라인을 읽었다는 뜻은 아닙니다" in text(result["root"])
    assert "원천 발생 시각" in text(result["root"])
    assert "<script>literal fixture</script>" in text(result["root"])


def test_explicit_save_sends_ids_revisions_reasons_only_preserving_other_form_input():
    data = sample()
    saved = deepcopy(data["detail"])
    saved["work"]["revision"] = 2
    saved["history"].append({**deepcopy(saved["history"][0]), "revision": 2})
    empty_list = BASE["sample"].__wrapped__()["list"]
    value = request(data, "save", edit=True, select=True, note="Compare this preserved record.",
                    form={"next_action": "KEEP NEXT ACTION", "closure_summary": "KEEP SUMMARY", "manual_criticality": "IMPORTANT", "context_reason": "KEEP CONTEXT"})
    value["responses"] += [{"status": 200, "body": saved}, {"status": 200, "body": empty_list}]
    result = run(value)
    posts = [row for row in result["requests"] if row["method"] == "POST"]
    assert len(posts) == 1 and posts[0]["headers"]["X-Aegis-Review"] == "local"
    body = json.loads(posts[0]["body"])
    assert set(body) == {"expected_revision", "actor", "reason", "selected", "analyst_assessment"}
    assert body["selected"] == [{"work_id": data["other"], "expected_revision": 1, "note": "Compare this preserved record."}]
    assert body["analyst_assessment"]["evidence_work_ids"] == [data["detail"]["work"]["work_id"]]
    assert body["analyst_assessment"]["verdict"] == "UNRESOLVED"
    assert not {"source", "metadata", "native_facts", "context", "entry_sha256"}.intersection(body)
    assert result["form"]["next_action"] == "KEEP NEXT ACTION" and result["form"]["closure_summary"] == "KEEP SUMMARY"
    assert result["form"]["context_reason"] == "KEEP CONTEXT"
    assert result["timeline"] is None and result["detail"]["work"]["revision"] == 2
    assert "기존 AI 초안은 이번 비교를 읽지 않았습니다" in result["notice"]
    assert result["pending"] == []


def test_real_delegated_click_path_saves_once_with_explicit_button_action():
    data = sample()
    saved = deepcopy(data["detail"])
    saved["work"]["revision"] = 2
    saved["history"].append({**deepcopy(saved["history"][0]), "revision": 2})
    value = request(data, "click-save", edit=True, select=True, form={"next_action": "KEEP FORM"})
    value["responses"] += [{"status": 200, "body": saved},
                           {"status": 200, "body": BASE["sample"].__wrapped__()["list"]}]
    result = run(value)
    posts = [row for row in result["requests"] if row["method"] == "POST"]
    assert len(posts) == 1 and posts[0]["url"].endswith("/timeline")
    assert result["detail"]["work"]["revision"] == 2 and result["form"]["next_action"] == "KEEP FORM"
    assert result["timeline"] is None and result["pending"] == []
    source = (ROOT / "dashboard/static/console.js").read_text(encoding="utf-8")
    assert 'if (event.target?.id === "investigation-work-timeline-form")' in source


def test_conflict_keeps_comparison_and_form_and_does_not_repeat_post():
    data = sample()
    value = request(data, "conflict", edit=True, select=True, form={"next_action": "KEEP"})
    value["responses"].append({"status": 409, "body": {"error": "revision changed"}})
    result = run(value)
    assert len([row for row in result["requests"] if row["method"] == "POST"]) == 1
    assert result["timeline"]["dirty"] is True and result["timeline"]["needsRefresh"] is True
    assert result["form"]["next_action"] == "KEEP" and data["other"] in result["timeline"]["form"]["selected"]


@pytest.mark.parametrize("action", ["dirty-read", "dirty-switch", "dirty-work-save"])
def test_unsaved_comparison_is_not_discarded_by_other_reads_or_work_save(action):
    data = sample()
    result = run(request(data, action, edit=True, select=True))
    assert len(result["requests"]) == 1
    assert result["selected"] == data["detail"]["work"]["work_id"]
    assert result["timeline"]["dirty"] is True
    assert result["timeline"]["form"]["assessment_reason"]


def test_closed_and_unsaved_question_boundaries_preserve_inputs_without_post():
    data = sample()
    result = run(request(data, "questions-dirty", edit=True, select=True))
    assert len(result["requests"]) == 1 and result["questionResponses"] == {"KEEP": "UNSAVED"}
    assert result["timeline"]["dirty"] is True
    data["detail"]["work"]["status"] = "CLOSED"
    data["timeline"]["timeline"]["writable"] = False
    result = run(request(data, "closed", edit=True))
    assert len(result["requests"]) == 1 and "읽기 전용" in text(result["root"])


@pytest.mark.parametrize("bad", ["foreign-anchor", "payload", "username", "authority", "foreign-assessment-ref"])
def test_foreign_binding_raw_fields_and_authority_are_rejected(bad):
    data = sample()
    if bad == "foreign-anchor":
        data["timeline"]["anchor"]["source_context_sha256"] = "f" * 64
    elif bad in {"payload", "username"}:
        data["timeline"]["anchor"]["metadata"][bad] = "SHOULD NEVER RENDER"
    elif bad == "authority":
        data["timeline"]["authority"]["actions_created"] = 1
    else:
        data["timeline"]["timeline"].update(status="AVAILABLE", selection_sha256="d" * 64,
            analyst_assessment={"verdict": "BENIGN", "reason": "Not bound.", "evidence_work_ids": [data["other"]],
                                "principal_trust": "LOCAL_SELF_REPORTED", "scope": "LOCAL_TIMELINE_ASSESSMENT_ONLY"})
    result = run(request(data))
    assert result["timeline"]["data"] is None
    assert "SHOULD NEVER RENDER" not in text(result["root"])
    assert all(row["method"] == "GET" for row in result["requests"])


def test_source_ttl_change_does_not_fabricate_current_proof_or_block_retained_comparison():
    data = sample()
    data["timeline"]["source_binding_status"] = "UNAVAILABLE"
    data["timeline"]["anchor"]["source_binding_status"] = "UNAVAILABLE"
    result = run(request(data))
    assert result["timeline"]["data"] is not None
    assert "현재 원천 미확인" in text(result["root"])


def test_explicit_marker_does_not_promote_source_origin_or_default_missing_marker_to_false():
    data = sample()
    data["timeline"]["anchor"]["metadata"].update(synthetic_marker_present=True, unknown_marker_present=None)
    result = run(request(data))
    assert result["timeline"]["data"]["anchor"]["source_origin"] == "HISTORICAL_MEASURED"
    assert "원천 합성 표식" in text(result["root"]) and "원천 미확인 표식" in text(result["root"])
    assert result["timeline"]["data"]["anchor"]["metadata"]["unknown_marker_present"] is None


def test_candidate_distinguishes_provided_sid_agent_and_endpoints_without_defaults():
    data = sample()
    data["timeline"]["candidates"][0]["metadata"] = {"sid": "9020010", "rev": "3", "agent_id": "001",
        "src_ip": "10.77.20.20", "src_port": 42000, "dst_ip": "10.77.30.20", "dst_port": 80}
    result = run(request(data))
    content = text(result["root"])
    assert "SID 9020010 / rev 3" in content and "Agent 001" in content
    assert "10.77.20.20:42000 → 10.77.30.20:80" in content


def test_anchor_only_comparison_needs_no_other_work_and_never_selects_itself():
    data = sample()
    data["timeline"]["candidates"] = []
    value = request(data, "conflict", edit=True)
    value["responses"].append({"status": 409, "body": {"error": "fixture conflict"}})
    result = run(value)
    body = json.loads(next(row for row in result["requests"] if row["method"] == "POST")["body"])
    assert body["selected"] == []
    assert body["analyst_assessment"]["evidence_work_ids"] == [data["detail"]["work"]["work_id"]]
    assert "비교할 다른 등록 업무가 없습니다" in text(result["root"])


def test_late_read_cannot_replace_newly_selected_work():
    data = sample()
    value = request(data, "late-read")
    value["responses"][0]["deferred"] = True
    result = run(value)
    assert result["selected"] == data["other"]
    assert result["timeline"]["data"] is None


def test_late_write_cannot_replace_a_different_selection_or_its_form():
    data = sample()
    saved = deepcopy(data["detail"])
    saved["work"]["revision"] = 2
    saved["history"].append({**deepcopy(saved["history"][0]), "revision": 2})
    value = request(data, "late-save", edit=True, select=True, form={"next_action": "KEEP ORIGINAL FORM"})
    value["responses"].append({"status": 200, "body": saved, "deferred": True})
    result = run(value)
    assert result["selected"] == data["other"] and result["form"]["next_action"] == "KEEP ORIGINAL FORM"
    assert result["detail"]["work"]["revision"] == 1


def test_changed_work_revision_keeps_old_draft_read_only_without_post():
    data = sample()
    result = run(request(data, "changed-revision", edit=True, select=True))
    assert len(result["requests"]) == 1 and result["timeline"]["form"]["verdict"] == "UNRESOLVED"
    assert result["timeline"]["dirty"] is True and "자동 이월하지 않습니다" in text(result["root"])
