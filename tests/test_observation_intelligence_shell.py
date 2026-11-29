"""Synthetic observation UI contracts; no native Indexer/model/guest activity."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
RECEIVED = runpy.run_path(str(ROOT / "tests/test_received_observations_shell.py"))
CHECKLIST = runpy.run_path(str(ROOT / "tests/test_investigation_checklist_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,loadWorkObservationIntelligence,requestWorkObservationBriefing,resetWorkObservation};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work;a.state.view='work';a.state.scope='current';
 w.detail=input.detail;w.selected=input.detail.work.work_id;w.revision=input.detail.work.revision;
 w.writable=input.detail.writable;w.editForm=a.newWorkForm(input.detail.work);
 if(input.action!=='initial')await a.loadWorkObservationIntelligence();
 if(['read','generate','review','conflict','report','late-ai','dirty-generate'].includes(input.action))await a.requestWorkObservationBriefing('read');
 if(input.action==='dirty-generate'){w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED ANSWER'};await a.requestWorkObservationBriefing('generate');}
 if(input.action==='generate'){const pending=a.requestWorkObservationBriefing('generate');await a.requestWorkObservationBriefing('generate');await pending;}
 if(input.action==='review'||input.action==='conflict'){
  Object.assign(w.observationIntel.ai.form,input.form);await a.requestWorkObservationBriefing('review');
 }
 if(input.action==='late-ai'){
  const pending=a.requestWorkObservationBriefing('generate');a.resetWorkObservation();w.selected='22222222-2222-4222-8222-222222222222';
  resolveDeferred();await pending;
 }
 if(input.action==='report')await a.downloadInvestigationWorkReport();
 if(input.action==='late-intel'){
  const pending=a.loadWorkObservationIntelligence();a.resetWorkObservation();resolveDeferred();await pending;
 }
 a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({view:w.observationIntel,work:w.detail,root:element('investigation-work-root'),
  panel:element('work-observation-intelligence'),requests,downloads,pending:[...w.observationMutations],questionResponses:w.questionResponses,questionsDirty:w.questionsDirty}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def sample():
    record = RECEIVED["registration"](RECEIVED["received"]())
    row = record["detail"]["work"]
    # Receipt freshness is deliberately unavailable. Preserved work remains usable.
    row["source_binding_status"] = "UNAVAILABLE"
    row["priority"]["level"] = "SOURCE_REVIEW"
    native = row["context"]["native_facts"]["observation"]
    observation = {key: native[key] for key in (
        "index", "document_id", "manager_alert_id", "timestamp", "manager_timestamp", "agent_id", "agent_name",
        "rule_id", "native_level", "signature", "src_ip", "dst_ip", "protocol")}
    observation.update(subject_id=row["context"]["subject_id"], received_at_utc="2026-11-28T12:00:00Z",
                       sid=str(native["sid"]), rev=str(native["rev"]), src_port=4321, dst_port=80,
                       signature_withheld=False, source_review="NOT_VERIFIED", counts_as_accepted_alert=False,
                       incident_verdict="UNRESOLVED", reference_ids=["O1"])
    references = [{"id": identity, "kind": kind, "label": label, "sha256": digest * 64,
                   "hash_scope": "SYNTHETIC_TEST_ONLY", "text": "Synthetic reference, not live evidence"}
                  for identity, kind, label, digest in (
                      ("O1", "SELECTED_OBSERVATION", "접수 관측", "c"),
                      ("A1", "REGISTERED_ASSET_CONTEXT", "등록 자산 후보", "a"),
                      ("R1", "RELATED_HISTORICAL_CASE", "보존 관련 사례", "b"),
                      ("K1", "EXTERNAL_KEV_REFERENCE", "KEV 공개 참고", "d"))]
    intelligence = {"schema_version": 1, "scope": "OBSERVATION_INVESTIGATION_INTELLIGENCE_ONLY",
                    "status": "AVAILABLE", "generated_at_utc": "2026-11-28T12:10:00Z", "work_id": row["work_id"],
                    "observation_id": row["context"]["subject_id"],
                    "work_revision": row["revision"], "observation_context_sha256": row["context"]["source_context_sha256"],
                    "observation": observation, "assets": [{"asset_id": "test-victim", "label": "<svg onload=TEST_ONLY>",
                        "origin": "HISTORICAL_MEASURED", "source_context_sha256": "a" * 64,
                        "match_basis": "REGISTERED_SOC_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY_PROOF",
                        "matched_addresses": [{"address": "192.0.2.2", "observation_field": "dst_ip"}],
                        "reference_ids": ["A1"], "status": "REGISTERED_CONTEXT_ONLY", "vulnerability_findings": [{
                            "finding_id": "TEST-FINDING", "vulnerability_id": "CVE-2014-0160", "severity": "HIGH",
                            "vulnerability_verdict": "UNKNOWN", "manual_verdict": None, "origin": "HISTORICAL_MEASURED", "reference_ids": ["A1"]}],
                        "cves": ["CVE-2014-0160"], "kev": {"status": "AVAILABLE", "rows": [{"cve_id": "CVE-2014-0160", "catalog_membership": "IN_CATALOG"}], "reference_ids": ["K1"]}}],
                    "related_cases": [{"case_id": "test-history", "title": "Synthetic historical reference", "observed_at": "2026-11-26T00:00:00Z",
                        "origin": "HISTORICAL_MEASURED", "verdict": "UNRESOLVED", "classification_verdict": None, "evidence_id": None,
                        "asset_ids": ["test-victim"], "reference_ids": ["R1"], "scope": "HISTORICAL_REFERENCE_NOT_CURRENT_ATTRIBUTION"}],
                    "source_status": [{"source": "OBSERVATION", "asset_id": None, "status": "AVAILABLE", "reason": "RETAINED_CONTEXT"}],
                    "unknowns": [{"id": "identity", "text": "현재 자산 신원 미확인", "reference_ids": ["O1", "A1"]}],
                    "next_questions": [{"id": "source", "text": "관측 원천은 무엇인가요?", "reference_ids": ["O1"]}],
                    "references": references, "context_sha256": "e" * 64, "model_calls": 0, "actions_created": 0,
                    "approval_requests": [], "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    return record, intelligence


def briefing(record, intelligence, *, draft=True, review=False):
    row = record["detail"]["work"]
    envelope = {"status": "draft" if draft else "ready", "case_id": row["context"]["subject_id"],
                "work_id": row["work_id"], "work_revision": row["revision"], "source_context_sha256": row["context"]["source_context_sha256"],
                "intelligence_context_sha256": intelligence["context_sha256"], "generation_available": True, "review_writable": True,
                "error": None, "briefing_draft": None}
    if not draft:
        return envelope
    envelope["briefing_draft"] = {"kind": "AI_OBSERVATION_INVESTIGATION_BRIEFING", "case_id": envelope["case_id"],
        "work_id": row["work_id"], "source_context_sha256": envelope["source_context_sha256"],
        "intelligence_context_sha256": intelligence["context_sha256"], "status": "DRAFT_NOT_REVIEWED", "source_origin": "NOT_VERIFIED",
        "model_executed": True, "generated_at_utc": "2026-11-28T12:11:00Z", "input_sha256": "f" * 64, "draft_sha256": "1" * 64,
        "runtime_identity": {"proof_sha256": "2" * 64}, "model_info": {"model_name": "qwen2.5:7b-instruct-q4_K_M"},
        "briefing": {"summary": "이 내용은 테스트 전용인 미검토 관측 조사 초안입니다.", "summary_refs": ["O1"],
                     "questions": [{"question": "관측 원천은 무엇인가요?", "reason": "원천은 미검토 상태이기 때문입니다.", "evidence_refs": ["O1"]},
                                   {"question": "현재 자산 신원을 확인했나요?", "reason": "등록 주소는 현재 신원 증명이 아니기 때문입니다.", "evidence_refs": ["O1", "A1"]}],
                     "unknowns": ["현재 침해 여부는 미확인입니다."]},
        "references": deepcopy(intelligence["references"]), "review": None, "review_status": "NOT_REVIEWED", "review_writable": True,
        "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED"}
    if review:
        envelope["briefing_draft"].update(review_status="ACCEPTED", review={
            "review_id": "33333333-3333-4333-8333-333333333333", "case_id": envelope["case_id"], "draft_sha256": "1" * 64,
            "input_sha256": "f" * 64, "runtime_proof_sha256": "2" * 64, "decision": "ACCEPT", "recorded_at_utc": "2026-11-28T12:12:00Z",
            "reviewer": "Synthetic analyst", "reason": "근거 경계를 검토했습니다.", "corrected_summary": "수정 의견을 별도로 보존합니다.",
            "principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_DRAFT_REVIEW_ONLY", "case_verdict_changed": False,
            "actions_created": 0, "knowledge_promoted": False})
    return envelope


def run(action="initial", *, record=None, responses=None, **extra):
    record = record or sample()[0]
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"), str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps({"action": action, "detail": record["detail"], "responses": responses or [], **extra}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def ok(value, **extra):
    return {"status": 200, "body": value, **extra}


def test_observation_intelligence_is_explicit_and_preserved_work_does_not_need_live_receipt():
    record, intel = sample()
    initial = run(record=record)
    assert initial["requests"] == [] and "관측 인텔리전스 열기" in text(initial["panel"])
    result = run("intelligence", record=record, responses=[ok(intel)])
    assert len(result["requests"]) == 1 and result["requests"][0]["url"].endswith("/intelligence")
    content = text(result["panel"])
    for expected in ("보존된 업무 맥락", "현재 자산 신원·현재 버전·현재 영향의 증명이 아닙니다", "KEV 사본에 등재", "현재 사건 귀속 아님", "<svg onload=TEST_ONLY>"):
        assert expected in content
    assert result["work"] == record["detail"]


def test_native_context_mismatch_or_unavailable_intel_only_blocks_that_area():
    record, intel = sample(); intel["observation_context_sha256"] = "9" * 64
    result = run("intelligence", record=record, responses=[ok(intel)])
    assert result["view"]["data"] is None and result["view"]["error"]
    assert result["work"] == record["detail"]
    unavailable = run("intelligence", record=record, responses=[{"status": 503, "body": {"detail": "PRIVATE_EXCEPTION"}}])
    assert unavailable["view"]["data"] is None and "PRIVATE_EXCEPTION" not in text(unavailable["panel"])


def test_read_and_generate_use_fixed_work_paths_and_only_explicit_generate_posts_empty_body():
    record, intel = sample()
    result = run("generate", record=record, responses=[ok(intel), ok(briefing(record, intel, draft=False)), ok(briefing(record, intel))])
    assert [row["method"] for row in result["requests"]] == ["GET", "GET", "POST"]
    post = result["requests"][-1]
    assert post["url"].endswith("/ai-briefing") and json.loads(post["body"]) == {} and post["headers"]["X-Aegis-Review"] == "local"
    assert result["pending"] == [] and result["view"]["ai"]["data"]["draft"]["source_origin"] == "NOT_VERIFIED"
    assert "O1은 원천 미검토 관측" in text(result["panel"])


@pytest.mark.parametrize("mutation", ["promoted_origin", "wrong_context", "wrong_reference", "reference_text", "missing_observation"])
def test_ai_cannot_relabel_origin_or_cite_a_different_context(mutation):
    record, intel = sample(); envelope = briefing(record, intel)
    if mutation == "promoted_origin":
        envelope["briefing_draft"]["source_origin"] = "HISTORICAL_MEASURED"
    elif mutation == "wrong_context":
        envelope["intelligence_context_sha256"] = "9" * 64
    elif mutation == "wrong_reference":
        envelope["briefing_draft"]["references"][1]["sha256"] = "9" * 64
    elif mutation == "reference_text":
        envelope["briefing_draft"]["references"][1]["text"] = "DIFFERENT CONTEXT UNDER THE SAME HASH"
    else:
        envelope["briefing_draft"]["briefing"]["summary_refs"] = ["A1"]
    result = run("read", record=record, responses=[ok(intel), ok(envelope)])
    assert result["view"]["ai"]["data"] is None and result["view"]["ai"]["error"]
    assert result["work"] == record["detail"]


def test_document_knowledge_is_separate_from_observation_and_bound_by_its_document_hash():
    record, intel = sample(); envelope = briefing(record, intel)
    envelope["briefing_draft"]["references"].append({"id": "D1", "kind": "REVIEWED_KNOWLEDGE", "label": "검토된 과거 참고 지식",
        "sha256": "7" * 64, "hash_scope": "REVIEWED_DOCUMENT_BYTES", "text": "이것은 현재 관측과 구분하는 과거 조사 한계 문단입니다.",
        "source_case_id": "test-history", "chunk_id": "test-doc-sec1", "access_scope": "SYNTHETIC_TEST_ONLY"})
    envelope["briefing_draft"]["briefing"]["questions"][0]["evidence_refs"] = ["O1", "D1"]
    result = run("read", record=record, responses=[ok(intel), ok(envelope)])
    assert result["view"]["ai"]["data"]["draft"]["source_origin"] == "NOT_VERIFIED"
    assert "검토된 과거 참고 지식 · 원 사례 test-history" in text(result["panel"])
    assert len(result["view"]["data"]["references"]) == 4


def test_review_records_self_reported_opinion_without_source_or_action_fields():
    record, intel = sample()
    result = run("review", record=record, responses=[ok(intel), ok(briefing(record, intel)), ok(briefing(record, intel, review=True))],
                 form={"decision": "ACCEPT", "reviewer": "Synthetic analyst", "reason": "근거 경계를 검토했습니다.", "corrected_summary": "수정 의견을 별도로 보존합니다."})
    post = result["requests"][-1]
    assert post["url"].endswith("/ai-briefing/review")
    payload = json.loads(post["body"])
    assert set(payload) == {"draft_sha256", "decision", "reviewer", "reason", "corrected_summary", "previous_review_id"}
    assert payload["previous_review_id"] is None
    assert result["view"]["ai"]["data"]["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert result["work"] == record["detail"] and "원천 판정·운영 승인을 덮어쓰지 않습니다" in text(result["panel"])


def test_review_conflict_preserves_opinion_and_requires_explicit_reread():
    record, intel = sample()
    form = {"decision": "REJECT", "reviewer": "Synthetic analyst", "reason": "KEEP LOCAL OPINION", "corrected_summary": "KEEP CORRECTION"}
    result = run("conflict", record=record, responses=[ok(intel), ok(briefing(record, intel)), {"status": 409, "body": {"detail": "PRIVATE_EXCEPTION"}}], form=form)
    assert len(result["requests"]) == 3 and result["view"]["ai"]["form"] == form
    assert result["view"]["ai"]["data"] is None and "PRIVATE_EXCEPTION" not in text(result["panel"])


def test_generation_completion_cannot_replace_a_different_selected_work():
    record, intel = sample()
    result = run("late-ai", record=record, responses=[ok(intel), ok(briefing(record, intel, draft=False)), ok(briefing(record, intel), deferred=True)])
    assert result["view"] is None and result["pending"] == [] and len(result["requests"]) == 3
    assert result["work"] == record["detail"]


def test_unsaved_question_answers_block_draft_change_without_losing_input():
    record, intel = sample()
    result = run("dirty-generate", record=record, responses=[ok(intel), ok(briefing(record, intel, draft=False))])
    assert len(result["requests"]) == 2 and all(item["method"] == "GET" for item in result["requests"])
    assert result["questionsDirty"] is True and result["questionResponses"] == {"KEEP": "UNSAVED ANSWER"}
    assert "미저장 질문 답변을 유지했습니다" in text(result["panel"])


def test_late_intelligence_read_does_not_restore_cancelled_context():
    record, intel = sample()
    result = run("late-intel", record=record, responses=[ok(intel), ok(intel, deferred=True)])
    assert result["view"] is None and len(result["requests"]) == 2
    assert result["work"] == record["detail"]


def test_report_reuses_existing_work_report_endpoint_after_local_review():
    record, intel = sample()
    report = {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "work_id": record["detail"]["work"]["work_id"],
              "authority": record["detail"]["authority"], "report_markdown": "SYNTHETIC TEST ONLY WORK + OBSERVATION + AI APPENDIX",
              "report_sha256": "5" * 64, "base_report_sha256": None, "source_binding_status": "UNAVAILABLE"}
    result = run("report", record=record, responses=[ok(intel), ok(briefing(record, intel, review=True)), ok(report)])
    assert result["requests"][-1]["url"].endswith("/report") and all(row["method"] == "GET" for row in result["requests"])
    assert any(item.get("markdown") == report["report_markdown"] for item in result["downloads"])


def observation_questions():
    record, _ = sample()
    value = CHECKLIST["questions"]()
    row = record["detail"]["work"]
    value.update(work_id=row["work_id"], work_revision=row["revision"], source_context_sha256=row["context"]["source_context_sha256"],
                 source_binding_status=row["source_binding_status"], basis_scope="RETAINED_OBSERVATION_AI_REVIEW_ONLY")
    value["checklist"]["binding"].update(case_id=row["context"]["subject_id"], source_sha256=row["context"]["source_context_sha256"])
    value["checklist"]["items"][0]["evidence_refs"] = ["O1", "A1"]
    return record, value


def test_accepted_observation_questions_keep_retained_scope_and_do_not_claim_current_source():
    record, value = observation_questions()
    result = CHECKLIST["run"]("load", detail=record["detail"], responses=[ok(value)])
    assert result["work"]["questions"] == value
    assert result["work"]["detail"]["work"]["source_binding_status"] == "UNAVAILABLE"
    assert "현재 수신 원천의 연결·정상 상태나 실측 승인을 뜻하지 않습니다" in CHECKLIST["text"](result["root"])
    order = list(CHECKLIST["nodes"](result["root"]))
    intel_index = next(index for index, item in enumerate(order) if item.get("attributes", {}).get("id") == "work-observation-intelligence")
    questions_index = next(index for index, item in enumerate(order) if item.get("className") == "iw-section iw-questions")
    form_index = next(index for index, item in enumerate(order) if item.get("attributes", {}).get("id") == "investigation-work-edit-form")
    assert intel_index < questions_index < form_index


@pytest.mark.parametrize("mutation", ["missing_scope", "wrong_scope", "unreviewed", "wrong_source"])
def test_observation_question_scope_and_review_binding_are_required(mutation):
    record, value = observation_questions()
    if mutation == "missing_scope":
        del value["basis_scope"]
    elif mutation == "wrong_scope":
        value["basis_scope"] = "CURRENT_SOURCE_HEALTH"
    elif mutation == "unreviewed":
        value["checklist"]["binding"] = None
    else:
        value["checklist"]["binding"]["source_sha256"] = "9" * 64
    result = CHECKLIST["run"]("load", detail=record["detail"], responses=[ok(value)])
    assert result["work"]["questions"] is None and result["work"]["questionsError"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


def test_nonreviewed_observation_questions_remain_unavailable_and_measured_case_still_requires_current():
    record, value = observation_questions()
    value["checklist"].update(status="UNAVAILABLE", binding=None, basis_sha256=None, items=[], writable=False)
    unavailable = CHECKLIST["run"]("load", detail=record["detail"], responses=[ok(value)])
    assert unavailable["work"]["questions"]["checklist"]["writable"] is False
    case = CHECKLIST["detail"]()
    case["work"]["source_binding_status"] = "UNAVAILABLE"
    question = CHECKLIST["questions"]()
    question["source_binding_status"] = "UNAVAILABLE"
    rejected = CHECKLIST["run"]("load", detail=case, responses=[ok(question)])
    assert rejected["work"]["questions"] is None and rejected["work"]["questionsError"]
