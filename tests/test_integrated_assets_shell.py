"""Constructed DOM and transport contracts; no browser, producer or model acceptance."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for DOM contract checks")

HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Console initialization boundary changed');
const elements=new Map(),requests=[];
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';}
 setAttribute(k,v){this.attributes[k]=v;if(k==='id')elements.set(v,this);}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 focus(){this.focused=true;}
}
const getElement=id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);};
const response=row=>({ok:row.status>=200&&row.status<300,status:row.status,
 headers:{get:()=>null},text:async()=>JSON.stringify(row.body)});
const queue=[...(input.responses||[])];let resolveDeferred;
const context={Intl,Date,AbortController,performance:{now:()=>0},
 setTimeout:()=>1,clearTimeout:()=>{},
 fetch:(url,options)=>{
  requests.push({url,method:options.method,headers:options.headers,body:options.body||null});
  const row=queue.shift();if(!row)throw new Error('Unexpected fixture request');
  if(row.deferred)return new Promise(resolve=>{resolveDeferred=()=>resolve(response(row));});
  return Promise.resolve(response(row));
 },document:{createElement:tag=>new Node(tag),getElementById:getElement}};
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={state,newBriefingView,validateIntegratedAssets,validateIntegratedAsset,
  validateAssetBriefingEnvelope,renderIntegratedAssets,renderIntegratedAssetDetail,
  mutateIntegratedAssetBriefing,loadIntegratedAssetBriefing,loadIntegratedAssetReport,
  cancelIntegratedAssetRequests};
})();`,context);
(async()=>{
 try{
  const a=context.contract,assets=a.state.assets;
  a.state.view='assets';assets.origin=input.filter||'measured';
  a.state.snapshot=input.snapshot||{cases:[]};
  assets.overview=a.validateIntegratedAssets(input.overview,assets.origin);
  assets.selected=input.detail.asset.id;
  assets.detail=a.validateIntegratedAsset(input.detail,assets.selected,assets.origin);
  assets.report=assets.detail.report_markdown;
  assets.briefing=a.newBriefingView(assets.selected);
  if(input.envelope)assets.briefing.data=a.validateAssetBriefingEnvelope(input.envelope,assets.detail,assets.origin);
  if(input.form)Object.assign(assets.briefing.form,input.form);
  if(input.action==='load-briefing')await a.loadIntegratedAssetBriefing();
  if(input.action==='generate-twice'){
   const first=a.mutateIntegratedAssetBriefing();await a.mutateIntegratedAssetBriefing();await first;
  }
  if(input.action==='late-generation'){
   const first=a.mutateIntegratedAssetBriefing();a.cancelIntegratedAssetRequests();
   assets.origin='synthetic';assets.selected='other-fixture-asset';assets.detail=null;assets.briefing=null;
   assets.report=null;resolveDeferred();await first;
  }
  if(input.action==='review')await a.mutateIntegratedAssetBriefing(true);
  if(input.action==='report')await a.loadIntegratedAssetReport();
  if(input.action==='reset'){
   let aborted=0;for(const name of ['controller','detailController','briefingController','reportController'])
    assets[name]={abort:()=>{aborted++;}};
   const epoch=assets.briefingEpoch;a.cancelIntegratedAssetRequests();
   process.stdout.write(JSON.stringify({aborted,epochAdvanced:assets.briefingEpoch===epoch+1}));return;
  }
  a.renderIntegratedAssets();
  process.stdout.write(JSON.stringify({list:elements.get('integrated-asset-list'),
   detail:elements.get('integrated-asset-detail'),briefing:assets.briefing,
   report:assets.report,reportError:assets.reportError,requests,pending:[...assets.mutations]}));
 }catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}
})();
'''


def run(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(value),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(root):
    if not isinstance(root, dict):
        return
    yield root
    for child in root.get("children", []):
        yield from nodes(child)


def content(root):
    return " ".join(item.get("textContent", "") for item in nodes(root))


@pytest.fixture
def sample():
    # Origin values below exercise schema binding only, never attest these fixtures as measurements.
    origin = "HISTORICAL_MEASURED"
    asset_id, case_id = "fixture-asset", "web-sql-20261125"
    source_status = [{"producer": producer, "source_asset_id": "fixture-" + producer,
                      "status": "AVAILABLE", "origin": origin, "reason": "PINNED_SOURCE_READ"}
                     for producer in ("soc", "assessment", "patch")]
    refs = [{"id": "fixture-ref-" + producer, "producer": producer,
             "kind": "NATIVE_FIXTURE_RESULT", "sha256": str(index + 1) * 64,
             "text": "SYNTHETIC DOM fixture for " + producer, "origin": origin}
            for index, producer in enumerate(("soc", "assessment", "patch"))]
    counts = {"soc_cases": 1, "vulnerability_findings": 1, "response_cases": 1,
              "product_assessments": 1, "references": 3}
    passive = {"schema_version": 1, "scope": "REGISTERED_LOCAL_READ_ONLY_ASSETS",
               "origin_filter": "measured", "origin": origin, "source_status": source_status,
               "actions_created": 0, "approval_requests": [], "model_executed": False}
    asset = {"id": asset_id, "label": "SYNTHETIC UI fixture asset", "kind": "FIXTURE",
             "registration_basis": "SYNTHETIC explicit binding; no address inference"}
    detail = {**deepcopy(passive), "asset": asset, "counts": counts,
              "bindings": [{"producer": "soc", "source_asset_id": "fixture-soc",
                            "mapping_basis": "SYNTHETIC explicit fixture binding",
                            "evidence_sha256": "4" * 64, "origin": origin}],
              "soc_cases": [{"case_id": case_id, "title": "SYNTHETIC retained case",
                             "incident_verdict": "BENIGN", "classification_verdict": "NOT VERIFIED",
                             "observed_at": "2026-11-25T01:00:00Z", "origin": origin,
                             "reference_ids": [refs[0]["id"]]}],
              "vulnerability_findings": [{"finding_id": "fixture-finding", "producer": "assessment",
                  "source_asset_id": "fixture-assessment", "vulnerability_id": "CVE-2099-0001",
                  "location": "fixture-service", "severity": "HIGH", "vulnerability_verdict": "needs_confirmation",
                  "manual_verdict": "NOT VERIFIED", "reason": "SYNTHETIC finding requires source review",
                  "rule_version": "fixture-r1", "origin": origin, "reference_ids": [refs[1]["id"]]}],
              "response_cases": [{"case_id": "fixture-response", "source_asset_id": "fixture-patch",
                  "vulnerability_ids": ["CVE-2099-0001"], "package": "fixture-package",
                  "installed_version": "fixture-v1", "recorded_active_product_sha256": "6" * 64,
                  "matched_versions": [{"package": "fixture-package", "version": "fixture-v0"}], "response_phase": "sandbox_hold",
                  "vulnerability_verdict": "undetermined", "approval_status": "RECORDED_NOT_VALIDATED",
                  "origin": origin, "reference_ids": [refs[2]["id"]]}],
              "product_assessments": [{"vulnerability_id": "CVE-2099-0001", "product_sha256": "5" * 64,
                  "vulnerability_verdict": "fixed", "origin": origin, "reference_ids": [refs[2]["id"]]}],
              "references": refs, "context_sha256": "a" * 64,
              "report_markdown": "# SYNTHETIC same-asset source report\n"}
    overview = {**deepcopy(passive), "counts": {"assets": 1, **counts},
                "assets": [{**{key: asset[key] for key in ("id", "label", "kind")},
                            "origin": origin, "counts": counts, "source_status": source_status}]}
    briefing_refs = [{**refs[0], "id": "A1", "label": refs[0]["id"],
                      "source_reference_id": refs[0]["id"],
                      "hash_scope": "REGISTERED_SOURCE_RESULT_BYTES_OR_SAFE_PROJECTION"}]
    draft = {"kind": "AI_ASSET_INVESTIGATION_BRIEFING", "case_id": asset_id, "asset_id": asset_id,
             "context_sha256": "a" * 64, "status": "DRAFT_NOT_REVIEWED", "source_origin": origin,
             "model_executed": True, "input_sha256": "b" * 64, "draft_sha256": "c" * 64,
             "runtime_identity": {"proof_sha256": "d" * 64},
             "model_info": {"model_name": "qwen2.5:7b-instruct-q4_K_M"},
             "references": briefing_refs, "review": None, "review_status": "NOT_REVIEWED",
             "review_writable": True, "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED",
             "briefing": {"summary": "합성 화면 시험에서 원천 기록과 후속 조사 질문을 구분해 확인합니다.",
                 "summary_refs": ["A1"], "questions": [
                     {"question": "합성 사건의 실제 근거를 비교할 수 있나요?", "reason": "원천별 관측 범위를 구분하기 위해서입니다.", "evidence_refs": ["A1"]},
                     {"question": "합성 기록의 미확인 사항은 무엇인가요?", "reason": "제공하지 않은 자료를 확인하기 위해서입니다.", "evidence_refs": ["A1"]}],
                 "unknowns": ["합성 화면 시험은 실제 모델이나 운영 상태의 확인이 아닙니다."]}}
    envelope = {"status": "draft", "case_id": asset_id, "asset_id": asset_id,
                "context_sha256": "a" * 64, "briefing_draft": draft,
                "generation_available": True, "review_writable": True, "error": None,
                "report_markdown": detail["report_markdown"]}
    return {"detail": detail, "overview": overview, "envelope": envelope,
            "snapshot": {"cases": [{"id": case_id, "origin": origin}]}}


def reviewed(sample):
    result = deepcopy(sample["envelope"])
    draft = result["briefing_draft"]
    draft["review_status"] = "ACCEPTED"
    draft["review"] = {"review_id": "12345678-1234-4123-8123-123456789abc", "case_id": draft["case_id"],
        "draft_sha256": draft["draft_sha256"], "input_sha256": draft["input_sha256"],
        "runtime_proof_sha256": draft["runtime_identity"]["proof_sha256"],
        "decision": "ACCEPT", "reviewer": "합성 검토자", "reason": "합성 근거를 대조한 로컬 검토입니다.",
        "corrected_summary": "검토자가 별도로 남긴 합성 수정 의견입니다.",
        "recorded_at_utc": "2026-11-27T01:00:00Z", "principal_trust": "LOCAL_SELF_REPORTED",
        "scope": "INVESTIGATION_DRAFT_REVIEW_ONLY", "case_verdict_changed": False,
        "actions_created": 0, "knowledge_promoted": False}
    result["report_markdown"] = "# SYNTHETIC reviewed same-asset report\n"
    return result


@pytest.mark.parametrize("source_state", ["UNAVAILABLE", "MISSING"])
def test_filmstrip_does_not_present_unread_source_as_zero_results(sample, source_state):
    item = sample["overview"]["assets"][0]
    item["counts"] = dict.fromkeys(item["counts"], 0)
    if source_state == "MISSING":
        item["source_status"] = []
    else:
        item["source_status"] = [{**row, "status": source_state} for row in item["source_status"]]
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["list"])
    assert "결과 건수 미확인" in text
    assert "SOC 0" not in text and "점검 0" not in text and "대응 0" not in text
    assert result["requests"] == []


def test_asset_cards_keep_source_judgments_and_patch_authority_separate(sample):
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["requests"] == []
    text = content(result["detail"])
    for label in ("자산 연결 근거", "원천 조회 가능 범위", "SOC 사건 판정", "취약점 점검 판정",
                  "패치 대응 단계", "패치 운영 승인 · 원천 기록", "이미지별 취약점 판정", "LOCAL_SELF_REPORTED"):
        assert label in text
    assert "needs_confirmation" in text and "sandbox_hold" in text and "RECORDED_NOT_VALIDATED" in text
    assert "보존 실행 이미지의 구성 버전" in text and "이전 영향 판정의 일치 버전 · 설치 증거 아님" in text
    assert "fixture-v1" in text and "fixture-v0" in text
    assert "후보 이미지의 판정을 자산의 배포 완료나 해결 상태로 해석하지 않습니다." in text
    controls = list(nodes(result["detail"]))
    assert [item["attributes"]["data-integrated-case-id"] for item in controls
            if "data-integrated-case-id" in item["attributes"]] == ["web-sql-20261125"]
    assert not any(item["attributes"].get("data-action") in {"approve", "deploy", "patch"} for item in controls)


def test_missing_canonical_soc_case_never_creates_a_guessed_case_link(sample):
    sample["snapshot"]["cases"] = []
    result = run(sample)
    assert not result.get("rejected"), result
    assert not any("data-integrated-case-id" in item["attributes"] for item in nodes(result["detail"]))
    assert "같은 ID의 실측 조사 경로를 확인하지 못했습니다." in content(result["detail"])


def test_source_selected_summary_is_distinct_from_model_written_questions(sample):
    draft = sample["envelope"]["briefing_draft"]
    draft["model_info"].update(summary_mode="SOURCE_FACT_SELECTION",
                               reason_mode="SOURCE_SCOPE_SELECTION",
                               questions_mode="GENERATED_READ_ONLY_QUESTIONS")
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "관측 요약·범위 설명: 실측값에서 정리한 문장 중 모델 선택 · 조사 질문: 모델 작성" in text
    assert "근거에서 선택한 관측 요약 · 원문" in text
    assert "모델이 작성한 조사 요약 · 원문" not in text
    assert draft["briefing"]["summary"] in text
    assert all(item["question"] in text and item["reason"] in text for item in draft["briefing"]["questions"])
    assert result["requests"] == []


def test_prior_unmarked_summary_retains_its_model_written_label(sample):
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "모델이 작성한 조사 요약 · 원문" in text
    assert "근거에서 선택한 관측 요약 · 원문" not in text
    assert "실측값에서 정리한 문장 중 모델 선택" not in text
    assert result["requests"] == []


@pytest.mark.parametrize("change", ["foreign-origin", "mixed-result", "unbound-ref", "wrong-producer", "wrong-filter", "actions", "bad-hash", "array-hash"])
def test_unbound_or_promoted_source_rows_are_rejected(sample, change):
    detail = sample["detail"]
    if change == "foreign-origin": detail["references"][0]["origin"] = "SYNTHETIC"
    elif change == "mixed-result": detail["soc_cases"][0]["origin"] = "MIXED"
    elif change == "unbound-ref": detail["response_cases"][0]["reference_ids"] = ["PRIVATE_UNBOUND_REF"]
    elif change == "wrong-producer": detail["response_cases"][0]["reference_ids"] = [detail["references"][0]["id"]]
    elif change == "wrong-filter": detail["origin_filter"] = "all"
    elif change == "actions": detail["actions_created"] = 1
    elif change == "bad-hash": detail["product_assessments"][0]["product_sha256"] = "PRIVATE_BAD_HASH"
    elif change == "array-hash": detail["references"][0]["sha256"] = ["1" * 64]
    result = run(sample)
    assert result.get("rejected") is True
    assert "PRIVATE_" not in result["message"]


def test_all_scope_marks_individual_origins_and_disables_ai_writes(sample):
    sample.pop("envelope")
    sample["filter"] = "all"
    for value in (sample["overview"], sample["detail"]):
        value["origin_filter"] = "all"
        value["origin"] = "MIXED"
    sample["detail"]["references"][1]["origin"] = "SYNTHETIC"
    sample["detail"]["vulnerability_findings"][0]["origin"] = "SYNTHETIC"
    result = run(sample)
    assert not result.get("rejected"), result
    assert "합성 자료" in content(result["detail"]) and "실측 · 보존 자료" in content(result["detail"])
    assert not any("data-asset-briefing-field" in item["attributes"] for item in nodes(result["detail"]))
    assert not any(item["attributes"].get("data-action") == "asset-briefing-generate" for item in nodes(result["detail"]))
    assert result["requests"] == []


@pytest.mark.parametrize("change", ["foreign-asset", "foreign-draft-asset", "context", "ref-hash", "ref-origin", "ref-source", "ref-text", "array-hash", "actions", "approval", "unbacked-review"])
def test_ai_draft_requires_same_asset_context_and_exact_measured_source_references(sample, change):
    draft = sample["envelope"]["briefing_draft"]
    if change == "foreign-asset": draft["case_id"] = "PRIVATE_FOREIGN_ASSET"
    elif change == "foreign-draft-asset": draft["asset_id"] = "PRIVATE_FOREIGN_ASSET"
    elif change == "context": draft["context_sha256"] = "e" * 64
    elif change == "ref-hash": draft["references"][0]["sha256"] = "e" * 64
    elif change == "ref-origin": draft["references"][0]["origin"] = "SYNTHETIC"
    elif change == "ref-source": draft["references"][0]["source_reference_id"] = "PRIVATE_OTHER_SOURCE"
    elif change == "ref-text": draft["references"][0]["text"] = "PRIVATE_UNBOUND_TEXT"
    elif change == "array-hash": draft["input_sha256"] = ["b" * 64]
    elif change == "actions": draft["actions_created"] = 1
    elif change == "approval": draft["approval_requests"] = ["PRIVATE_APPROVAL"]
    elif change == "unbacked-review": draft["review_status"] = "ACCEPTED"
    result = run(sample)
    assert result.get("rejected") is True
    assert "PRIVATE_" not in result["message"]


def test_source_model_and_reviewer_markup_is_literal_dom_text(sample):
    sample["envelope"] = reviewed(sample)
    sentinel = '<img src="https://example.invalid/private" onerror="executeAction()">'
    sample["detail"]["asset"]["label"] = sentinel
    sample["detail"]["references"][0]["text"] = sentinel
    sample["envelope"]["briefing_draft"]["references"][0]["text"] = sentinel
    sample["envelope"]["briefing_draft"]["briefing"]["summary"] = sentinel
    sample["envelope"]["briefing_draft"]["review"]["reason"] = sentinel
    result = run(sample)
    assert not result.get("rejected"), result
    assert sentinel in content(result["detail"])
    assert not any(item["tag"] in {"img", "script", "iframe", "a"} for item in nodes(result["detail"]))
    assert not any("example.invalid" in json.dumps(item["attributes"]) for item in nodes(result["detail"]))


def test_readonly_briefing_load_is_scoped_and_never_falls_back_to_generation(sample):
    sample.update(action="load-briefing", responses=[{"status": 404, "body": {"detail": "PRIVATE_RAW_ERROR"}}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/fixture-asset/ai-briefing?origin=measured")
    assert result["briefing"]["data"] is None and "PRIVATE_RAW_ERROR" not in content(result["detail"])
    assert result["report"] is None


def test_explicit_generation_deduplicates_without_leaving_write_lock(sample):
    sample.update(action="generate-twice", responses=[{"status": 200, "body": sample["envelope"]}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert [row["method"] for row in result["requests"]] == ["POST"]
    request = result["requests"][0]
    assert request["headers"]["X-Aegis-Review"] == "local" and json.loads(request["body"]) == {}
    assert request["url"].endswith("/fixture-asset/ai-briefing?origin=measured")
    assert result["pending"] == [] and result["briefing"]["data"]["draft"]["review_status"] == "NOT_REVIEWED"


def test_late_generation_cannot_overwrite_another_asset_or_origin(sample):
    sample.update(action="late-generation", responses=[{"status": 200, "body": sample["envelope"], "deferred": True}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["briefing"] is None and result["report"] is None and result["pending"] == []
    assert len(result["requests"]) == 1


def test_review_preserves_model_original_and_posts_exact_draft_with_separate_correction(sample):
    envelope = reviewed(sample)
    sample.update(action="review", form={"decision": "ACCEPT", "reviewer": "합성 검토자",
        "reason": "합성 근거를 대조했습니다.", "corrected_summary": "별도 수정 의견"},
        responses=[{"status": 200, "body": envelope}])
    result = run(sample)
    assert not result.get("rejected"), result
    request = result["requests"][0]
    assert request["url"].endswith("/fixture-asset/ai-briefing/review?origin=measured")
    assert request["headers"]["X-Aegis-Review"] == "local"
    payload = json.loads(request["body"])
    assert payload["draft_sha256"] == "c" * 64 and payload["previous_review_id"] is None
    assert payload["corrected_summary"] == "별도 수정 의견"
    text = content(result["detail"])
    assert sample["envelope"]["briefing_draft"]["briefing"]["summary"] in text
    assert "검토자의 수정 요약 · 별도 의견" in text and "채택 · LOCAL_SELF_REPORTED" in text
    assert "인증된 사용자 신원 증명이 아닙니다." in text
    assert "RECORDED_NOT_VALIDATED" in text
    assert result["report"] == envelope["report_markdown"]


def test_review_conflict_discards_draft_and_report_without_raw_error_or_retry(sample):
    sample.update(action="review", form={"decision": "REJECT", "reviewer": "합성 검토자", "reason": "합성 검토 사유"},
                  responses=[{"status": 409, "body": {"detail": "PRIVATE_CONFLICT_DETAIL"}}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["briefing"]["data"] is None and result["report"] is None
    assert len(result["requests"]) == 1
    assert "다시 조회한 뒤 검토해 주세요." in content(result["detail"])
    assert "PRIVATE_CONFLICT_DETAIL" not in content(result["detail"])


def test_report_requires_same_asset_origin_context_and_current_draft_review(sample):
    report = {"asset_id": "fixture-asset", "origin": "measured", "context_sha256": "e" * 64,
              "report_markdown": "PRIVATE_WRONG_CONTEXT_REPORT", "ai_briefing": sample["envelope"]}
    sample.update(action="report", responses=[{"status": 200, "body": report}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["report"] is None and result["reportError"]
    assert "PRIVATE_WRONG_CONTEXT_REPORT" not in content(result["detail"])
    assert [row["method"] for row in result["requests"]] == ["GET"]


def test_reset_aborts_each_independent_asset_request_and_invalidates_briefing_epoch(sample):
    result = run({**sample, "action": "reset"})
    assert result == {"aborted": 4, "epochAdvanced": True}
