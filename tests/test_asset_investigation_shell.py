"""Synthetic DOM contracts for local asset investigation, never runtime proof."""
import json
import subprocess
from copy import deepcopy

import pytest
from test_integrated_assets_shell import HARNESS as BASE_HARNESS
from test_integrated_assets_shell import NODE, SCRIPT, content, nodes, reviewed
from test_integrated_assets_shell import sample as shared_sample

sample = shared_sample
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for DOM contract checks")

HARNESS = BASE_HARNESS.replace(
    "  cancelIntegratedAssetRequests};",
    "  cancelIntegratedAssetRequests,loadIntegratedAsset,selectAssetSection,selectAssetReference,renderAssetEvidenceInspector};",
).replace(
    "  a.renderIntegratedAssets();",
    r'''
  assets.section=input.section||'soc';assets.referenceId=null;assets.aiOpen=input.aiOpen!==false;
  const preserved=()=>JSON.parse(JSON.stringify({detail:assets.detail,report:assets.report,
    briefing:assets.briefing,origin:assets.origin,selected:assets.selected}));
  const preservedBefore=preserved(),localResults=[];
  for(const action of input.localActions||[]){
   if(action.type==='section')localResults.push({type:action.type,result:a.selectAssetSection(action.value)});
   else if(action.type==='reference')localResults.push({type:action.type,result:a.selectAssetReference(action.value)});
   else if(action.type==='open')await a.loadIntegratedAsset(action.value||input.detail.asset.id,true);
   else if(action.type==='inspector')a.renderAssetEvidenceInspector();
  }
  a.renderIntegratedAssets();
''',
).replace(
    "report:assets.report,reportError:assets.reportError,requests,pending:[...assets.mutations]",
    "report:assets.report,reportError:assets.reportError,requests,pending:[...assets.mutations],"
    "inspector:elements.get('asset-evidence-inspector'),section:assets.section,referenceId:assets.referenceId,"
    "aiOpen:assets.aiOpen,preservedBefore,preservedAfter:preserved(),localResults",
)


def run_investigation(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(value),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def investigation_sample(sample):
    value = deepcopy(sample)
    for producer in ("assessment", "patch"):
        reference = next(row for row in value["detail"]["references"] if row["producer"] == producer)
        value["detail"]["bindings"].append({"producer": producer,
            "source_asset_id": "fixture-" + producer,
            "mapping_basis": "SYNTHETIC explicit investigation fixture binding",
            "evidence_sha256": reference["sha256"], "origin": reference["origin"]})
    value["envelope"]["briefing_draft"]["model_info"].update(
        summary_mode="SOURCE_FACT_SELECTION", reason_mode="SOURCE_SCOPE_SELECTION",
        questions_mode="GENERATED_READ_ONLY_QUESTIONS")
    return value


def panel(result, key):
    return next(item for item in nodes(result["detail"])
                if item.get("attributes", {}).get("data-asset-panel") == key)


def controls(result, attribute):
    return [item for item in nodes(result["detail"]) if attribute in item.get("attributes", {})]


def test_local_section_and_reference_navigation_preserves_full_source_ai_review_and_report(investigation_sample):
    value = investigation_sample
    value["envelope"] = reviewed(value)
    value["form"] = {"reviewer": "SYNTHETIC unsaved reviewer", "decision": "REJECT",
                     "reason": "SYNTHETIC unsaved review reason", "corrected_summary": "SYNTHETIC separate comment"}
    value["localActions"] = [{"type": "section", "value": "assessment"},
                             {"type": "reference", "value": "fixture-ref-assessment"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["section"] == "assessment" and result["referenceId"] == "fixture-ref-assessment"
    assert result["preservedAfter"] == result["preservedBefore"]
    assert result["requests"] == []
    assert result["briefing"]["form"]["reason"] == value["form"]["reason"]
    assert result["report"] == value["detail"]["report_markdown"]
    assert panel(result, "assessment").get("hidden") is False
    assert all(panel(result, key).get("hidden") is True for key in ("soc", "response", "products"))
    active = [item for item in controls(result, "data-asset-section")
              if item["attributes"]["data-asset-section"] == "assessment"]
    assert active and all(item["attributes"].get("aria-pressed") == "true" for item in active)


def test_reference_inspector_displays_only_exact_registered_source_reference(investigation_sample):
    value = investigation_sample
    value["localActions"] = [{"type": "reference", "value": "fixture-ref-patch"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["section"] in {"response", "products"} and result["referenceId"] == "fixture-ref-patch"
    reference = next(row for row in value["detail"]["references"] if row["id"] == "fixture-ref-patch")
    text = content(result["inspector"])
    assert all(text_value in text for text_value in (reference["id"], reference["kind"], reference["sha256"], reference["text"]))
    assert "fixture-ref-assessment" not in text and "fixture-ref-soc" not in text
    assert any(item.get("attributes", {}).get("id") == "asset-inspector-title" and
               item["attributes"].get("tabindex") == "-1" for item in nodes(result["inspector"]))
    assert result["requests"] == []


@pytest.mark.parametrize("reference", ["A1", "not-a-registered-source", "<img src=private onerror=executeAction()>"])
def test_reference_inspector_never_accepts_model_alias_or_unknown_reference(investigation_sample, reference):
    value = investigation_sample
    value["localActions"] = [{"type": "reference", "value": "fixture-ref-soc"},
                             {"type": "reference", "value": reference}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["referenceId"] in {None, "fixture-ref-soc"}
    assert reference not in content(result["inspector"])
    assert result["requests"] == []


def test_unbound_producer_cannot_be_selected_from_rows_or_status_alone(investigation_sample):
    value = investigation_sample
    value["detail"]["bindings"] = [row for row in value["detail"]["bindings"] if row["producer"] == "soc"]
    value["localActions"] = [{"type": "section", "value": "assessment"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["section"] == "soc" and result["localResults"][0]["result"] is False
    assessment_controls = [item for item in controls(result, "data-asset-section")
                           if item["attributes"]["data-asset-section"] == "assessment"]
    assert assessment_controls and all(item.get("disabled") is True or
        item["attributes"].get("disabled") in {"", "true", "disabled"} or
        item["attributes"].get("aria-disabled") == "true" for item in assessment_controls)
    assert result["preservedAfter"] == result["preservedBefore"] and result["requests"] == []


def test_switching_to_an_incompatible_source_clears_the_reference_without_changing_context(investigation_sample):
    value = investigation_sample
    value["localActions"] = [{"type": "reference", "value": "fixture-ref-soc"},
                             {"type": "section", "value": "response"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["section"] == "response" and result["referenceId"] is None
    assert "fixture-ref-soc" not in content(result["inspector"])
    assert result["preservedAfter"] == result["preservedBefore"] and result["requests"] == []


def test_original_verdicts_image_judgments_historical_approval_and_ai_review_stay_separate(investigation_sample):
    value = investigation_sample
    value["envelope"] = reviewed(value)
    value["localActions"] = [{"type": "section", "value": "products"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert all(label in text for label in ("BENIGN", "needs_confirmation", "sandbox_hold", "RECORDED_NOT_VALIDATED", "fixed"))
    assert "LOCAL_SELF_REPORTED" in text and "패치 운영 승인" in text
    assert "원천" in text and "별도" in text
    assert not any(item.get("attributes", {}).get("data-action") in {"approve", "deploy", "patch"}
                   for item in nodes(result["detail"]))
    assert result["preservedAfter"] == result["preservedBefore"] and result["requests"] == []


def test_unverified_original_results_remain_visible_but_do_not_enable_ai_writes(investigation_sample):
    value = investigation_sample
    value.pop("envelope")
    value["filter"] = "unverified"
    for document in (value["detail"], value["overview"]):
        document["origin_filter"] = "unverified"
        document["origin"] = "NOT_VERIFIED"
        for status in document["source_status"]:
            status["origin"] = "NOT_VERIFIED"
    for asset in value["overview"]["assets"]:
        asset["origin"] = "NOT_VERIFIED"
        for status in asset["source_status"]:
            status["origin"] = "NOT_VERIFIED"
    for key in ("bindings", "soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"):
        for row in value["detail"][key]:
            row["origin"] = "NOT_VERIFIED"
    value["localActions"] = [{"type": "section", "value": "assessment"},
                             {"type": "reference", "value": "fixture-ref-assessment"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert "출처 미확인" in content(result["detail"]) and "출처 미확인" in content(result["inspector"])
    assert "needs_confirmation" in content(result["detail"])
    assert not any(item.get("attributes", {}).get("data-action") == "asset-briefing-generate" or
                   "data-asset-briefing-field" in item.get("attributes", {}) for item in nodes(result["detail"]))
    assert result["requests"] == []


def test_opening_asset_and_inspecting_evidence_uses_get_only(investigation_sample):
    value = investigation_sample
    detail_reply = {**deepcopy(value["detail"]), "ai_briefing": deepcopy(value["envelope"])}
    value["responses"] = [{"status": 200, "body": detail_reply}]
    value["localActions"] = [{"type": "open"}, {"type": "reference", "value": "fixture-ref-patch"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert [request["method"] for request in result["requests"]] == ["GET"]
    assert result["requests"][0]["url"].endswith("/fixture-asset?origin=measured")
    assert result["briefing"]["data"]["draft"]["input_sha256"] == "b" * 64
    assert result["briefing"]["data"]["draft"]["draft_sha256"] == "c" * 64


def test_new_asset_load_clears_old_inspector_and_draft_even_when_reference_ids_overlap(investigation_sample):
    value = investigation_sample
    other_id = "other-fixture-asset"
    other = deepcopy(value["detail"])
    other["asset"]["id"] = other_id
    other["context_sha256"] = "e" * 64
    other["report_markdown"] = "# SYNTHETIC second-asset report\n"
    for binding in other["bindings"]:
        binding["source_asset_id"] = "other-fixture-" + binding["producer"]
    for status in other["source_status"]:
        status["source_asset_id"] = "other-fixture-" + status["producer"]
    other["vulnerability_findings"][0]["source_asset_id"] = "other-fixture-assessment"
    other["response_cases"][0]["source_asset_id"] = "other-fixture-patch"
    other["ai_briefing"] = {"status": "unavailable", "case_id": other_id, "asset_id": other_id,
        "context_sha256": "e" * 64, "briefing_draft": None, "generation_available": False,
        "review_writable": False, "error": "MODEL_NOT_CONFIGURED"}
    listed = deepcopy(value["overview"]["assets"][0])
    listed["id"] = other_id
    listed["source_status"] = deepcopy(other["source_status"])
    value["overview"]["assets"].append(listed)
    value["overview"]["counts"]["assets"] = 2
    for key in ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"):
        value["overview"]["counts"][key] *= 2
    value["overview"]["source_status"].extend(deepcopy(other["source_status"]))
    value["responses"] = [{"status": 200, "body": other}]
    value["localActions"] = [{"type": "reference", "value": "fixture-ref-patch"},
                             {"type": "open", "value": other_id}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert result["preservedAfter"]["selected"] == other_id and result["referenceId"] is None
    assert result["preservedAfter"]["detail"]["context_sha256"] == "e" * 64
    assert result["briefing"]["data"]["draft"] is None and result["report"] == other["report_markdown"]
    assert [request["method"] for request in result["requests"]] == ["GET"]


def test_inspector_renders_source_markup_as_literal_text_without_external_elements(investigation_sample):
    value = investigation_sample
    sentinel = '<img src="https://example.invalid/private" onerror="executeAction()">'
    value["detail"]["references"][2]["text"] = sentinel
    value["localActions"] = [{"type": "reference", "value": "fixture-ref-patch"}]
    result = run_investigation(value)
    assert not result.get("rejected"), result
    assert sentinel in content(result["inspector"])
    assert not any(item.get("tag") in {"img", "script", "iframe", "a"} for item in nodes(result["inspector"]))
    assert result["requests"] == []
