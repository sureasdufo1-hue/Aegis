"""Synthetic H1 reference/review UI checks, never actual model/source proof."""
import json
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
RUNTIME = runpy.run_path(str(ROOT / "tests/test_asset_runtime_observation_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Node.js required")


def sample():
    record, intelligence = BASE["sample"]()
    asset = intelligence["assets"][0]
    note = RUNTIME["annotation"](asset["asset_id"], asset["source_context_sha256"])
    intelligence["runtime_observations"] = [note]
    envelope = BASE["briefing"](record, intelligence)
    envelope["briefing_draft"]["references"].append({"id": "H1", "kind": "COLLECTION_TIME_HOST_OBSERVATION",
        "label": "수집 시점 호스트 실행 정보 · " + note["asset_id"], "sha256": note["source_receipt_sha256"],
        "hash_scope": "PINNED_COLLECTION_RECEIPT",
        "text": "명시한 VM·SSH·boot·서비스의 수집 시점 자료입니다. 현재 신원·사건 시점 신원·CVE 영향·패치 완료·침해의 증거가 아닙니다."})
    envelope["briefing_draft"]["briefing"]["questions"][1]["evidence_refs"] = ["O1", "H1"]
    return record, intelligence, envelope


def reviewed(envelope):
    value = deepcopy(envelope)
    original = BASE["briefing"](*BASE["sample"](), review=True)
    value["briefing_draft"]["review"] = original["briefing_draft"]["review"]
    value["briefing_draft"]["review_status"] = "ACCEPTED"
    return value


def test_valid_pinned_collection_h1_is_rendered_after_explicit_read_without_replacing_o1_or_work():
    record, intelligence, envelope = sample()
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"]["draft"]["references"][-1] == envelope["briefing_draft"]["references"][-1]
    assert "H1은 별도로 검증한 수집 당시 실행 정보" in BASE["text"](result["panel"])
    assert result["work"] == record["detail"] and len(result["requests"]) == 2
    assert all(row["method"] == "GET" for row in result["requests"])
    assert result["view"]["ai"]["data"]["draft"]["briefing"]["summary_refs"] == ["O1"]


@pytest.mark.parametrize("mutation", ["missing", "multiple", "wrong-receipt", "wrong-asset", "wrong-registry", "weak-authority", "text", "extra", "summary", "question"])
def test_h1_requires_the_exact_runtime_dto_and_receipt_without_weakening_other_references(mutation):
    record, intelligence, envelope = sample()
    note, ref = intelligence["runtime_observations"][0], envelope["briefing_draft"]["references"][-1]
    if mutation == "missing": del intelligence["runtime_observations"]
    elif mutation == "multiple": intelligence["runtime_observations"].append(deepcopy(note))
    elif mutation == "wrong-receipt": ref["sha256"] = "9" * 64
    elif mutation == "wrong-asset": note["asset_id"] = "different-asset"
    elif mutation == "wrong-registry": note["registry_context_sha256"] = "9" * 64
    elif mutation == "weak-authority": note["current_identity_verified"] = True
    elif mutation == "text": ref["text"] = "현재 자산 신원과 취약성은 확정됐습니다."
    elif mutation == "extra": ref["path"] = "PRIVATE_RUNTIME_PATH"
    elif mutation == "summary": envelope["briefing_draft"]["briefing"]["summary_refs"] = ["O1", "H1"]
    else: envelope["briefing_draft"]["briefing"]["questions"][1]["evidence_refs"] = ["O1", "A1"]
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None and result["view"]["ai"]["error"]
    assert result["work"] == record["detail"] and all(row["method"] == "GET" for row in result["requests"])


def test_h1_generation_response_and_local_review_keep_the_existing_dispatch_contract():
    record, intelligence, envelope = sample()
    ready = BASE["briefing"](record, intelligence, draft=False)
    generated = BASE["run"]("generate", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](ready), BASE["ok"](envelope)])
    assert generated["view"]["ai"]["data"]["draft"]["references"][-1]["id"] == "H1"
    assert len([row for row in generated["requests"] if row["method"] == "POST"]) == 1
    result = BASE["run"]("review", record=record,
        responses=[BASE["ok"](intelligence), BASE["ok"](envelope), BASE["ok"](reviewed(envelope))],
        form={"decision": "ACCEPT", "reviewer": "Synthetic analyst", "reason": "수집 시점 근거의 한계를 검토했습니다.", "corrected_summary": ""})
    body = json.loads(result["requests"][-1]["body"])
    assert set(body) == {"draft_sha256", "decision", "reviewer", "reason", "corrected_summary", "previous_review_id"}
    assert result["view"]["ai"]["data"]["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert result["work"] == record["detail"] and result["view"]["ai"]["data"]["draft"]["source_origin"] == "NOT_VERIFIED"


def test_reviewed_h1_uses_the_existing_report_endpoint_without_an_extra_generation():
    record, intelligence, envelope = sample()
    report = {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "work_id": record["detail"]["work"]["work_id"],
              "authority": record["detail"]["authority"], "report_markdown": "SYNTHETIC H1 DRAFT AND SEPARATE REVIEW APPENDIX",
              "report_sha256": "5" * 64, "base_report_sha256": None, "source_binding_status": "UNAVAILABLE"}
    result = BASE["run"]("report", record=record, responses=[BASE["ok"](intelligence), BASE["ok"](reviewed(envelope)), BASE["ok"](report)])
    assert result["requests"][-1]["url"].endswith("/report") and all(row["method"] == "GET" for row in result["requests"])
    assert any(row.get("markdown") == report["report_markdown"] for row in result["downloads"])
