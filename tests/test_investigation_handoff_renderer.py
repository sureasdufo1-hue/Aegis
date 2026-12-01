"""Synthetic renderer boundaries; no live source, model or retest acceptance."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for handoff renderer")

HARNESS = r'''
const fs=require('fs'),vm=require('vm'),model=JSON.parse(fs.readFileSync(0,'utf8'));
class Node {
 constructor(tag){this.tagName=tag.toUpperCase();this.children=[];this.attributes={};this.className='';this.textContent='';this.value='';this.disabled=false;}
 append(...items){this.children.push(...items);} replaceChildren(...items){this.children=items;}
 setAttribute(k,v){this.attributes[k]=String(v);} removeAttribute(k){delete this.attributes[k];}
 set innerHTML(_value){throw new Error('Unsafe HTML');}
}
const forbid=()=>{throw new Error('Renderer attempted transport or event registration');};
const context={document:{createElement:tag=>new Node(tag),addEventListener:forbid},fetch:forbid,setTimeout:forbid};
vm.createContext(context);vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),context);
const root=new Node('root');context.AegisInvestigationWork.render(root,model);
process.stdout.write(JSON.stringify({root,exports:Object.keys(context.AegisInvestigationWork).sort(),frozen:Object.isFrozen(context.AegisInvestigationWork)}));
'''


def render(model):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps(model), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(value):
    yield value
    for child in value.get("children", []):
        yield from nodes(child)


def text(value):
    return " ".join(row.get("textContent", "") for row in nodes(value))


def actions(result, action):
    return [row for row in nodes(result["root"]) if row.get("attributes", {}).get("data-work-action") == action]


@pytest.fixture
def model():
    source = {"subject_type": "case", "subject_id": "synthetic-case", "origin": "measured",
              "source_origin": "HISTORICAL_MEASURED", "title": "합성 시험 사건", "observed_at": None,
              "source_context_sha256": "a" * 64, "evidence_refs": ["EV-SYNTHETIC-1"]}
    priority = {"level": "CONTEXT_REVIEW", "reasons": [], "missing_criteria": []}
    item = {"work_id": "11111111-1111-4111-8111-111111111111", "revision": 3,
            "context": source, "status": "WAITING", "source_binding_status": "CURRENT",
            "priority": priority, "recorded_priority": priority}
    handoff = {"status": "AVAILABLE", "subject": {key: source[key] for key in
               ("subject_type", "subject_id", "origin", "title")},
               "steps": [{"id": "compare-original", "title": "원천 비교", "text": "합성 시험의 다음 조사 질문입니다.",
                          "evidence_refs": ["EV-SYNTHETIC-1"]}],
               "proposal": {"lesson": "<img src=x onerror=alert(1)>", "text": "미적용 합성 개선 제안",
                            "evidence_refs": ["EV-SYNTHETIC-1"], "status": "PROPOSAL_ONLY", "applied": False},
               "retest": {"status": "PLANNING_ONLY", "criteria": [{"title": "정상 대조군", "text": "향후 기대값을 명시합니다.",
                          "evidence_refs": ["EV-SYNTHETIC-1"]}], "results_available": False},
               "candidate_review": {"status": "NOT_SUPPORTED", "writable": False, "candidate_count": None, "case_id": None},
               "linked_cases": []}
    return {"detail": {"work": item, "history": []}, "writable": True, "saving": False, "needsRefresh": False,
            "editForm": {"status": "WAITING", "actor": "합성 시험 기록자", "reason": "입력 보존", "next_action": "기존 입력",
                         "manual_criticality": "UNKNOWN", "exposure": "UNKNOWN"},
            "handoff": {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "work_id": item["work_id"], "work_revision": 3,
                        "source_context_sha256": "a" * 64, "source_binding_status": "CURRENT", "handoff": handoff}}


def test_unopened_handoff_has_explicit_read_button_without_transport_or_new_exports(model):
    model["handoff"] = None
    result = render(model)
    assert len(actions(result, "handoff-load")) == 1
    assert not actions(result, "handoff-use")
    assert "후속 조사를 열면" in text(result["root"])
    assert result["frozen"] and result["exports"] == ["render", "renderSummary"]


def test_matching_handoff_preserves_literal_proposal_and_offers_unsaved_step_only(model):
    original = deepcopy(model)
    result = render(model)
    use = actions(result, "handoff-use")
    assert len(use) == 1 and not use[0]["disabled"]
    assert use[0]["attributes"]["data-work-step"] == "compare-original"
    assert use[0]["attributes"]["data-work-id"] == model["detail"]["work"]["work_id"]
    body = text(result["root"])
    assert "<img src=x onerror=alert(1)>" in body
    assert "미적용 개선 제안" in body
    assert "사유를 확인하고 업무 기록을 별도로 저장" in body
    assert "재시험을 실행하거나 PASS를 부여하지 않습니다" in body
    assert model == original
    assert not any(row["tagName"] in {"IMG", "SCRIPT"} for row in nodes(result["root"]))


@pytest.mark.parametrize("field,value", [("work_id", "other-work"), ("work_revision", 4),
    ("source_context_sha256", "b" * 64), ("source_binding_status", "STALE"),
    ("subject_type", "asset"), ("subject_id", "another-case"), ("origin", "unverified")])
def test_foreign_or_stale_handoff_is_hidden_before_action_or_source_link(model, field, value):
    target = model["handoff"]["handoff"]["subject"] if field in {"subject_type", "subject_id", "origin"} else model["handoff"]
    target[field] = value
    result = render(model)
    body = text(result["root"])
    assert "후속 조사 기준이 다릅니다" in body
    assert "미적용 합성 개선 제안" not in body
    assert not actions(result, "handoff-use")


@pytest.mark.parametrize("field,value", [("saving", True), ("needsRefresh", True), ("writable", False)])
def test_handoff_step_cannot_enter_form_during_save_conflict_or_read_only(model, field, value):
    model[field] = value
    result = render(model)
    assert actions(result, "handoff-use")[0]["disabled"]


def test_candidate_links_only_return_to_this_exact_case_and_never_apply_approval(model):
    review = model["handoff"]["handoff"]["candidate_review"]
    review.update(status="AVAILABLE", writable=True, candidate_count=2, case_id="synthetic-case")
    result = render(model)
    links = [row for row in nodes(result["root"]) if row.get("textContent") == "원 사건의 검토·개선 후보 보기"]
    assert len(links) == 1 and links[0]["attributes"]["data-case-id"] == "synthetic-case"
    assert "운영 승인은 별도" in text(result["root"])
    review["case_id"] = "another-case"
    result = render(model)
    assert not [row for row in nodes(result["root"]) if row.get("textContent") == "원 사건의 검토·개선 후보 보기"]


def test_unavailable_candidate_count_and_retest_stay_unconfirmed(model):
    data = model["handoff"]["handoff"]
    data["status"] = "SOURCE_REVIEW"
    data["proposal"] = None
    data["retest"]["criteria"] = []
    data["candidate_review"]["status"] = "UNAVAILABLE"
    result = render(model)
    body = text(result["root"])
    assert "원천과 자료 범위를 먼저 확인" in body
    assert "후보가 0건이거나 검토가 끝났다고 해석하지 않습니다" in body
    assert "실제 재시험 결과는 없습니다" in body
    assert "미적용 합성 개선 제안" not in body


def test_refresh_hides_previously_loaded_handoff_until_matching_response_returns(model):
    model["handoffLoading"] = True
    model["handoffError"] = "합성 시험의 조회 오류"
    result = render(model)
    body = text(result["root"])
    assert "합성 시험의 조회 오류" in body and "후속 조사를 읽고 있습니다" in body
    assert "미적용 합성 개선 제안" not in body
    assert actions(result, "handoff-load")[0]["disabled"]
    assert not actions(result, "handoff-use")


def test_registered_linked_case_is_a_source_link_without_borrowed_review(model):
    model["handoff"]["handoff"]["linked_cases"] = [{"case_id": "synthetic-linked", "title": "연결 시험 사건", "evidence_refs": ["EV-SYNTHETIC-1"]}]
    result = render(model)
    links = [row for row in nodes(result["root"]) if row.get("attributes", {}).get("data-case-id") == "synthetic-linked"]
    assert len(links) == 1 and "data-work-action" not in links[0]["attributes"]
    assert "다른 사건의 검토를 이 업무에 적용하지 않습니다" in text(result["root"])
