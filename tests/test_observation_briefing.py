"""Synthetic contract/cache tests; no actual model identity or inference proof."""
import json
from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_observation_intelligence import build, work

import analyzer.ai.observation_briefing as model
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
)
from dashboard.case_briefing import CaseBriefingError
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService


def output(prepared):
    first, second = model._choices(prepared["references"])
    grounding = prepared["context"].get("observation_grounding")
    if grounding is not None:
        targets = [row for row in grounding["candidate_link_targets"] if row["reference_id"] in first]
        if targets:
            target = targets[0]
            role = {"src_ip": "소스 IP", "dst_ip": "목적 IP", "agent_ip": "Agent 등록 주소"}[target["observation_field"]]
            question = f"등록 후보 {target['reference_id']}와 O1의 {role} {target['address']} 연결은 어떤 읽기 전용 기록으로 확인하나요?"
            if grounding["policy"] == model.OBS_SOURCE_GROUNDING_V2:
                question = f"등록 후보 {target['reference_id']}와 O1의 {target['observation_field']} {target['address']} 기록으로 연결을 확인하나요?"
        else:
            question = "관측 O1의 원천 식별과 기록 시각은 어떤 읽기 전용 자료로 확인하나요?"
        reference = second[-1]
        if reference.startswith("H"):
            second_question = f"{reference}의 수집 시점 자료와 O1 사건 시점 자료는 어떤 기록으로 구분하나요?"
            second_reason = "수집 시점 관측을 사건이나 현재 상태의 근거로 옮기지 않기 위한 질문입니다."
        else:
            second_question = f"{reference}의 과거 참고와 O1 관측을 구분하려면 어떤 원천 기록을 확인하나요?"
            second_reason = "참고 자료를 현재 관측의 사실로 옮기지 않기 위한 읽기 전용 질문입니다."
        if grounding["policy"] == model.OBS_SOURCE_GROUNDING_V2:
            prefixes = {"H": f"수집 시점 {reference}과 사건 시점 O1", "D": f"교훈 {reference}과 선택 O1",
                        "R": f"과거 {reference}과 선택 O1", "K": f"공개 {reference}과 O1 자산 영향"}
            prefix = prefixes.get(reference[0])
            second_question = (f"{prefix}의 차이는 어떤 기록으로 구분하나요?" if prefix else
                               "선택 관측 O1의 원천 기록은 어떤 정보로 대조하나요?")
        return {"summary": grounding["summary_choices"][0]["text"], "summary_refs": ["O1"],
            "questions": [{"question": question, "reason": "등록 주소에 따른 후보 연결과 현재 신원은 구분해야 합니다.", "evidence_refs": first},
                          {"question": second_question, "reason": second_reason, "evidence_refs": second}],
            "unknowns": [grounding["unknown_choices"][0]["text"]]}
    return {"summary": "접수된 탐지 서명과 통신 주소가 기록되어 있습니다. 이 자료는 원천 미검토 관측입니다.",
            "summary_refs": ["O1"], "questions": [
                {"question": "등록 주소 후보의 현재 신원을 어떤 자료로 확인할 수 있나요?", "reason": "등록 주소만으로 현재 자산 신원을 확정할 수 없습니다.", "evidence_refs": first},
                {"question": "보존 사건과 현재 관측의 시각 차이는 어떤 자료로 확인하나요?", "reason": "과거 사례의 관측과 현재 자료를 구별해야 합니다.", "evidence_refs": second}],
            "unknowns": [prepared["context"]["unknowns"][0]]}


def synthetic_result(prepared):
    proof = {"proof_sha256": "e" * 64, "model_name": MODEL, "server_version": VERSION,
             "executable_sha256": EXE_SHA256, "model_manifest_sha256": MANIFEST_SHA256,
             "approved_lock_sha256": APPROVED_LOCK_SHA256, "model_identity_verified": True}
    # These are constructed proof fields for cache/review tests, never native
    # execution evidence. New service generation exercises the new mode too.
    mode = ({"grounding_policy": prepared["context"]["observation_grounding"]["policy"], "wire_format": "COMPACT_SOURCE_IDS",
             "summary_mode": "SOURCE_FACT_ID_SELECTION", "questions_mode": "GENERATED_READ_ONLY_QUESTIONS",
             "output_adapter": "SOURCE_ID_PROJECTION_NO_TEXT_REWRITE"}
            if "observation_grounding" in prepared["context"] else {})
    if mode.get("grounding_policy") == model.OBS_SOURCE_GROUNDING_V2:
        mode["input_reference_scope"] = model.v2_input_reference_scope(prepared["references"])
    return {"briefing": output(prepared), "model_info": {"runtime_identity": proof,
            "model_executed": True, "is_mock": False, "input_sha256": prepared["input_sha256"], **mode}}


@pytest.fixture
def no_knowledge(monkeypatch):
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))


def test_reviewed_markdown_keeps_newlines_and_requires_matching_observed_sid(monkeypatch):
    chunks = [{"chunk_id": "synthetic-sec1", "text_data": "## 사실·교훈\nSuricata SID 2034636 참고 관측입니다."},
              {"chunk_id": "synthetic-sec2", "document_title": "합성 검토 지식 fixture",
               "text_data": "## 한계·읽기 전용 다음 조사\n현재 관측의 원천 근거는 별도 확인합니다."}]
    citation = SimpleNamespace(chunk_id="synthetic-sec2", sha256="d" * 64, source_version="SYNTHETIC")
    retriever = SimpleNamespace(retrieve_for_incident=lambda *_a, **_kw: (json.dumps({"chunks": chunks}), [citation]))
    monkeypatch.setattr(model, "build_reviewed_retriever", lambda: retriever)
    refs, status = model._reviewed_knowledge({"sid": 2034636})
    assert status == "REVIEWED_KNOWLEDGE_AVAILABLE" and refs[0]["id"] == "D1"
    assert "\n" in refs[0]["text"] and refs[0]["hash_scope"] == "REVIEWED_DOCUMENT_BYTES"
    assert model._reviewed_knowledge({"sid": 9010001}) == ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE")
    with pytest.raises(model.BriefingUnavailable):
        model._safe("metadata\nsecond line")


def test_preparation_keeps_unreviewed_origin_omits_historical_verdicts_and_binds_changes(no_knowledge):
    intel = build(); prepared = model.prepare_observation_briefing(intel)
    assert prepared["case_id"] == intel["observation_id"]
    assert prepared["context"]["selected_observation"]["source_review"] == "NOT_VERIFIED"
    assert "verdict" not in str(prepared["context"]["historical_references"])
    model._validate_prepared(prepared)
    changed = deepcopy(prepared); changed["context"]["selected_observation"]["signature"] = "changed"
    with pytest.raises(model.BriefingUnavailable):
        model._validate_prepared(changed)


@pytest.mark.parametrize("change", [
    lambda value: value.update(summary="현재 사건은 정상으로 판정했습니다."),
    lambda value: value.update(summary_refs=["R1"]),
    lambda value: value["questions"][0].update(evidence_refs=["O1", "made-up"]),
    lambda value: value.update(unknowns=["모델이 새로 지어낸 미확인 설명입니다."]),
    lambda value: value.update(actions=["block"]),
])
def test_native_language_reference_and_authority_boundaries_reject_unjustified_output(no_knowledge, change):
    prepared = model.prepare_observation_briefing(build()); value = output(prepared); change(value)
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)


def test_cache_review_restore_and_failed_regeneration_never_falls_back_to_old_draft(tmp_path, monkeypatch, no_knowledge):
    selected = work(); intel = build(selected)
    provider = lambda: nullcontext(object())
    provider.remaining_generate_requests = lambda: 1
    def controller():
        return ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=lambda _id: intel,
                                             review_directory=tmp_path, provider_session=provider)
    calls = []
    def generate(_self, _provider, prepared):
        calls.append(prepared["input_sha256"])
        return synthetic_result(prepared)
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", generate)
    first = controller(); generated = first.generate(selected["work_id"]); draft = generated["briefing_draft"]
    assert draft["source_origin"] == "NOT_VERIFIED" and draft["actions_created"] == 0
    body = SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT", reviewer="Synthetic reviewer",
                           reason="Synthetic draft review only", corrected_summary=None, previous_review_id=None)
    reviewed = first.review(selected["work_id"], body)
    assert reviewed["briefing_draft"]["review_status"] == "ACCEPTED"
    restored = controller(); restored.configure_provider(None)
    again = restored.get(selected["work_id"])
    assert again["generation_available"] is False and len(calls) == 1
    assert again["briefing_draft"]["draft_sha256"] == draft["draft_sha256"]
    assert restored.accepted_questions(selected["work_id"])["binding"]["source_sha256"] == selected["context"]["source_context_sha256"]
    def fail(*_args):
        raise model.BriefingUnavailable("SYNTHETIC_COMPLETED_OUTPUT_REJECTED")
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", fail)
    with pytest.raises(model.BriefingUnavailable):
        first.generate(selected["work_id"])
    # The separate no-model reader already cached ACCEPTED in memory.
    # It must observe another CLI's FAILED pointer without a process restart.
    assert restored.get(selected["work_id"])["briefing_draft"] is None
    assert controller().get(selected["work_id"])["briefing_draft"] is None
    assert len(list(tmp_path.glob("*.draft.json"))) == 1  # Original is retained, not silently reused.


def test_cached_draft_modification_is_rejected_without_model_call(tmp_path, monkeypatch, no_knowledge):
    selected = work(); intel = build(selected)
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", lambda _s, _p, prepared: synthetic_result(prepared))
    provider = lambda: nullcontext(object())
    controller = ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=lambda _id: intel,
                                               review_directory=tmp_path, provider_session=provider)
    controller.generate(selected["work_id"])
    path = next(tmp_path.glob("*.draft.json")); value = json.loads(path.read_text(encoding="utf-8")); value["briefing"]["summary"] = "변조된 관측 요약입니다."
    path.write_text(json.dumps(value), encoding="utf8")
    reopened = ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=lambda _id: intel, review_directory=tmp_path)
    with pytest.raises(CaseBriefingError):
        reopened.get(selected["work_id"])


def test_durable_cache_sequence_does_not_replace_explicit_provider_budget(tmp_path, monkeypatch, no_knowledge):
    selected = work(); intel = build(selected); calls = []

    def generate(_self, _provider, prepared):
        calls.append(prepared["input_sha256"])
        return synthetic_result(prepared)

    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", generate)
    provider = lambda: nullcontext(object())
    provider.remaining_generate_requests = lambda: max(0, 9 - len(calls))
    controller = ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=lambda _id: intel,
                                               review_directory=tmp_path, provider_session=provider)
    for _ in range(9):
        controller.generate(selected["work_id"])
    state = tmp_path / (selected["work_id"] + "-state.json")
    assert json.loads(state.read_text(encoding="utf-8"))["sequence"] == 9
    preserved = {path.name: path.read_bytes() for path in tmp_path.glob("*.draft.json")}
    assert len(preserved) == 9 and len(calls) == 9
    before = state.read_bytes()
    with pytest.raises(CaseBriefingError):
        controller.generate(selected["work_id"])
    assert len(calls) == 9 and state.read_bytes() == before
    assert {path.name: path.read_bytes() for path in tmp_path.glob("*.draft.json")} == preserved
