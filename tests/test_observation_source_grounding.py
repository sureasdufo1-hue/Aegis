"""Synthetic source grounding/compact transport; no native inference or services."""
import json
from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace

import pytest
import test_observation_improvements as feedback_fixture
from test_auth_observation_briefing import intelligence as auth_intelligence
from test_briefing_security_preservation import audit
from test_observation_briefing import output, synthetic_result
from test_observation_intelligence import build, work

import analyzer.ai.observation_briefing as model
import dashboard.observation_improvements as improvements
from analyzer.ai.dispatch_security import SecurityInspectionRejected
from analyzer.ai.providers.ollama_provider import OllamaProvider
from dashboard.case_briefing import CaseBriefingBusy
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService

feedback_system = feedback_fixture.system


@pytest.fixture(autouse=True)
def no_implicit_knowledge(monkeypatch):
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))


def prepare(value=None):
    return model.prepare_observation_briefing(value or build(), reviewed_knowledge=[], grounding_policy=model.OBS_SOURCE_GROUNDING_V1)


def wire(prepared):
    value = output(prepared)
    return {"summary": {"text": "S1", "evidence_refs": ["O1"]}, "context_question": value["questions"][0],
            "evidence_question": value["questions"][1], "unknowns": ["U1"]}


def provider(monkeypatch, response):
    instance = OllamaProvider(model="qwen2.5:7b-instruct-q4_K_M", timeout_seconds=300)
    instance._runtime_identity = object()
    identity = {"model_identity_verified": True, "proof_sha256": "e" * 64}
    monkeypatch.setattr(instance, "verified_identity_metadata", lambda: identity)
    calls = []
    def request(path, *, payload, timeout):
        calls.append((path, deepcopy(payload), timeout))
        return {"model": instance.model_name, "done": True, "done_reason": "stop", "response": json.dumps(response, ensure_ascii=False),
            "total_duration": 2000000000, "load_duration": 100000000, "prompt_eval_count": 10,
            "prompt_eval_duration": 200000000, "eval_count": 20, "eval_duration": 1000000000}
    monkeypatch.setattr(instance, "_request_json", request)
    return instance, calls


def test_default_and_auth_policy_keep_identical_legacy_input_and_system():
    legacy = model.prepare_observation_briefing(build(), reviewed_knowledge=[])
    assert "observation_grounding" not in legacy["context"]
    assert model._generation_contract(legacy)[0] == model.SYSTEM
    auth = auth_intelligence()
    original = model.prepare_observation_briefing(auth, reviewed_knowledge=[])
    explicit = model.prepare_observation_briefing(auth, reviewed_knowledge=[], grounding_policy=model.OBS_SOURCE_GROUNDING_V1)
    assert original == explicit and model._generation_contract(explicit)[0] == model.AUTH_SYSTEM
    assert "observation_grounding" not in explicit["context"]


def test_compact_wire_selects_source_ids_and_preserves_two_generated_questions(monkeypatch):
    prepared = prepare(); before = deepcopy(prepared); native = wire(prepared)
    instance, calls = provider(monkeypatch, native)
    result = model.generate_observation_briefing(instance, prepared)
    assert prepared == before and len(calls) == 1
    payload = calls[0][1]; prompt = json.loads(payload["prompt"])
    assert set(prompt) == {"facts", "refs", "unknowns"}
    assert payload["format"]["properties"]["summary"]["properties"]["text"]["enum"] == ["S1"]
    assert payload["format"]["properties"]["unknowns"]["items"]["enum"] == [row["id"] for row in prompt["unknowns"]]
    assert result["briefing"]["summary"] == prepared["context"]["observation_grounding"]["summary_choices"][0]["text"]
    assert result["briefing"]["questions"] == [native["context_question"], native["evidence_question"]]
    assert result["briefing"]["unknowns"] == [prepared["context"]["unknowns"][0]]
    assert result["model_info"]["output_adapter"] == "SOURCE_ID_PROJECTION_NO_TEXT_REWRITE"
    assert result["model_info"]["performance"]["derived"]["eval_tokens_per_second"] == 20.0
    assert "HTTP 요청을 보냈" not in result["briefing"]["summary"]


def test_exact_encoder_byte_counts_are_measured_without_assuming_faster_inference(record_property):
    source = build(); legacy = model.prepare_observation_briefing(source, reviewed_knowledge=[]); compact = prepare(source)
    sizes = {}
    for name, prepared in (("legacy", legacy), ("compact", compact)):
        payload = model._generation_payload(prepared, "qwen2.5:7b-instruct-q4_K_M")
        sizes[name] = len(json.dumps(payload, allow_nan=False).encode())  # Existing OllamaProvider encoder.
        record_property(name + "_request_body_bytes", sizes[name])
    native = wire(compact)
    expanded = {**deepcopy(native), "summary": {"text": output(compact)["summary"], "evidence_refs": ["O1"]},
                "unknowns": output(compact)["unknowns"]}
    record_property("compact_output_utf8_bytes", len(json.dumps(native, ensure_ascii=False).encode()))
    record_property("same_content_expanded_output_utf8_bytes", len(json.dumps(expanded, ensure_ascii=False).encode()))
    assert len(json.dumps(native, ensure_ascii=False).encode()) < len(json.dumps(expanded, ensure_ascii=False).encode())
    assert sizes["legacy"] > 0 and sizes["compact"] > 0  # Request reduction and runtime speed are separate measured facts.


@pytest.mark.parametrize("part,value", [("summary", "S2"), ("summary", "HTTP 요청을 보냈습니다."), ("unknown", "U99")])
def test_unknown_ids_and_free_fact_assertions_are_rejected_without_substitution(monkeypatch, part, value):
    prepared = prepare(); native = wire(prepared)
    if part == "summary": native["summary"]["text"] = value
    else: native["unknowns"] = [value]
    instance, calls = provider(monkeypatch, native)
    with pytest.raises(model.BriefingUnavailable) as error:
        model.generate_observation_briefing(instance, prepared)
    assert len(calls) == 1 and error.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"
    assert instance._runtime_identity is None


@pytest.mark.parametrize("question,reason", [
    ("등록 후보 A1과 O1의 목적 IP 10.77.30.20 연결은 어떤 기록으로 확인하나요?", "등록 주소의 역할을 확인하기 위한 자료입니다."),
    ("등록 후보 A1과 O1의 소스 IP 192.0.2.99 연결은 어떤 기록으로 확인하나요?", "등록 주소와 현재 신원을 구분해야 합니다."),
    ("O1과 과거 R1을 비교해 발생 시각 2030-01-01T00:00:00Z은 어떤 기록으로 확인하나요?", "과거 참고와 이번 관측을 구분해야 합니다."),
    ("합성 연락처의 신원은 어떤 자료로 확인하나요?", "연락처의 신원을 확인하기 위한 질문입니다."),
    ("O1 로그를 삭제할 수 있나요?", "현재 관측의 원천 자료를 확인하기 위한 질문입니다."),
])
def test_questions_cannot_invent_roles_addresses_times_or_unrelated_goals(question, reason):
    prepared = prepare(); value = output(prepared)
    index = 0 if "등록 후보" in question else 1
    value["questions"][index].update(question=question, reason=reason)
    with pytest.raises(model.BriefingUnavailable): model.validate_observation_briefing(value, prepared)


def test_web_fields_are_explicit_metadata_and_absence_is_not_inferred_from_banner():
    value = build(); value["observation"].update(source_scope="MANAGER_WEB_ACCESS_METADATA_ONLY", identity_basis="MANAGER_EVENT_AND_SOURCE_IDENTITY",
        manager_name="soc-wazuh-manager", agent_ip="10.77.30.20", decoder="soc-lab-python-http", http_method="HEAD", http_status=200)
    prepared = prepare(value); summary = output(prepared)["summary"]
    assert "HEAD" in summary and "200" in summary and "HTTP 요청을 보냈" not in summary
    value["observation"].update(http_method=None, http_status=None)
    assert "메서드는 미제공" in output(prepare(value))["summary"]


def test_masking_rebuilds_derived_choices_and_counts_the_actual_compact_request():
    value = build(); value["unknowns"][0]["text"] = "합성 연락처 synthetic@example.invalid의 신원은 미확인입니다."
    prepared = prepare(value)
    masking = prepared["context"]["ai_input_masking"]
    assert masking["token_count"] == 1 and masking["request_pii_count"] < 5
    assert "synthetic@example.invalid" not in json.dumps(model._generation_payload(prepared, "PREPARATION_ONLY"))
    model._validate_prepared(prepared)
    changed = deepcopy(prepared); changed["context"]["observation_grounding"]["summary_choices"][0]["text"] = "새로 지어낸 요약"
    with pytest.raises((model.BriefingUnavailable, SecurityInspectionRejected)): model._validate_prepared(changed)


def controller(tmp_path, monkeypatch):
    selected = work(); intelligence = build(selected)
    # These historical cache lifecycle regressions explicitly retain V1 while
    # the production default for a newly requested generation can advance.
    monkeypatch.setattr(ObservationBriefingService, "_new_generation_policy", lambda _self: model.OBS_SOURCE_GROUNDING_V1)
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", lambda _s, _provider, prepared: synthetic_result(prepared))
    def make(provider_session=lambda: nullcontext(object())):
        return ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=lambda _id: intelligence,
            review_directory=tmp_path, provider_session=provider_session)
    return selected, make


def review(controller, wid, draft):
    return controller.review(wid, SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT", reviewer="Synthetic analyst",
        reason="Synthetic exact-input review", corrected_summary=None, previous_review_id=None))


def test_generation_opt_in_and_verified_cache_restore_preserve_legacy_accept_until_requested(tmp_path, monkeypatch):
    selected, make = controller(tmp_path, monkeypatch); current = make(); wid = selected["work_id"]
    service, _ = current._service(wid); original_policy = service._new_generation_policy
    monkeypatch.setattr(service, "_new_generation_policy", lambda: None)
    old = current.generate(wid)["briefing_draft"]; review(current, wid, old)
    assert current.get(wid)["briefing_draft"]["input_sha256"] == old["input_sha256"]
    monkeypatch.setattr(service, "_new_generation_policy", original_policy)
    saved = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    def reject(prepared): raise SecurityInspectionRejected(audit(prepared["input_sha256"]))
    original_inspection = service._inspect_generation_input
    monkeypatch.setattr(service, "_inspect_generation_input", reject)
    with pytest.raises(SecurityInspectionRejected): current.generate(wid)
    assert saved == {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    assert current.get(wid)["briefing_draft"]["review_status"] == "ACCEPTED"
    monkeypatch.setattr(service, "_inspect_generation_input", original_inspection)
    new = current.generate(wid)["briefing_draft"]
    assert new["input_sha256"] != old["input_sha256"] and new["context_summary"]["grounding_policy"] == model.OBS_SOURCE_GROUNDING_V1
    review(current, wid, new)
    restored = make(None).get(wid)["briefing_draft"]
    assert restored["draft_sha256"] == new["draft_sha256"] and restored["review_status"] == "ACCEPTED"


def test_failed_new_generation_preserves_immutable_old_files_without_restoring_old_accept(tmp_path, monkeypatch):
    selected, make = controller(tmp_path, monkeypatch); current = make(); wid = selected["work_id"]
    old = current.generate(wid)["briefing_draft"]; review(current, wid, old)
    original_draft = next(tmp_path.glob("*.draft.json")).read_bytes()
    def fail(*_args): raise model.BriefingUnavailable("SYNTHETIC_NATIVE_OUTPUT_REJECTED")
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", fail)
    with pytest.raises(model.BriefingUnavailable): current.generate(wid)
    assert current.get(wid)["briefing_draft"] is None and make(None).get(wid)["briefing_draft"] is None
    assert next(tmp_path.glob("*.draft.json")).read_bytes() == original_draft


def test_generation_stays_exclusive_through_cache_commit_after_base_inflight_release(tmp_path, monkeypatch):
    selected, make = controller(tmp_path, monkeypatch); current = make(); wid = selected["work_id"]
    service, _ = current._service(wid); finish = service.cache.finish; seen = []
    def commit(attempt, draft):
        seen.append(not service._inflight and service._cache_generation_owner is not None)
        with pytest.raises(CaseBriefingBusy): service.generate(selected["context"]["subject_id"])
        finish(attempt, draft)
    monkeypatch.setattr(service.cache, "finish", commit)
    current.generate(wid)
    assert seen == [True] and service._cache_generation_owner is None and not service._inflight


def test_feedback_rebuilds_canonical_source_mode_and_keeps_all_basis_checks(feedback_system):
    system = feedback_system; wid = system.work["work_id"]
    draft = system.controller.get(wid)["briefing_draft"]
    assert draft["context_summary"]["grounding_policy"] in {model.OBS_SOURCE_GROUNDING_V1, model.OBS_SOURCE_GROUNDING_V2}
    current = system.service.get(wid)
    assert current["basis_status"] == "AVAILABLE" and current["candidate_writable"] is True
    result = system.service.create(wid, expected_revision=system.work["revision"], basis_sha256=current["basis_sha256"], kind="PLAYBOOK_UPDATE")
    assert result["candidates"][0]["binding_status"] == "CURRENT"
    assert result["candidates"][0]["record"]["input_sha256"] == draft["input_sha256"]
    system.work["investigation_checklist"]["items"][0]["answer"] = "같은 입력이지만 답변을 새로 정리했습니다."
    assert system.service.get(wid)["candidates"][0]["binding_status"] == "STALE"


@pytest.mark.parametrize("field", ["grounding_policy", "wire_format", "summary_mode", "questions_mode", "output_adapter"])
def test_feedback_rejects_inconsistent_canonical_mode_before_repreparing(feedback_system, monkeypatch, field):
    system = feedback_system; original = system.service.briefing_loader
    def wrong_mode(wid):
        value = original(wid); draft = value["briefing_draft"]
        draft["model_info"][field] = "SYNTHETIC_INVALID_MODE"
        draft["draft_sha256"] = improvements.canonical_draft_sha256(draft, allowed_case_ids={draft["case_id"]})
        return value
    system.service.briefing_loader = wrong_mode
    def forbidden(*_args, **_kwargs):
        pytest.fail("An inconsistent mode must be rejected before preparing a new input")
    monkeypatch.setattr(improvements, "prepare_observation_briefing", forbidden)
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "STALE" and current["candidate_writable"] is False and not system.store.list()
