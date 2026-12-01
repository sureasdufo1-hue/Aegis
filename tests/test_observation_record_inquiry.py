"""Synthetic inquiry contracts; no native inference, live source or action proof."""
import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime

import pytest
from test_auth_observation_briefing import intelligence as auth_intelligence
from test_canary_investigation_followup import context as canary_context
from test_observation_intelligence import build, work
from test_observation_source_grounding import provider

import analyzer.ai.observation_briefing as model
from dashboard.observation_intelligence import build_observation_intelligence

CONTRACT = model.READ_ONLY_RECORD_INQUIRY_V1


def elk(kind="web"):
    value = build()
    value["observation"].update(source_scope="ELK_WAZUH_ALERT_METADATA_ONLY", manager_name="soc-wazuh-manager",
        agent_id="001" if kind == "web" else "002", agent_name="soc-sensor" if kind == "web" else "soc-victim",
        rule_id="100102" if kind == "web" else "5710", native_level=10 if kind == "web" else 5,
        sid=9010001 if kind == "web" else None, rev=4 if kind == "web" else None,
        signature=None, protocol="tcp" if kind == "web" else None,
        timestamp="2026-11-28T14:05:20Z" if kind == "web" else None,
        elk_ingested_at="2026-11-28T14:05:22Z", source_declared_provenance="NOT_VERIFIED")
    if kind == "auth":
        value["observation"].update(dst_ip=None, dst_port=None)
        value["assets"] = value["related_cases"] = []
        value["references"] = value["references"][:1]
    return value


def prepare(kind="web", **kwargs):
    return model.prepare_observation_briefing(elk(kind), reviewed_knowledge=[],
        grounding_policy=model.OBS_SOURCE_GROUNDING_V2, question_contract=CONTRACT, **kwargs)


def wire(prepared):
    refs = model._choices(prepared["references"])
    targets = model._security_question_targets(prepared)
    result = {"summary": {"text": "S1", "evidence_refs": ["O1"]}, "unknowns": ["U1"]}
    for index, slot in enumerate(("context_question", "evidence_question")):
        result[slot] = {"target_id": targets[slot][0]["id"],
            "question": "현재 연결 후보의 범위를 구별할 수 있나요?" if index == 0 else "두 자료의 적용 범위를 구별할 수 있나요?",
            "investigation": {"record_type": "보존된 원천 경보와 수신 기록",
                              "correlate_by": "원 경보 식별자와 기록 시각을 대조",
                              "purpose": "원천 연결 후보와 확인되지 않은 범위를 구분"},
            "evidence_refs": refs[index]}
    return result


def public(prepared, native=None):
    native = native or wire(prepared)
    grounding = prepared["context"]["observation_grounding"]
    return {"summary": grounding["summary_choices"][0]["text"], "summary_refs": ["O1"],
            "questions": model._project_target_questions(native, prepared),
            "unknowns": [grounding["unknown_choices"][0]["text"]]}


def legacy_inputs():
    selected = work()
    selected["context"] = canary_context()
    canary = build_observation_intelligence(selected, asset_details=[], related_cases=[],
                                           now=datetime(2026, 12, 1, tzinfo=UTC))
    return [("legacy", build(), None), ("v1", build(), model.OBS_SOURCE_GROUNDING_V1),
            ("v2", build(), model.OBS_SOURCE_GROUNDING_V2), ("rich_auth", auth_intelligence(), None),
            ("canary", canary, model.OBS_SOURCE_GROUNDING_V2)]


# Captured before the implementation changed. Canonical JSON is the existing
# model._json encoder. Only Python fixture preparation ran: no pytest/native I/O.
FROZEN = {
    "legacy": ("9e5a060ed09499f929bb0e8bdcfc4fe15b4d9fa2f22c42d9836d82114f6497a9", "3be886f7a1f4b6f936f9ef002ad67e0940d699ca7e5001f0929fb4695cfaafe2", "8efcb6d0f30efb3bab9fd35058dd704bf1f345dabecba47d215c2ad4d0102a73", "b978b44379e253e22af59b6158fb2274e7a2882726a5b0686164e516bd2d6283"),
    "v1": ("fb9854de7109322f670aa7c502648d108b2fd23dc8ae951ddd82e9941bda15cc", "8ce58e423a0e88c8fca06f47be50e39632c3e6d821fb4bc156aba1eb11d64eb6", "7328cfbf4fb9066735714905e07a08a2b1a4536b1c4da9308ddab613e7c7882c", "d1f0abffb744d6d615b77e48c3a025d3d67b231ff6b859e46781c3a9160ceb92"),
    "v2": ("742f6c09d6d37483073b7bb568a2fe78a63a0bcf037c08f3467f363a923239c1", "900b32473b0429cf79915f1713caaa15606ac7f17ebf57b3ca08a566089015a6", "2eaf6e9ce62655eef0a8f9c63a4900890fa595792d61759daf6f3d887bb3f59b", "a21a378e0fb20ecceee24b75c8ba41583dec6559f0e66cecd61307515f7e6bef"),
    "rich_auth": ("dfac6af581bd7cc3b71014d8f0617575da5cbf3164a1026e020d207435fa196d", "70f8eb7fd63d4d85c60e0abe46eba048c940976fc5ff2d21060b4a5cdbca251b", "e31db0eb6478511c1ca0caf807a06a914898cacdfdefc11f728efe7480b93ab5", "ba297018f5b5efe64a852b73b5dd990efd4992d0bffc03384c09255ed4ed50ed"),
    "canary": ("e06b9e8e6a5df70dac5e327e266bbd19446c5e8d24193293271ea9741d844b84", "951475dee49668ab3e92a1d11b2e06104fd647f3d779bc757488b8396699c720", "18fff3aff2f425c594beb8c53974ad7e1aa48e2658561b9b9f1fe14b0a692074", "14b05478fa432d7367efc69159182d47ba79c2f2699abfbe4197a0f0b76602e7"),
}


def test_legacy_prepared_system_schema_payload_hashes_are_byte_identical():
    def digest(value):
        return hashlib.sha256(model._json(value).encode()).hexdigest()
    for name, value, policy in legacy_inputs():
        prepared = model.prepare_observation_briefing(value, reviewed_knowledge=[], grounding_policy=policy)
        system, schema = model._generation_contract(prepared)
        actual = (prepared["input_sha256"], hashlib.sha256(system.encode()).hexdigest(), digest(schema),
                  digest(model._generation_payload(prepared, "PREPARATION_ONLY")))
        assert actual == FROZEN[name], name
        assert "question_contract" not in prepared["context"]


@pytest.mark.parametrize("kind", ["auth", "web"])
def test_opt_in_hash_schema_prompt_and_native_text_projection(kind, monkeypatch):
    prepared = prepare(kind)
    legacy = model.prepare_observation_briefing(elk(kind), reviewed_knowledge=[], grounding_policy=model.OBS_SOURCE_GROUNDING_V2)
    assert prepared["input_sha256"] != legacy["input_sha256"]
    payload = model._generation_payload(prepared, "PREPARATION_ONLY")
    prompt = json.loads(payload["prompt"])
    assert prompt["question_contract"] == CONTRACT and prepared["context"]["question_contract"] == CONTRACT
    assert all(key not in prompt for key in ("investigation_guidance", "question_focus", "response_template"))
    assert payload["options"]["num_ctx"] == 8192 and payload["options"]["num_predict"] == 900
    schema = payload["format"]["properties"]["context_question"]
    assert set(schema["properties"]) == {"question", "investigation", "evidence_refs", "target_id"}
    assert schema["properties"]["question"]["maxLength"] == 80
    assert "등록 후보" not in schema["properties"]["question"]["pattern"]
    if kind == "auth":
        assert "보조" not in prompt["inquiry_tasks"]["evidence_question"]["goal"]
        assert prompt["inquiry_tasks"]["provided_key_availability"]["timestamp"] is False
    original = wire(prepared)
    instance, calls = provider(monkeypatch, original)
    result = model.generate_observation_briefing(instance, prepared)
    assert len(calls) == 1 and result["model_info"]["question_contract"] == CONTRACT
    assert json.loads(result["raw_output"]) == original
    for projected, slot in zip(result["briefing"]["questions"], ("context_question", "evidence_question"), strict=True):
        assert projected["question"] == original[slot]["question"]
        assert projected["investigation"] == {"contract": CONTRACT, **original[slot]["investigation"]}
        assert projected["reason"] == original[slot]["investigation"]["purpose"]


@pytest.mark.parametrize("field", ["record_type", "correlate_by", "purpose"])
@pytest.mark.parametrize("text", [
    "미제공 주소 192.0.2.199의 자료", "원천 시각 2035-01-01T00:00:00Z의 자료",
    "인용하지 않은 K9 관련 기록", "이 기록을 삭제해 주세요", "HTTP 요청을 수행했습니다",
])
def test_existing_source_role_time_reference_and_operation_guards_cover_each_part(field, text):
    prepared = prepare()
    value = public(prepared)
    value["questions"][0]["investigation"][field] = text
    value["questions"][0]["reason"] = value["questions"][0]["investigation"]["purpose"]
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, prepared)


@pytest.mark.parametrize("question", [
    "원 기록을 확인하나요? 다른 자료도 확인하나요?",
    "자료가 존재합니다. 어떤 자료를 대조하나요?", "원 자료를 확인합니다.",
])
def test_one_natural_question_without_legacy_word_order(question):
    prepared = prepare()
    value = public(prepared)
    model.validate_observation_briefing(value, prepared)
    value["questions"][0]["question"] = question
    with pytest.raises(model.BriefingUnavailable, match="INQUIRY_QUESTION_INVALID"):
        model.validate_observation_briefing(value, prepared)


def test_markers_and_exact_alias_cannot_be_removed_or_added_to_an_old_contract():
    prepared = prepare()
    value = public(prepared)
    changed = deepcopy(value)
    changed["questions"][0]["reason"] = "서로 다른 검토 사유를 붙여 쓰는 문장"
    with pytest.raises(model.BriefingUnavailable, match="PURPOSE_ALIAS_INVALID"):
        model.validate_observation_briefing(changed, prepared)
    changed = deepcopy(value)
    changed["questions"][0].pop("investigation")
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(changed, prepared)
    legacy = model.prepare_observation_briefing(elk(), reviewed_knowledge=[], grounding_policy=model.OBS_SOURCE_GROUNDING_V2)
    with pytest.raises(model.BriefingUnavailable):
        model.validate_observation_briefing(value, legacy)
    changed = deepcopy(prepared)
    changed["context"].pop("question_contract")
    with pytest.raises(model.BriefingUnavailable):
        model._validate_prepared(changed)


@pytest.mark.parametrize("field,text", [("purpose", "source metadata only"), ("record_type", "원천 漢 기록"),
                                       ("correlate_by", "시각\n식별정보"), ("purpose", "가"*161),
                                       ("record_type", "api_key=CANARY_SYNTHETIC_SECRET_ONLY")])
def test_exported_validator_is_bounded_safe_and_never_repairs(field, text):
    value = public(prepare())["questions"][0]["investigation"]
    value[field] = text
    before = deepcopy(value)
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_RECORD_INQUIRY_INVALID"):
        model.validate_record_inquiry(value)
    assert value == before


def test_contract_is_not_silently_enabled_for_rich_auth_canary_or_wrong_grounding():
    for _name, value, policy in legacy_inputs():
        with pytest.raises(model.BriefingUnavailable, match="QUESTION_CONTRACT_INVALID"):
            model.prepare_observation_briefing(value, reviewed_knowledge=[], grounding_policy=policy,
                                               question_contract=CONTRACT)


@pytest.mark.parametrize("text", ["metadata only", " 원천 경보 기록", "원천 경보 기록 "])
def test_native_string_schema_no_longer_admits_known_local_predicate_mismatches(text):
    # Concrete old schema/local mismatches, not a claim about the private
    # rejected native response whose text was not retained.
    old_pattern = r"^[가-힣A-Za-z0-9 .,:?/_()+-]{6,160}$"
    assert re.fullmatch(old_pattern, text)
    value = public(prepare())["questions"][0]["investigation"]
    value["record_type"] = text
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_RECORD_INQUIRY_INVALID"):
        model.validate_record_inquiry(value)
    schema = model._generation_payload(prepare(), "PREPARATION_ONLY")["format"]
    for slot in ("context_question", "evidence_question"):
        parts = schema["properties"][slot]["properties"]["investigation"]["properties"]
        assert all(re.fullmatch(part["pattern"], text) is None for part in parts.values())


@pytest.mark.parametrize("text", ["Manager 경보 기록", "원천 경보 기록", "기록 시각과 Agent 식별자"])
def test_native_and_local_inquiry_language_boundary_allow_mixed_ascii_and_korean(text):
    value = public(prepare())["questions"][0]["investigation"]
    for field in ("record_type", "correlate_by", "purpose"):
        value[field] = text
    assert model.validate_record_inquiry(value) is value
    # Stored/public text keeps the broader original predicate. New native wire
    # intentionally requires a Korean first character and tighter length caps.
    assert bool(re.fullmatch(model.RECORD_INQUIRY_TEXT_PATTERN, text)) == bool(re.match(r"[가-힣]", text))


@pytest.mark.parametrize("text", ["What record is needed?", " 원천 기록을 확인할까요?", "원천 기록을 확인할까요? 더 확인할까요?"])
def test_native_question_pattern_requires_korean_trim_and_only_one_final_question_mark(text):
    if text.count("?") == 1:
        assert re.fullmatch(r"^[가-힣A-Za-z0-9 .,:/_()+-]{5,159}\?$", text)
    assert re.fullmatch(model.RECORD_INQUIRY_QUESTION_PATTERN, text) is None
    value = public(prepare())
    value["questions"][0]["question"] = text
    with pytest.raises(model.BriefingUnavailable, match="INQUIRY_QUESTION_INVALID"):
        model.validate_observation_briefing(value, prepare())


def test_native_question_language_pattern_preserves_mixed_ascii_and_korean():
    text = "수집 Agent 기록으로 관측 시각을 대조할까요?"
    assert re.fullmatch(model.RECORD_INQUIRY_QUESTION_PATTERN, text)
    public_text = "Agent 기록으로 관측 시각을 대조할까요?"
    assert re.fullmatch(model.RECORD_INQUIRY_QUESTION_PATTERN, public_text) is None
    prepared = prepare("auth")
    value = public(prepared)
    value["questions"][0]["question"] = public_text
    model.validate_observation_briefing(value, prepared)


@pytest.mark.parametrize("slot", ["context_question", "evidence_question"])
@pytest.mark.parametrize("field,cap", [("record_type", 64), ("correlate_by", 80), ("purpose", 64), ("question", 80)])
def test_each_native_pattern_alone_bounds_length_and_requires_korean_first(slot, field, cap):
    schema = model._generation_payload(prepare(), "PREPARATION_ONLY")["format"]["properties"][slot]["properties"]
    specification = schema["question"] if field == "question" else schema["investigation"]["properties"][field]
    pattern = specification["pattern"]
    final = "?" if field == "question" else "다"
    def make(size):
        return "가" + "나" * (size - 2) + final
    assert specification["minLength"] == 6 and specification["maxLength"] == cap
    assert re.fullmatch(pattern, make(6)) and re.fullmatch(pattern, make(cap))
    assert re.fullmatch(pattern, make(5)) is None
    assert re.fullmatch(pattern, make(cap + 1)) is None
    assert re.fullmatch(pattern, make(500)) is None
    assert re.fullmatch(pattern, "A" + make(6)[1:]) is None
    assert re.fullmatch(pattern, " " + make(6)[1:]) is None
    assert re.fullmatch(pattern, make(6) + " ") is None
    assert "*" not in pattern and "+" not in re.sub(r"\[[^]]+\]", "CLASS", pattern)
