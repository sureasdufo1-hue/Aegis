"""Synthetic V2 protocol diagnostics; no native inference or service execution."""
import hashlib
import json
import re
from copy import deepcopy

import pytest
from test_auth_observation_briefing import intelligence as auth_intelligence
from test_observation_briefing import output
from test_observation_intelligence import build, work
from test_observation_source_grounding import provider, wire

import analyzer.ai.observation_briefing as model


@pytest.fixture(autouse=True)
def no_implicit_knowledge(monkeypatch):
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))


def prepare(policy=model.OBS_SOURCE_GROUNDING_V2, intelligence=None):
    return model.prepare_observation_briefing(intelligence or build(), reviewed_knowledge=[], grounding_policy=policy)


def test_v1_auth_constants_and_payload_contracts_are_unchanged():
    frozen = {"SYSTEM": "3be886f7a1f4b6f936f9ef002ad67e0940d699ca7e5001f0929fb4695cfaafe2",
        "AUTH_SYSTEM": "70f8eb7fd63d4d85c60e0abe46eba048c940976fc5ff2d21060b4a5cdbca251b",
        "OBS_COMPACT_SYSTEM": "8ce58e423a0e88c8fca06f47be50e39632c3e6d821fb4bc156aba1eb11d64eb6"}
    for name, digest in frozen.items(): assert hashlib.sha256(getattr(model, name).encode()).hexdigest() == digest
    assert model.VERSION == "observation-investigation-briefing-ko-v1"
    before = prepare(model.OBS_SOURCE_GROUNDING_V1)
    payload = model._generation_payload(before, "qwen2.5:7b-instruct-q4_K_M")
    prompt = json.loads(payload["prompt"])
    assert set(prompt) == {"facts", "refs", "unknowns"} and "summary_choices" in prompt["facts"]
    assert payload["system"] == model.OBS_COMPACT_SYSTEM
    assert payload["format"]["properties"]["context_question"]["properties"]["question"]["pattern"] == r"\?$"
    assert [row["id"] for row in prompt["refs"]] == [row["id"] for row in before["references"]]
    prepare()  # A separate request cannot change V1's preparation or encoder.
    assert prepare(model.OBS_SOURCE_GROUNDING_V1) == before
    assert model._generation_payload(before, "qwen2.5:7b-instruct-q4_K_M") == payload
    auth = auth_intelligence()
    assert model.prepare_observation_briefing(auth, reviewed_knowledge=[]) == prepare(intelligence=auth)


@pytest.mark.parametrize("ending", ["확인하나요?", "확인할까요?", "확인할 수 있습니까?", "확인한 내용은 무엇인가요?", "연결 근거는 어디인가요?"])
def test_v2_prompt_schema_and_validator_accept_the_same_korean_form(ending):
    prepared = prepare(); value = output(prepared)
    question = "등록 후보 A1과 O1의 src_ip 10.77.30.20 연결을 어떤 기록으로 " + ending
    value["questions"][0]["question"] = question
    schema = model._generation_payload(prepared, "PREPARATION_ONLY")["format"]
    pattern = schema["properties"]["context_question"]["properties"]["question"]["pattern"]
    assert pattern == model.context_question_pattern_v2(prepared["context"], prepared["references"])
    assert re.fullmatch(pattern, question)
    assert model.validate_observation_briefing(value, prepared) == value


@pytest.mark.parametrize("slot,change,code", [
    (0, lambda row: row.update(extra="NEVER_RETURN_THIS_TEXT"), "QUESTION_SHAPE_INVALID"),
    (0, lambda row: row.update(question=7), "QUESTION_TEXT_INVALID"),
    (0, lambda row: row.update(reason="x"), "REASON_LENGTH_INVALID"),
    (0, lambda row: row.update(evidence_refs=["O1"]), "EVIDENCE_BINDING_INVALID"),
    (0, lambda row: row.update(question=" " + row["question"]), "QUESTION_WHITESPACE_INVALID"),
    (0, lambda row: row.update(question=row["question"].replace("확인하나요?", "확인합니다?")), "QUESTION_ENDING_INVALID"),
    (0, lambda row: row.update(question="등록 후보 A1과 O1의 소스 IP 10.77.30.20 연결을 어떻게 확인하나요?"), "READ_MATERIAL_MISSING"),
    (0, lambda row: row.update(question="등록 후보 A1과 O1의 소스 IP 10.77.30.20은 어떤 자료에 있나요?"), "QUERY_VERB_MISSING"),
    (0, lambda row: row.update(question="확인하려면 등록 후보 A1과 O1의 소스 IP 10.77.30.20 자료가 보이나요?"), "FORMAL_ORDER_INVALID"),
    (0, lambda row: row.update(reason="제공되지 않은 R9 기록과 비교하는 질문입니다."), "UNREFERENCED_ALIAS"),
    (0, lambda row: row.update(reason="기록을 삭제할 수 있나요?"), "ACTION_REQUEST_FORBIDDEN"),
    (0, lambda row: row.update(question=row["question"].replace("src_ip", "dst_ip")), "CANDIDATE_FIELD_ROLE_CONFLICT"),
    (0, lambda row: row.update(question=row["question"].replace("10.77.30.20", "192.0.2.99")), "CANDIDATE_ADDRESS_INVALID"),
    (1, lambda row: row.update(question="연락처 신원은 어떤 기록으로 확인하나요?", reason="연락처의 실제 신원을 확인하는 질문입니다."), "EVIDENCE_ROLE_INVALID"),
    (1, lambda row: row.update(question="과거 R1과 O1의 192.0.2.99 자료는 어떤 기록으로 대조하나요?"), "ADDRESS_NOT_PROVIDED"),
    (1, lambda row: row.update(question="과거 R1과 O1의 2030-01-01T00:00:00Z 자료는 어떤 기록으로 대조하나요?"), "TIME_NOT_PROVIDED_OR_ROLE_INVALID"),
    (1, lambda row: row.update(reason="과거와 O1을 구분하지만 HTTP 요청을 보냈습니다."), "UNSUPPORTED_HTTP_REQUEST_CLAIM"),
    (1, lambda row: row.update(reason="과거와 이번 O1의 요청자 IP 기록을 구분하는 질문입니다."), "UNSUPPORTED_ENDPOINT_ROLE"),
])
def test_v2_diagnostic_is_exact_slot_and_finite_code_without_question_content(slot, change, code):
    prepared = prepare(); value = output(prepared); change(value["questions"][slot])
    before = deepcopy(value)
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    name = "CONTEXT_QUESTION" if slot == 0 else "EVIDENCE_QUESTION"
    assert rejected.value.question_diagnostic == {"schema_version": 1, "scope": "OBSERVATION_QUESTION_VALIDATION_ONLY", "question_slot": name, "reason_code": code}
    assert str(rejected.value) == "OBSERVATION_V2_" + name + "_" + code and value == before
    assert "NEVER_RETURN_THIS_TEXT" not in str(rejected.value)


def test_v2_native_failure_preserves_only_fixed_diagnostic_and_never_rewrites_question(monkeypatch):
    prepared = prepare(); native = wire(prepared)
    native["evidence_question"]["question"] = "자료를 확인합니다?"
    instance, calls = provider(monkeypatch, native)
    with pytest.raises(model.BriefingUnavailable) as rejected: model.generate_observation_briefing(instance, prepared)
    failure = rejected.value.failure_metadata
    assert len(calls) == 1 and failure["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"
    assert failure["question_diagnostic"]["question_slot"] == "EVIDENCE_QUESTION"
    assert failure["question_diagnostic"]["reason_code"] == "QUESTION_ENDING_INVALID"
    assert "자료를 확인합니다" not in json.dumps(failure, ensure_ascii=False)


def test_v2_reference_projection_preserves_registered_knowledge_and_declares_omissions(record_property):
    intelligence = build()
    for index in (2, 3):
        intelligence["references"].append({"id": f"R{index}", "kind": "RELATED_HISTORICAL_CASE", "label": "Synthetic omitted history",
            "sha256": str(index) * 64, "hash_scope": "SYNTHETIC", "text": "과거 기록이며 현재 관측의 사실이 아닙니다."})
    knowledge = [{"id": f"D{index}", "kind": "REVIEWED_KNOWLEDGE", "label": "Synthetic reviewed knowledge", "sha256": "d" * 64,
        "hash_scope": "REVIEWED_DOCUMENT_BYTES", "text": "## 한계·읽기 전용 다음 조사\n참고 교훈과 이번 관측은 별도입니다.",
        "chunk_id": f"synthetic-{index}", "source_version": "SYNTHETIC", "access_scope": "SYNTHETIC",
        "use": "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"} for index in (1, 2)]
    v1 = model.prepare_observation_briefing(intelligence, reviewed_knowledge=knowledge, grounding_policy=model.OBS_SOURCE_GROUNDING_V1)
    v2 = model.prepare_observation_briefing(intelligence, reviewed_knowledge=knowledge, grounding_policy=model.OBS_SOURCE_GROUNDING_V2)
    assert v1["references"] == v2["references"]
    payload = model._generation_payload(v2, "qwen2.5:7b-instruct-q4_K_M"); prompt = json.loads(payload["prompt"])
    scope = model.v2_input_reference_scope(v2["references"])
    assert {"D1", "D2"}.issubset(scope["included_reference_ids"]) and {"R2", "R3"}.issubset(scope["omitted_reference_ids"])
    assert [row["id"] for row in prompt["refs"]] == scope["included_reference_ids"]
    first, second = model._choices(v2["references"])
    assert prompt["question_reference_contract"] == {"context_question": first, "evidence_question": second}
    assert "omitted_reference_ids" not in prompt["reference_scope"]
    assert all(alias not in json.dumps(prompt, ensure_ascii=False) for alias in scope["omitted_reference_ids"])
    assert {"R2", "R3"}.issubset({row["id"] for row in v2["references"]})
    assert "summary_choices" not in prompt["facts"] and prompt["facts"]["summary_choice_ids"] == ["S1"]
    for name, prepared in (("v1", v1), ("v2", v2)):
        body = json.dumps(model._generation_payload(prepared, "qwen2.5:7b-instruct-q4_K_M"), allow_nan=False).encode()
        record_property(name + "_same_context_request_body_bytes", len(body))
    assert v1["input_sha256"] != v2["input_sha256"]  # Binding change, not a model-speed assertion.


def test_v2_pattern_has_its_own_finite_upper_bound_independent_of_schema_maxlength():
    prepared = prepare(); schema = model._generation_payload(prepared, "PREPARATION_ONLY")["format"]
    pattern = schema["properties"]["context_question"]["properties"]["question"]["pattern"]
    field = prepared["context"]["observation_grounding"]["candidate_link_targets"][0]["observation_field"]
    maximal = "가" * (56 - 30 - len(field)) + field + "나" * 30 + "메타데이터" + "다" * 12 + "확인" + "라" * 12 + "무엇인가요?"
    assert model.QUESTION_MAX_CHARS_V2 == 93 and len(maximal) == model.QUESTION_MAX_CHARS_V2
    assert re.fullmatch(pattern, maximal) and not re.fullmatch(pattern, "가" + maximal)
    assert "*" not in pattern and not re.search(r"\][*+]", pattern)
    assert schema["properties"]["context_question"]["properties"]["question"]["maxLength"] == len(maximal)
    assert schema["properties"]["evidence_question"]["properties"]["reason"]["maxLength"] == 60
    assert model._generation_payload(prepared, "PREPARATION_ONLY")["options"]["num_predict"] == 640


@pytest.mark.parametrize("field,length,code", [("question", 94, "QUESTION_LENGTH_INVALID"), ("reason", 61, "REASON_LENGTH_INVALID")])
def test_v2_long_text_is_rejected_with_finite_cause_and_never_shortened(field, length, code):
    prepared = prepare(); value = output(prepared)
    value["questions"][0][field] = "가" * length
    before = deepcopy(value)
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == code and value == before


@pytest.mark.parametrize("character", ['"', "\\", "\t", "\r", "\n", "\x00", "\x1f"], ids=["quote", "backslash", "tab", "cr", "lf", "nul", "unit-separator"])
def test_v2_question_pattern_excludes_json_delimiters_and_controls(character):
    prepared = prepare(); question = output(prepared)["questions"][0]["question"]
    assert re.fullmatch(model.QUESTION_PATTERN_V2, question)
    invalid = question.replace("기록", "기록" + character, 1)
    assert not re.fullmatch(model.QUESTION_PATTERN_V2, invalid)
    assert model.QUESTION_MAX_CHARS_V2 == 93


@pytest.mark.parametrize("raw,code", [("{", "OBSERVATION_V2_WIRE_JSON_INVALID"),
    ('{"summary":{},"summary":{}}', "OBSERVATION_V2_WIRE_JSON_CONTRACT_INVALID"),
    ('{"value":NaN}', "OBSERVATION_V2_WIRE_JSON_CONTRACT_INVALID")])
def test_v2_parse_failures_are_fixed_content_free_codes(monkeypatch, raw, code):
    prepared = prepare(); instance, calls = provider(monkeypatch, wire(prepared)); request = instance._request_json
    def malformed(path, **kwargs):
        result = request(path, **kwargs); result["response"] = raw
        return result
    monkeypatch.setattr(instance, "_request_json", malformed)
    with pytest.raises(model.BriefingUnavailable) as rejected: model.generate_observation_briefing(instance, prepared)
    failure = rejected.value.failure_metadata
    assert len(calls) == 1 and failure["reason_code"] == code
    assert failure["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"
    assert "response" not in failure and "position" not in failure and "question_diagnostic" not in failure


@pytest.mark.parametrize("error_type,code", [(NameError, "OBSERVATION_V2_WIRE_NAME_INVALID"), (KeyError, "OBSERVATION_V2_WIRE_KEY_INVALID"),
    (TypeError, "OBSERVATION_V2_WIRE_TYPE_INVALID"), (UnicodeError, "OBSERVATION_V2_WIRE_UNICODE_INVALID"),
    (ValueError, "OBSERVATION_V2_WIRE_VALUE_INVALID")])
def test_v2_exact_builtin_errors_never_reflect_exception_content(monkeypatch, error_type, code):
    prepared = prepare(); instance, _calls = provider(monkeypatch, wire(prepared))
    def unavailable(*_args, **_kwargs): raise error_type("PRIVATE_EXCEPTION_CONTENT_MUST_NOT_BE_RETAINED")
    monkeypatch.setattr(model, "native_performance", unavailable)
    with pytest.raises(model.BriefingUnavailable) as rejected: model.generate_observation_briefing(instance, prepared)
    failure = rejected.value.failure_metadata
    assert failure["reason_code"] == code and "PRIVATE_EXCEPTION_CONTENT" not in json.dumps(failure)


def test_legacy_v1_parse_error_retains_its_existing_generic_reason(monkeypatch):
    prepared = prepare(model.OBS_SOURCE_GROUNDING_V1); instance, _calls = provider(monkeypatch, wire(prepared)); request = instance._request_json
    def malformed(path, **kwargs):
        result = request(path, **kwargs); result["response"] = "{"
        return result
    monkeypatch.setattr(instance, "_request_json", malformed)
    with pytest.raises(model.BriefingUnavailable) as rejected: model.generate_observation_briefing(instance, prepared)
    assert rejected.value.failure_metadata["reason_code"] == "OBSERVATION_OUTPUT_OR_TRANSPORT_INVALID"


@pytest.mark.parametrize("foreign", ["漢", "あ", "ア", '"', "\\", "\t", "\x00"], ids=["cjk", "hiragana", "katakana", "quote", "backslash", "tab", "nul"])
def test_v2_positive_question_and_reason_grammar_rejects_foreign_and_json_control_characters(foreign):
    prepared = prepare(); value = output(prepared)
    question = value["questions"][0]["question"]
    reason = value["questions"][0]["reason"]
    assert re.fullmatch(model.QUESTION_PATTERN_V2, question) and re.fullmatch(model.REASON_PATTERN_V2, reason)
    assert not re.fullmatch(model.QUESTION_PATTERN_V2, question.replace("기록", "기록" + foreign, 1))
    assert not re.fullmatch(model.REASON_PATTERN_V2, "자료" + foreign + "의 구분이 필요합니다.")


def test_v2_reason_pattern_independently_enforces_six_to_sixty_supported_characters():
    maximal = "A" * 12 + "가" + "나" * 47
    minimal = "가" + "나" * 5
    assert len(maximal) == 60 and re.fullmatch(model.REASON_PATTERN_V2, maximal)
    assert re.fullmatch(model.REASON_PATTERN_V2, minimal)
    assert not re.fullmatch(model.REASON_PATTERN_V2, "A" + maximal)
    assert not re.fullmatch(model.REASON_PATTERN_V2, minimal[:-1])
    assert re.fullmatch(model.REASON_PATTERN_V2, "a" * 60)  # The post-validator, not ordering grammar, requires Hangul.


@pytest.mark.parametrize("field,value,code", [
    ("question", "source metadata only?", "QUESTION_HANGUL_MISSING"),
    ("question", "원천 漢 기록으로 확인하나요?", "QUESTION_FOREIGN_SCRIPT_INVALID"),
    ("question", "원천 あ 기록으로 확인하나요?", "QUESTION_FOREIGN_SCRIPT_INVALID"),
    ("question", "원천 기록으로\t확인하나요?", "QUESTION_CHARSET_INVALID"),
    ("reason", "source metadata only", "REASON_HANGUL_MISSING"),
    ("reason", "원천 漢 기록의 차이를 구분합니다.", "REASON_FOREIGN_SCRIPT_INVALID"),
    ("reason", "원천 기록의\t차이를 구분합니다.", "REASON_CHARSET_INVALID"),
])
def test_v2_language_diagnostics_do_not_infer_or_store_the_failed_native_text(field, value, code):
    prepared = prepare(); draft = output(prepared); draft["questions"][0][field] = value
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(draft, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == code
    assert value not in json.dumps(rejected.value.question_diagnostic, ensure_ascii=False)


def test_v2_positive_grammar_can_represent_source_aliases_field_names_and_ipv6():
    question = "등록 후보 A1과 O1의 dst_ip 2001:db8::20 연결은 어떤 자료로 확인하나요?"
    assert re.fullmatch(model.QUESTION_PATTERN_V2, question)
    assert re.fullmatch(model.REASON_PATTERN_V2, "등록 주소와 O1의 수집시점(보존) 정보를 구분합니다.")
    assert "첫 질문에서 연결 대상의 observation_field 값을 그대로 명시한다" in model.OBS_COMPACT_SYSTEM_V2


@pytest.mark.parametrize("field,code", [("question", "QUESTION_SANITIZER_REJECTED"), ("reason", "REASON_SANITIZER_REJECTED")])
def test_v2_sanitizer_rejection_has_its_own_fixed_code(monkeypatch, field, code):
    prepared = prepare(); value = output(prepared); target = value["questions"][0][field]; original = model._korean
    monkeypatch.setattr(model, "_korean", lambda text, minimum, maximum: False if text == target else original(text, minimum, maximum))
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == code


@pytest.mark.parametrize("reason", ["가" * 49, "나" * 60, "A" * 12 + "가" * 48])
def test_v2_reason_allows_full_advertised_korean_and_mixed_length_without_prefix_ordering(reason):
    prepared = prepare(); value = output(prepared); value["questions"][0]["reason"] = reason
    assert re.fullmatch(model.REASON_PATTERN_V2, reason)
    assert model.validate_observation_briefing(value, prepared) == value


def test_v2_ascii_only_reason_is_rejected_by_hangul_guard_even_when_grammar_fits():
    prepared = prepare(); value = output(prepared); value["questions"][0]["reason"] = "a" * 60
    assert re.fullmatch(model.REASON_PATTERN_V2, value["questions"][0]["reason"])
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == "REASON_HANGUL_MISSING"


def test_v2_explicit_field_binding_does_not_require_redundant_address_label_word():
    prepared = prepare(); value = output(prepared)
    target = prepared["context"]["observation_grounding"]["candidate_link_targets"][0]
    value["questions"][0].update(question=f"등록 후보 {target['reference_id']}과 O1의 {target['observation_field']} {target['address']} 연결은 어떤 기록으로 확인하나요?",
        reason="두 기록의 관측 차이를 구분해야 합니다.")
    assert not re.search(r"주소|자산", value["questions"][0]["question"] + value["questions"][0]["reason"])
    assert model.validate_observation_briefing(value, prepared) == value
    wrong = deepcopy(value)
    other_role = "dst_ip" if target["observation_field"] != "dst_ip" else "src_ip"
    wrong["questions"][0]["question"] = wrong["questions"][0]["question"].replace(target["observation_field"], other_role)
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(wrong, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == "CANDIDATE_FIELD_ROLE_CONFLICT"


def test_legacy_role_label_requirement_is_unchanged_without_v2_opt_in():
    prepared = prepare(model.OBS_SOURCE_GROUNDING_V1); value = output(prepared)
    target = prepared["context"]["observation_grounding"]["candidate_link_targets"][0]
    value["questions"][0].update(question=f"등록 후보 {target['reference_id']}과 O1의 {target['observation_field']} {target['address']} 연결은 어떤 기록으로 확인하나요?",
        reason="두 기록의 관측 차이를 구분해야 합니다.")
    with pytest.raises(model.BriefingUnavailable, match="OBSERVATION_AUTH_QUESTION_ROLE_INVALID"):
        model.validate_observation_briefing(value, prepared)


def test_v2_context_schema_requires_the_actual_cited_field_before_material():
    prepared = prepare(); first, _second = model._choices(prepared["references"])
    target = prepared["context"]["observation_grounding"]["candidate_link_targets"][0]
    pattern = model._generation_payload(prepared, "PREPARATION_ONLY")["format"]["properties"]["context_question"]["properties"]["question"]["pattern"]
    question = f"등록 후보 {target['reference_id']}과 O1의 {target['observation_field']} {target['address']} 기록으로 연결을 확인하나요?"
    assert target["reference_id"] in first and re.fullmatch(pattern, question)
    other = "dst_ip" if target["observation_field"] != "dst_ip" else "src_ip"
    assert not re.fullmatch(pattern, question.replace(target["observation_field"], other))
    assert not re.fullmatch(pattern, question.replace(target["observation_field"], "소스 IP"))
    empty = build(details=[]); none = prepare(intelligence=empty)
    assert model.context_question_pattern_v2(none["context"], none["references"]) == model.QUESTION_PATTERN_V2


@pytest.mark.parametrize("question,code", [
    ("등록 후보 A1과 O1 기록의 연결은 어떤 자료로 확인하나요?", "CANDIDATE_FIELD_ROLE_MISSING"),
    ("등록 후보 A1과 O1의 dst_ip 10.77.30.20 기록으로 연결을 확인하나요?", "CANDIDATE_FIELD_ROLE_CONFLICT"),
])
def test_v2_missing_or_conflicting_role_is_diagnosed_before_derived_pattern(question, code):
    prepared = prepare(); value = output(prepared); value["questions"][0].update(question=question, reason="관측 기록의 연결을 구분해야 합니다.")
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == code


def test_v2_uncited_candidate_cannot_lend_its_address_to_the_cited_candidate():
    prepared = prepare(); first, _second = model._choices(prepared["references"])
    targets = prepared["context"]["observation_grounding"]["candidate_link_targets"]
    targets.append({"reference_id": "A2", "asset_id": "synthetic-other", "observation_field": "dst_ip", "address": "10.77.20.20"})
    question = {"question": "등록 후보 A1과 O1의 src_ip 10.77.20.20 기록으로 연결을 확인하나요?",
        "reason": "관측 기록의 연결을 구분해야 합니다.", "evidence_refs": first}
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model._v2_question(question, first, prepared, slot="CONTEXT_QUESTION")
    assert rejected.value.question_diagnostic["reason_code"] == "CANDIDATE_ADDRESS_INVALID"


@pytest.mark.parametrize("alias,prefix", [
    ("R1", "과거 R1과 선택 O1"), ("H1", "수집 시점 H1과 사건 시점 O1"),
    ("D1", "교훈 D1과 선택 O1"), ("K1", "공개 K1과 O1 자산 영향"),
])
def test_v2_evidence_pattern_requires_only_the_actual_source_role_anchor_and_has_finite_93_bound(alias, prefix):
    references = [{"id": "O1"}, {"id": alias}]
    pattern = model.evidence_question_pattern_v2(references)
    question = prefix + "의 차이는 어떤 기록으로 비교하나요?"
    assert re.fullmatch(pattern, question)
    assert not re.fullmatch(pattern, question.replace(alias, "R9"))
    maximal = prefix + "가" * (56 - len(prefix)) + "메타데이터" + "나" * 12 + "비교" + "다" * 12 + "무엇인가요?"
    assert len(maximal) == model.QUESTION_MAX_CHARS_V2 == 93
    assert re.fullmatch(pattern, maximal) and not re.fullmatch(pattern, maximal.replace("메타데이터", "가메타데이터"))
    assert "*" not in pattern and not re.search(r"\][*+]", pattern)
    assert model.evidence_question_pattern_v2([{"id": "O1"}]) == model.QUESTION_PATTERN_V2


def test_v2_evidence_source_role_anchor_and_comparison_verb_align_with_existing_source_guards():
    prepared = prepare(); value = output(prepared)
    value["questions"][1].update(question="과거 R1과 선택 O1의 시각 차이는 어떤 기록으로 비교하나요?",
        reason="과거 자료를 이번 관측의 사실로 옮기지 않기 위한 질문입니다.")
    assert model.validate_observation_briefing(value, prepared) == value
    schema = model._generation_payload(prepared, "PREPARATION_ONLY")["format"]
    pattern = schema["properties"]["evidence_question"]["properties"]["question"]["pattern"]
    assert pattern == model.evidence_question_pattern_v2(prepared["references"])
    assert re.fullmatch(pattern, value["questions"][1]["question"])
    wrong_role = deepcopy(value)
    wrong_role["questions"][1]["question"] = "현재 R1과 선택 O1의 시각 차이는 어떤 기록으로 비교하나요?"
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(wrong_role, prepared)
    assert rejected.value.question_diagnostic["reason_code"] in {"EVIDENCE_ROLE_INVALID", "FORMAL_ORDER_INVALID"}


@pytest.mark.parametrize("alias", ["A1", "R2", "R9"])
def test_v2_evidence_question_cannot_borrow_another_slots_or_omitted_reference(alias):
    prepared = prepare(); value = output(prepared)
    value["questions"][1].update(question="과거 R1과 선택 O1의 시각 차이는 어떤 기록으로 대조하나요?",
        reason=f"{alias} 자료와 이번 관측의 차이를 구분하기 위한 질문입니다.")
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic == {"schema_version": 1, "scope": "OBSERVATION_QUESTION_VALIDATION_ONLY",
        "question_slot": "EVIDENCE_QUESTION", "reason_code": "UNREFERENCED_ALIAS"}


def test_v2_slot_contract_does_not_broaden_evidence_arrays_or_rewrite_output():
    prepared = prepare(); value = output(prepared); first, second = model._choices(prepared["references"])
    assert first != second
    value["questions"][1]["evidence_refs"] = first
    original = deepcopy(value)
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == "EVIDENCE_BINDING_INVALID" and value == original


def destination_candidate_preparation(policy=model.OBS_SOURCE_GROUNDING_V2):
    selected = work()
    selected["context"]["native_facts"]["observation"].update(src_ip="10.77.20.20", dst_ip="10.77.30.20")
    return prepare(policy, intelligence=build(selected))


def test_v2_actual_candidate_field_and_address_binding_does_not_require_ui_label_words():
    prepared = destination_candidate_preparation(); value = output(prepared)
    value["questions"][0].update(question="선택 A1과 O1의 dst_ip 10.77.30.20 기록을 어떻게 대조하나요?",
        reason="원천 필드와 보존 기록의 차이를 구분하기 위한 질문입니다.")
    assert not re.search(r"등록|후보|연결", value["questions"][0]["question"] + value["questions"][0]["reason"])
    original = deepcopy(value)
    assert model.validate_observation_briefing(value, prepared) == original
    assert prepared["context"]["selected_observation"]["source_review"] == "NOT_VERIFIED"
    assert prepared["context"]["selected_observation"]["counts_as_accepted_alert"] is False


@pytest.mark.parametrize("old,new,code", [
    ("dst_ip", "src_ip", "CANDIDATE_FIELD_ROLE_CONFLICT"),
    ("10.77.30.20", "10.77.20.20", "CANDIDATE_ADDRESS_INVALID"),
    ("A1", "A2", "UNREFERENCED_ALIAS"),
])
def test_v2_ui_label_free_question_keeps_field_address_and_candidate_reference_guards(old, new, code):
    prepared = destination_candidate_preparation(); value = output(prepared)
    value["questions"][0].update(question="선택 A1과 O1의 dst_ip 10.77.30.20 기록을 어떻게 대조하나요?".replace(old, new),
        reason="원천 필드와 보존 기록의 차이를 구분하기 위한 질문입니다.")
    with pytest.raises(model.ObservationQuestionInvalid) as rejected:
        model.validate_observation_briefing(value, prepared)
    assert rejected.value.question_diagnostic["reason_code"] == code


@pytest.mark.parametrize("targets", [[], [{"reference_id": "A2", "observation_field": "dst_ip", "address": "10.77.30.20"}]])
def test_v2_ui_label_free_question_still_requires_exact_trusted_candidate_target_binding(targets):
    row = {"question": "선택 A1과 O1의 dst_ip 10.77.30.20 기록을 어떻게 대조하나요?",
        "reason": "원천 필드와 보존 기록의 차이를 구분하기 위한 질문입니다.", "evidence_refs": ["O1", "A1"]}
    with pytest.raises(model.BriefingUnavailable, match="^OBSERVATION_AUTH_QUESTION_ROLE_INVALID$"):
        model._auth_question(row, row["evidence_refs"], context_question=True, candidate_targets=targets, role_aware_context=True)


def test_legacy_v1_still_requires_its_original_candidate_label_words():
    prepared = destination_candidate_preparation(model.OBS_SOURCE_GROUNDING_V1); value = output(prepared)
    value["questions"][0].update(question="선택 A1과 O1의 dst_ip 10.77.30.20 기록을 어떻게 대조하나요?",
        reason="원천 필드와 보존 기록의 차이를 구분하기 위한 질문입니다.")
    with pytest.raises(model.BriefingUnavailable, match="^OBSERVATION_AUTH_QUESTION_ROLE_INVALID$"):
        model.validate_observation_briefing(value, prepared)
