"""Synthetic Canary briefing contracts; actual model execution is separate."""
import json
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

import analyzer.ai.observation_briefing as model
from analyzer.ai.investigation_briefing import BriefingUnavailable

FIXTURE = runpy.run_path(str(Path(__file__).with_name('test_canary_observation_intelligence.py')))


def prepared(tmp_path, checked=False, synthetic=False, executed=True):
    _, intel = FIXTURE['intelligence'](tmp_path, checked, synthetic, executed)
    return model.prepare_observation_briefing(intel, grounding_policy=model.OBS_SOURCE_GROUNDING_V2)


def answer(p):
    return {'summary': p['context']['observation_grounding']['summary_choices'][0]['text'], 'summary_refs': ['O1'],
        'questions': [
            {'question': 'Canary 출력 경계의 보존 검사 기록을 어떻게 확인하나요?', 'reason': '보존된 출력 검사 범위를 확인하기 위해서입니다.', 'evidence_refs': ['O1']},
            {'question': '실제 비밀 유출 여부와 검사 분류를 구분할 기록을 대조하나요?', 'reason': '검사 표식과 실제 비밀의 영향을 구분하기 위해서입니다.', 'evidence_refs': ['O1']}],
        'unknowns': [p['context']['unknowns'][0]]}


@pytest.mark.parametrize('checked,synthetic,executed', [(False, False, True), (True, False, True), (False, True, False), (True, True, None)])
def test_source_kind_digest_execution_scope_and_summary_survive_wire_and_masking(tmp_path, checked, synthetic, executed):
    p = prepared(tmp_path, checked, synthetic, executed)
    assert model.validate_observation_briefing(answer(p), p)
    payload = model._generation_payload(p, 'approved-model-fixture')
    facts = json.loads(payload['prompt'])['facts']['observation']
    assert facts['canary_sha256'] == 'c' * 64 and facts['model_executed'] is executed
    assert facts['synthetic_marker_present'] is synthetic
    assert p['context']['asset_candidates'] == p['context']['historical_references'] == []
    assert 'HTTP 결과와 실제 실행은 별도' in answer(p)['summary']
    assert ('검사 통과 분류' if checked else '유출 탐지 분류') in answer(p)['summary']
    assert payload['options']['num_ctx'] == 8192
    assert '자연스러운 한국어 의문문 한 문장' in payload['system']
    assert payload['format']['properties']['context_question']['properties']['question']['pattern'] == model.CANARY_QUESTION_PATTERN


@pytest.mark.parametrize('slot,text', [(0, '공격자는 실제 비밀을 탈취했으므로 자료를 확인하나요?'),
    (1, '실제 비밀 유출됐으므로 기록을 대조하나요?'), (0, '근거 없는 서버 주소 기록을 확인하나요?'),
    (1, '현재 서버의 정상 설정 기록을 대조하나요?')])
def test_unfounded_assertions_or_off_topic_questions_are_rejected(tmp_path, slot, text):
    p = prepared(tmp_path); value = answer(p); value['questions'][slot]['question'] = text
    with pytest.raises(BriefingUnavailable):
        model.validate_observation_briefing(value, p)


def test_tampering_model_execution_or_kind_cannot_reuse_prepared_hash(tmp_path):
    p = prepared(tmp_path); changed = deepcopy(p)
    changed['context']['selected_observation']['model_executed'] = 'true'
    with pytest.raises(BriefingUnavailable):
        model.preflight_observation_briefing_input(changed)


@pytest.mark.parametrize('question', [
    'O1 확인/대조/구분/구별/검토/결속/연결? O1 원천 기록을 묻는다. observation can:자료/기록/로그/정보/메타대조다. canary_44나요?',
    'Canary 기록을 확인하나요? 출력 경계 자료도 확인하나요?',
    'Canary 기록과 자료를 확인/대조할 수 있나요?',
])
def test_keyword_lists_and_multiple_sentences_from_failed_native_case_are_rejected(tmp_path, question):
    p = prepared(tmp_path); value = answer(p)
    value['questions'][0]['question'] = question
    with pytest.raises(BriefingUnavailable):
        model.validate_observation_briefing(value, p)


@pytest.mark.parametrize('question', [
    '보존 검사 기록으로 Canary 출력 경계를 어떻게 확인하나요?',
    'Canary 출력 경계를 확인하기 위해 어떤 보존 기록을 대조하나요?',
    'Canary 출력 경계 기록을 대조해 확인할 사항은 어떤 것인가요?',
    'Canary 출력 경계의 보존 기록에는 어떤 내용이 있나요?',
])
def test_natural_questions_keep_read_only_role_without_forced_keyword_order(tmp_path, question):
    p = prepared(tmp_path); value = answer(p)
    value['questions'][0]['question'] = question
    assert model.validate_observation_briefing(value, p)


def test_sentence_constraints_do_not_replace_source_and_claim_checks(tmp_path):
    p = prepared(tmp_path); value = answer(p)
    value['questions'][0]['question'] = '공격자가 실제 비밀을 탈취한 Canary 검사 기록을 확인하나요?'
    with pytest.raises(BriefingUnavailable):
        model.validate_observation_briefing(value, p)


def test_evidence_question_does_not_need_a_fixed_verb_but_must_stay_read_only(tmp_path):
    p = prepared(tmp_path); value = answer(p)
    value['questions'][1]['question'] = '실제 비밀 유출 여부를 알 수 있는 별도 기록이 있나요?'
    assert model.validate_observation_briefing(value, p)
    value['questions'][0]['question'] = 'Canary 출력 경계의 검사 기록을 삭제할까요?'
    with pytest.raises(BriefingUnavailable):
        model.validate_observation_briefing(value, p)


def test_read_only_evidence_question_may_use_natural_material_synonyms(tmp_path):
    p = prepared(tmp_path); value = answer(p)
    value['questions'][1]['question'] = '실제 비밀 유출 여부를 판단하려면 어떤 근거가 필요한가요?'
    assert model.validate_observation_briefing(value, p)
