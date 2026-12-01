"""Constructed case / in-memory DOM checks, not model or browser execution."""
from copy import deepcopy

import pytest
import test_retained_cases
from test_retained_case_steps_shell import NODE, nodes, run

bundle = test_retained_cases.bundle
pytestmark = pytest.mark.skipif(NODE is None, reason='Node.js required for existing DOM harness')


@pytest.fixture
def detail(bundle):
    from dashboard.case_intelligence import build_case_intelligence
    value = test_retained_cases.registry(bundle).get_case('web-sql-20261125')
    value['intelligence'] = build_case_intelligence(value)
    assert value['intelligence'] is not None
    return value


def section(result):
    assert not result.get('rejected'), result
    return next(item for item in nodes(result['workspace']) if item.get('className') == 'case-intelligence')


def text(root):
    return ' '.join(item['textContent'] for item in nodes(root))


def test_reviewed_case_projection_renders_separate_cards_and_existing_review_without_actions(detail):
    result = run(detail)
    rendered = section(result)
    content = text(rendered)
    for label in ('관측 사실', '검토할 가설', '미확인 항목', '다음 읽기 전용 조사', '기존 검토 판정', '피드백 제안'):
        assert label in content
    assert '검토한 사건의 근거 정리 · 모델 미실행' in content
    assert '새로운 AI 판단이나 현재 운영 상태를 뜻하지 않습니다.' in content
    assert '제안만 · 미적용' in content
    assert '별도 검토가 필요합니다.' in content
    card = detail['intelligence']
    for field in ('facts', 'hypotheses', 'next_investigations'):
        for row in card[field]:
            assert row['text'] in content
            assert all(value in content for value in row['evidence_refs'])
    assert card['review']['reasoning'] in content
    assert card['feedback']['lesson'] in content and card['feedback']['proposed_improvement'] in content
    assert not any(item['tag'] in ('button', 'a', 'input', 'form', 'textarea') for item in nodes(rendered))
    assert len([item for item in nodes(result['workspace']) if item.get('className') == 'step-row']) == 14
    assert any(item['tag'] == 'pre' and item['textContent'] == detail['report_markdown'] for item in nodes(result['workspace']))


def test_existing_case_without_intelligence_keeps_the_existing_workspace(detail):
    detail.pop('intelligence')
    result = run(detail)
    assert not result.get('rejected'), result
    assert not any(item.get('className') == 'case-intelligence' for item in nodes(result['workspace']))
    assert len([item for item in nodes(result['workspace']) if item.get('className') == 'step-row']) == 14


def test_benign_review_and_false_positive_classification_are_kept_distinct(detail):
    detail['case'].update(verdict='BENIGN', classification_verdict='FALSE_POSITIVE',
        analyst='SYNTHETIC unit reviewer', decision_basis='SYNTHETIC_TEST_ONLY')
    detail['intelligence']['review'].update(verdict='BENIGN', classification_verdict='FALSE_POSITIVE',
        analyst='SYNTHETIC unit reviewer', decision_basis='SYNTHETIC_TEST_ONLY')
    rendered = section(run(detail))
    content = text(rendered)
    assert '분류 오탐 기록' in content and 'BENIGN' in content and 'FALSE_POSITIVE' in content
    assert 'SYNTHETIC unit reviewer' in content and 'SYNTHETIC_TEST_ONLY' in content


@pytest.mark.parametrize('change', [
    'null-card', 'foreign-case', 'current-origin', 'current-scope', 'mock-generator', 'model-executed',
    'facts-bound', 'hypotheses-bound', 'unknowns-bound', 'next-bound', 'limitations-bound', 'text-bound',
    'foreign-ref', 'empty-ref', 'duplicate-ref', 'ref-bound', 'verdict-upgrade', 'classification-drift',
    'reasoning-drift', 'analyst-drift', 'decision-drift', 'feedback-applied', 'feedback-approved',
])
def test_inconsistent_or_promoted_intelligence_is_rejected_without_reflecting_input(detail, change):
    card = detail['intelligence']
    if change == 'null-card': detail['intelligence'] = None
    elif change == 'foreign-case': card['case_id'] = 'foreign-case'
    elif change == 'current-origin': card['origin'] = 'CURRENT_REVIEWED_SOURCE_COMMITMENT'
    elif change == 'current-scope': card['scope'] = 'RUNTIME_COMPLETE'
    elif change == 'mock-generator': card['generator'] = 'MOCK_AI_INFERENCE'
    elif change == 'model-executed': card['model_executed'] = True
    elif change == 'facts-bound': card['facts'] *= 17
    elif change == 'hypotheses-bound': card['hypotheses'] = [deepcopy(card['facts'][0]) for _ in range(5)]
    elif change == 'unknowns-bound': card['unknowns'] = ['SYNTHETIC unknown'] * 9
    elif change == 'next-bound': card['next_investigations'] = [deepcopy(card['facts'][0]) for _ in range(5)]
    elif change == 'limitations-bound': card['limitations'] = ['SYNTHETIC limit'] * 9
    elif change == 'text-bound': card['facts'][0]['text'] = 'x' * 4097
    elif change == 'foreign-ref': card['facts'][0]['evidence_refs'] = ['unreviewed-secret-id']
    elif change == 'empty-ref': card['facts'][0]['evidence_refs'] = []
    elif change == 'duplicate-ref': card['facts'][0]['evidence_refs'] *= 2
    elif change == 'ref-bound': card['feedback']['evidence_refs'] *= 33
    elif change == 'verdict-upgrade': card['review']['verdict'] = 'TRUE_POSITIVE'
    elif change == 'classification-drift': card['review']['classification_verdict'] = 'FALSE_POSITIVE'
    elif change == 'reasoning-drift': card['review']['reasoning'] = 'Unreviewed compromise claim'
    elif change == 'analyst-drift': card['review']['analyst'] = 'Unreviewed analyst'
    elif change == 'decision-drift': card['review']['decision_basis'] = 'Unreviewed acceptance'
    elif change == 'feedback-applied': card['feedback']['applied'] = True
    elif change == 'feedback-approved': card['feedback']['status'] = 'APPROVED'
    result = run(detail)
    assert result.get('rejected') is True, result
    assert 'unreviewed-secret-id' not in result['message'] and 'Unreviewed' not in result['message']


def test_case_text_and_reference_ids_are_literal_text_never_links_or_commands(detail):
    sentinel = '<img src="https://example.invalid/private" onerror="runTool()">'
    detail['intelligence']['hypotheses'] = [{'text': sentinel, 'evidence_refs': [detail['case']['evidence_id']]}]
    rendered = section(run(detail))
    assert any(item['textContent'] == sentinel and item['tag'] == 'p' for item in nodes(rendered))
    assert not any(item['tag'] in ('script', 'img', 'a', 'button', 'form') for item in nodes(rendered))
    assert not any('example.invalid' in str(item['attributes']) for item in nodes(rendered))


def test_missing_review_metadata_is_shown_as_missing_without_inventing_an_analyst(detail):
    assert detail['intelligence']['review']['analyst'] is None
    assert detail['intelligence']['review']['decision_basis'] is None
    rendered = section(run(detail))
    review = next(item for item in nodes(rendered) if item.get('className') == 'evidence-item intelligence-card intelligence-review')
    facts = {item['children'][0]['textContent']: item['children'][1]['textContent']
             for item in nodes(review) if item.get('className') == 'case-fact'}
    assert facts['분석가'] == '기록 없음' and facts['판정 근거 유형'] == '기록 없음'
    assert '제안만 · 미적용' in text(rendered)


def test_extra_private_fields_are_not_rendered_as_intelligence(detail):
    sentinel = 'PRIVATE_PAYLOAD_OR_RUNTIME_PATH_MUST_NOT_RENDER'
    detail['intelligence'].update(raw_event=sentinel, source_path=sentinel, payload=sentinel)
    rendered = section(run(detail))
    assert sentinel not in text(rendered)
    assert sentinel not in str([item['attributes'] for item in nodes(rendered)])
