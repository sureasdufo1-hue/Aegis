"""SYNTHETIC model fixtures + real temporary journal; no native AI proof."""
import json

import pytest
import test_retained_case_ai_integration as fixtures
from fastapi.testclient import TestClient

import dashboard.app as api
from dashboard.case_ai_review import CaseAIReviewStore

WEB, bundle, case_api = fixtures.WEB, fixtures.bundle, fixtures.case_api

HEADERS = {'Origin': 'http://127.0.0.1:8870', 'X-Aegis-Review': 'local'}


@pytest.fixture
def local_review(case_api, tmp_path, monkeypatch):
    store = CaseAIReviewStore(tmp_path/'local-review.json')
    monkeypatch.setattr(api, 'case_ai_review_store', store)
    client = TestClient(api.app, base_url='http://127.0.0.1:8870',
                        client=('127.0.0.1', 56000), headers={**HEADERS, 'Content-Type': 'application/json'})
    # Deliberately no lifespan: the test owns no model/background services.
    try:
        yield case_api, client, store
    finally:
        client.close()


def endpoint(case_id=WEB):
    return f'/api/console/cases/{case_id}/ai-analysis'


def payload(draft, **changes):
    result = {'draft_sha256': draft['draft_sha256'], 'decision': 'ACCEPT',
              'reviewer': '합성 시험 검토자', 'reason': '합성 근거 대조 시험의 검토 사유입니다.',
              'corrected_summary': '검토자가 작성한 수정 요약이며 원 모델 출력과 구분합니다.'}
    result.update(changes)
    return result


def test_review_is_persistent_and_separate_from_source_and_original_model(local_review):
    fixture, client, store = local_review
    source_before = client.get('/api/console/cases/'+WEB).json()
    draft = client.post(endpoint()).json()['ai_draft']
    original_analysis = json.loads(json.dumps(draft['analysis']))
    first = client.post(endpoint()+'/review', json=payload(draft), headers=HEADERS)
    assert first.status_code == 200
    record = first.json()['review']
    assert record['decision'] == 'ACCEPT' and record['principal_trust'] == 'LOCAL_SELF_REPORTED'
    assert record['case_verdict_changed'] is False and record['actions_created'] == 0
    assert record['knowledge_promoted'] is False
    cached = client.get(endpoint()).json()['ai_draft']
    assert cached['review_status'] == 'ACCEPTED' and cached['review'] == record
    assert cached['analysis'] == original_analysis
    assert cached['analysis']['model_info']['review_status'] == 'NOT_REVIEWED'
    assert client.get('/api/console/cases/'+WEB).json() == source_before
    assert CaseAIReviewStore(store.path).latest(WEB, draft['draft_sha256']) == record
    assert len(fixture.provider.inputs) == 1


def test_reject_revision_and_stale_review_are_explicit(local_review):
    _, client, _ = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    first = client.post(endpoint()+'/review', json=payload(draft), headers=HEADERS).json()['review']
    stale = client.post(endpoint()+'/review', json=payload(draft, decision='REJECT'), headers=HEADERS)
    assert stale.status_code == 409
    changed = client.post(endpoint()+'/review', json=payload(draft, decision='REJECT',
                          previous_review_id=first['review_id']), headers=HEADERS)
    assert changed.status_code == 200
    assert changed.json()['ai_draft']['review_status'] == 'REJECTED'
    assert changed.json()['review']['previous_review_id'] == first['review_id']


@pytest.mark.parametrize('change', ['digest', 'cache-content', 'source'])
def test_review_rejects_changed_draft_or_source(local_review, change):
    fixture, client, store = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    data = payload(draft)
    if change == 'digest':
        data['draft_sha256'] = '0'*64
    elif change == 'cache-content':
        api.case_ai_drafts[WEB]['analysis']['summary'] = '원본 캐시가 바뀐 합성 시험입니다.'
    else:
        from test_retained_cases import registry, reseal
        fixture.bundle['facts']['reasoning'] = '바뀐 합성 원천 판정 사유입니다.'
        reseal(fixture.bundle)
        api.configure_console_cases(registry(fixture.bundle))
    response = client.post(endpoint()+'/review', json=data, headers=HEADERS)
    assert response.status_code in (404, 409)
    assert not store.path.exists()


@pytest.mark.parametrize('bad_headers', [
    {}, {'Origin': 'https://untrusted.example', 'X-Aegis-Review': 'local'},
    {'Origin': HEADERS['Origin']},
])
def test_cross_origin_or_missing_intent_cannot_write_review(local_review, bad_headers):
    _, client, store = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    bare = TestClient(api.app, base_url='http://127.0.0.1:8870', client=('127.0.0.1', 56001))
    try:
        assert bare.post(endpoint()+'/review', json=payload(draft), headers=bad_headers).status_code == 403
    finally:
        bare.close()
    assert not store.path.exists()


def test_nonlocal_peer_and_host_are_rejected(local_review):
    _, client, store = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    remote = TestClient(api.app, base_url='http://127.0.0.1:8870', client=('10.77.20.20', 56001))
    assert remote.post(endpoint()+'/review', json=payload(draft), headers=HEADERS).status_code == 403
    host = TestClient(api.app, base_url='http://external.invalid', client=('127.0.0.1', 56002))
    assert host.post(endpoint()+'/review', json=payload(draft), headers={
        'Origin': 'http://external.invalid', 'X-Aegis-Review': 'local'}).status_code == 403
    assert not store.path.exists()


def test_missing_store_remains_readonly_and_sensitive_note_does_not_persist(local_review, monkeypatch):
    _, client, store = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    response = client.post(endpoint()+'/review', json=payload(draft,
        reason='api_key=CANARY_SYNTHETIC_REVIEW_SECRET'), headers=HEADERS)
    assert response.status_code == 503 and 'CANARY_SYNTHETIC' not in response.text
    assert not store.path.exists()
    monkeypatch.setattr(api, 'case_ai_review_store', None)
    assert client.get(endpoint()).json()['ai_draft']['review_writable'] is False
    assert client.post(endpoint()+'/review', json=payload(draft), headers=HEADERS).status_code == 503


@pytest.mark.parametrize('invalid', ['oversize', 'extra', 'type'])
def test_validation_errors_do_not_echo_private_review_input(local_review, invalid):
    _, client, store = local_review
    draft = client.post(endpoint()).json()['ai_draft']
    data = payload(draft)
    canary = 'CANARY_SYNTHETIC_REVIEW_VALIDATION_ONLY'
    if invalid == 'oversize':
        data['reason'] = canary*100
    elif invalid == 'extra':
        data['unrecognized_field'] = canary
    else:
        data['reviewer'] = {'private_note': canary}
    response = client.post(endpoint()+'/review', json=data, headers=HEADERS)
    assert response.status_code == 422 and canary not in response.text
    assert response.json()['detail'] == 'AI_REVIEW_INPUT_INVALID'
    assert not store.path.exists()


def test_direct_duplicate_request_is_rejected_without_second_dispatch(case_api):
    def duplicate():
        response = case_api.client.post(endpoint())
        assert response.status_code == 409
        assert response.json()['error'] == 'AI_CASE_ANALYSIS_IN_PROGRESS'
    case_api.provider.on_generate = duplicate
    assert case_api.client.post(endpoint()).status_code == 200
    assert len(case_api.provider.inputs) == 1 and WEB not in api.case_ai_inflight


def test_cross_origin_generation_cannot_dispatch_a_model(case_api):
    bare = TestClient(api.app, base_url='http://127.0.0.1:8870', client=('127.0.0.1', 56001))
    try:
        assert bare.post(endpoint()).status_code == 403
        assert bare.post(endpoint(), headers={'Origin': 'https://untrusted.example',
            'X-Aegis-Review': 'local', 'Content-Type': 'application/json'}).status_code == 403
    finally:
        bare.close()
    assert case_api.provider.inputs == []
