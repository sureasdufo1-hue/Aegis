"""Synthetic Canary answer-to-proposal contracts, not native execution proof."""
from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
import test_observation_briefing as shared
from test_canary_briefing import answer
from test_canary_observation_intelligence import intelligence

from dashboard.investigation_checklist import admit_basis, apply_responses, checklist_view
from dashboard.investigation_work_api import WorkConsole
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService
from dashboard.observation_improvements import (
    ObservationFeedbackStore,
    ObservationImprovementService,
)
from dashboard.observation_intelligence import build_observation_intelligence


@pytest.mark.parametrize('checked,synthetic,executed', [(False, False, True), (True, True, False)])
def test_saved_canary_answers_keep_boundary_scope_and_do_not_invent_asset_in_proposal(
        tmp_path, monkeypatch, checked, synthetic, executed):
    selected, _ = intelligence(tmp_path, checked, synthetic, executed)
    selected['source_binding_status'] = 'UNAVAILABLE'
    reviews = tmp_path / 'reviews'; reviews.mkdir()
    candidates = tmp_path / 'candidates'; candidates.mkdir()
    monkeypatch.setattr(shared, 'output', answer)
    monkeypatch.setattr(ObservationBriefingService, '_generate_prepared',
                        lambda _self, _provider, prepared: shared.synthetic_result(prepared))

    def load(_work_id):
        return build_observation_intelligence(selected, asset_details=[], related_cases=[], now=datetime.now(UTC))

    controller = ObservationBriefingController(work_loader=lambda _id: selected, intelligence_loader=load,
        review_directory=reviews, provider_session=lambda: nullcontext(object()))
    draft = controller.generate(selected['work_id'])['briefing_draft']
    controller.review(selected['work_id'], SimpleNamespace(draft_sha256=draft['draft_sha256'], decision='ACCEPT',
        reviewer='SYNTHETIC local reviewer', reason='합성 계약 검토이며 원천 승인과 별개입니다.',
        corrected_summary=None, previous_review_id=None))
    basis = admit_basis(controller.accepted_questions(selected['work_id']),
        selected['context']['source_context_sha256'], selected['context']['subject_id'])
    selected['investigation_checklist'] = apply_responses(basis, [
        {'question_id': row['question_id'], 'status': 'EVIDENCE_RECORDED' if i == 0 else 'UNKNOWN',
         'answer': '보존 O1의 검사 분류이며 실제 비밀 유출과 현재 모델 상태는 미확인입니다.',
         'answer_evidence_refs': ['O1']}
        for i, row in enumerate(basis['items'])])

    def questions(_id):
        current = admit_basis(controller.accepted_questions(selected['work_id']),
            selected['context']['source_context_sha256'], selected['context']['subject_id'])
        return WorkConsole._questions_payload(selected, checklist_view(selected, current, retained_observation_current=True))

    store = ObservationFeedbackStore(candidates, allowed_observation_ids={selected['context']['subject_id']})
    service = ObservationImprovementService(lambda _id: selected, load, controller.get, questions, store)
    before = service.get(selected['work_id'])
    assert before['basis_status'] == 'AVAILABLE'
    created = service.create(selected['work_id'], expected_revision=selected['revision'],
        basis_sha256=before['basis_sha256'], kind='PLAYBOOK_UPDATE')
    record = created['candidates'][0]['record']
    assert created['candidates'][0]['binding_status'] == 'CURRENT'
    assert '합성 Canary 출력 경계' in record['lesson']
    assert '자산·주소·제품/버전을 추정하지 않는다' in record['expected_result']
    assert [q['status'] for q in record['questions']] == ['EVIDENCE_RECORDED', 'UNKNOWN']
    assert record['source_origin'] == 'NOT_VERIFIED' and record['incident_verdict'] == 'UNRESOLVED'
    assert record['applied'] is record['case_verdict_changed'] is record['knowledge_promoted'] is False
    assert record['actions_created'] == 0 and record['approval_requests'] == []
