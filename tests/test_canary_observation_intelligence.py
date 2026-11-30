"""Synthetic Canary investigation projection; no model or SIEM execution."""
import runpy
from datetime import UTC, datetime
from pathlib import Path

import pytest

from analyzer.ai.investigation_briefing import BriefingUnavailable
from analyzer.ai.observation_briefing import prepare_observation_briefing
from dashboard.investigation_work import WorkStore
from dashboard.observation_intelligence import (
    CANARY_SCOPE,
    ObservationIntelligenceUnavailable,
    build_observation_intelligence,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(ROOT / 'tests/test_canary_investigation_followup.py'))
SHELL = runpy.run_path(str(ROOT / 'tests/test_observation_intelligence_shell.py'))


def intelligence(tmp_path, checked=False, synthetic=False, executed=True):
    store = WorkStore(tmp_path / 'work.json')
    work = store.create(FIXTURE['context'](checked, synthetic, executed), actor='Synthetic reviewer', reason='Synthetic fixture')
    result = build_observation_intelligence(work, asset_details=[], related_cases=[], now=datetime.now(UTC))
    return work, result


@pytest.mark.parametrize('checked,synthetic,executed', [(False, False, True), (True, False, True), (False, True, False), (True, True, None)])
def test_canary_projection_does_not_invent_agent_asset_or_model_state(tmp_path, checked, synthetic, executed):
    work, result = intelligence(tmp_path, checked, synthetic, executed)
    observed = result['observation']
    assert observed['source_scope'] == CANARY_SCOPE
    assert all(observed[key] is None for key in ['agent_id', 'agent_name', 'index', 'document_id', 'src_ip', 'dst_ip'])
    assert observed['model_executed'] is executed and observed['synthetic_marker_present'] is synthetic
    assert observed['canary_sha256'] == 'c' * 64 and result['assets'] == [] and result['related_cases'] == []
    assert result['model_calls'] == result['actions_created'] == 0 and result['approval_requests'] == []
    assert result['incident_verdict'] == 'UNRESOLVED' and result['source_review'] == 'NOT_VERIFIED'
    assert len(result['references']) == 1 and result['references'][0]['sha256'] == work['context']['source_context_sha256']
    assert [q['id'] for q in result['next_questions']] == ['canary-boundary', 'canary-evidence', 'canary-response']
    # The generic network briefing cannot silently drop Canary fields or invent
    # a network/asset analysis. Its dedicated model contract remains future work.
    with pytest.raises(BriefingUnavailable, match='CANARY_BRIEFING_CONTRACT_NOT_IMPLEMENTED'):
        prepare_observation_briefing(result)


@pytest.mark.parametrize('field,value', [('canary_sha256', 'raw value'), ('model_executed', 'true')])
def test_invalid_canary_source_is_not_presented(tmp_path, field, value):
    work, _ = intelligence(tmp_path)
    work['context']['native_facts'][field] = value
    with pytest.raises(ObservationIntelligenceUnavailable):
        build_observation_intelligence(work, asset_details=[], related_cases=[], now=datetime.now(UTC))


def test_canary_uses_existing_intelligence_ui_without_native_or_asset_fabrication(tmp_path):
    if SHELL['NODE'] is None:
        pytest.skip('Node.js unavailable')
    work, intel = intelligence(tmp_path)
    original = work['context']
    view = {**work, 'source_binding_status': 'UNAVAILABLE', 'updated_at_utc': work['recorded_at_utc'],
            'current_context_sha256': None, 'recorded_priority': work['priority']}
    base, _ = SHELL['sample']()
    base['detail']['work'] = view
    base['detail']['history'] = [work]
    result = SHELL['run']('intel', record=base, responses=[SHELL['ok'](intel)])
    assert result['view']['data']['observation']['source_scope'] == CANARY_SCOPE
    assert result['work']['work']['context'] == original
    assert 'Canary 출력 경계' in SHELL['text'](result['panel'])
