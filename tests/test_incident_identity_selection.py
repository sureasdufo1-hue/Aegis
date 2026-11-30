"""Synthetic identity regressions; no model, source probe, or action activation."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import dashboard.app as api
from analyzer.detection.correlation_engine import Incident
from analyzer.models import DataProvenance, NormalizedAlert, Severity


def incident(suffix):
    alert = NormalizedAlert(id='SYNTHETIC-' + suffix, timestamp=datetime(2026, 12, 1, tzinfo=UTC),
        data_provenance=DataProvenance.SYNTHETIC, signature='Synthetic identity fixture', sid=9010001,
        src_ip='10.77.20.20', dst_ip='10.77.30.20', severity=Severity.INFO)
    return Incident(incident_id='INC-10.77.20.20-SYNTHETIC-' + suffix, src_ip=alert.src_ip,
        target_ips=[alert.dst_ip], attack_stages=[], alerts=[alert], start_time=alert.timestamp,
        last_seen=alert.timestamp, highest_severity=Severity.INFO, verdict='UNRESOLVED')


@pytest.fixture
def subject(monkeypatch):
    first, second = incident('first'), incident('second')
    monkeypatch.setattr(api, 'get_current_incidents', lambda **kwargs: [first, second])
    monkeypatch.setattr(api, 'incident_ai_analyses', {})
    monkeypatch.setattr(api, 'incident_ai_sources', {})
    return TestClient(api.app), first, second


def test_details_and_interpretation_require_exact_id_among_same_ip_incidents(subject, monkeypatch):
    client, first, second = subject
    calls = []
    monkeypatch.setattr(api.interpreter, 'interpret_incident', lambda row: calls.append(row['incident_id']) or {'incident_id': row['incident_id']})
    assert client.get('/api/incidents/' + second.incident_id).json()['incident_id'] == second.incident_id
    result = api.interpret_event(api.InterpretRequest(target_type='incident', incident_id=second.incident_id))
    assert result['incident_id'] == second.incident_id and calls == [second.incident_id]
    calls.clear()
    wrong = first.incident_id + '-not-this-case'
    assert client.get('/api/incidents/' + wrong).status_code == 404
    with pytest.raises(HTTPException) as error:
        api.interpret_event(api.InterpretRequest(target_type='incident', incident_id=wrong))
    assert error.value.status_code == 404 and not calls
    assert client.post('/api/ai/interpret', json={'target_type':'incident','incident_id':second.incident_id}).status_code == 403


def test_duplicate_exact_id_blocks_lookup_generation_and_invalidates_cached_draft(subject, monkeypatch):
    client, first, _ = subject
    monkeypatch.setattr(api, 'get_current_incidents', lambda **kwargs: [first, first.model_copy(deep=True)])
    def forbidden(*args, **kwargs):
        raise AssertionError('Ambiguous identity must never reach interpretation or model')
    monkeypatch.setattr(api.interpreter, 'interpret_incident', forbidden)
    monkeypatch.setattr(api.orchestrator, 'investigate_incident', forbidden)
    assert client.get('/api/incidents/' + first.incident_id).status_code == 409
    with pytest.raises(HTTPException) as error:
        api.interpret_event(api.InterpretRequest(target_type='incident', incident_id=first.incident_id))
    assert error.value.status_code == 409
    assert api.ai_investigate_incident(first.incident_id).status_code == 409
    api.incident_ai_analyses[first.incident_id] = {'summary':'stale synthetic draft'}
    api.incident_ai_sources[first.incident_id] = api._ai_incident_binding(first)
    assert client.get('/api/incidents/' + first.incident_id + '/ai-analysis').status_code == 404
    assert api.incident_ai_analyses == api.incident_ai_sources == {}


def test_identity_collision_after_fake_analysis_cannot_publish_draft(subject, monkeypatch):
    _, first, _ = subject
    responses = iter([[first], [first, first.model_copy(deep=True)]])
    monkeypatch.setattr(api, 'get_current_incidents', lambda **kwargs: next(responses))
    monkeypatch.setattr(api.orchestrator, 'investigate_incident', lambda row: (
        SimpleNamespace(model_dump=lambda **kwargs: {'summary':'synthetic response'}), []))
    result = api.ai_investigate_incident(first.incident_id)
    assert result.status_code == 409
    assert api.incident_ai_analyses == api.incident_ai_sources == {}
