"""Synthetic source/packet fixtures; no actual service credentials or backend I/O."""
import json
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from test_retained_cases import (
    bundle as bundle,  # noqa: PLC0414 - Explicit pytest fixture re-export.
)
from test_retained_cases import registry

import dashboard.app as api
from dashboard.retained_cases import CASE_ID


@pytest.fixture(autouse=True)
def clear_reviewed_configuration():
    api.configure_console_cases(None)
    api.configure_console_live(None)
    yield
    api.configure_console_cases(None)
    api.configure_console_live(None)


def test_unconfigured_retained_case_is_unavailable_and_old_history_is_unchanged():
    with TestClient(api.app) as client:
        assert client.get('/api/console/cases/' + CASE_ID).status_code == 404
        data = client.get('/api/console/overview').json()
    assert data['historical']['case_count'] == 3
    assert data['historical']['alert_count'] == 5
    assert data['meta']['runtime_verified'] is False


def test_explicit_pinned_registry_adds_only_retained_history(bundle):
    api.configure_console_cases(registry(bundle))
    with TestClient(api.app) as client:
        response = client.get('/api/console/overview')
        assert response.status_code == 200
        data = response.json()
        detail = client.get('/api/console/cases/' + CASE_ID).json()
    assert data['historical']['case_count'] == len(data['cases']) == 4
    assert data['historical']['alert_count'] == len(data['alerts']) == 6
    assert sum(row['count'] for row in data['trend']) == 6
    assert data['meta']['runtime_verified'] is False and data['meta']['live_connected'] is False
    assert all(value is None for value in data['collection']['metrics'].values())
    assert not data.get('current', {}).get('alerts')
    assert detail['case']['origin'] == 'HISTORICAL_MEASURED'
    assert detail['case']['source_ingest_mode'] == 'ONLINE'
    assert detail['case']['verdict'] == 'UNRESOLVED'
    assert len(detail['steps']) == 14
    assert all(row['download_url'] is None for row in detail['evidence'])
    text = json.dumps(detail)
    assert 'PRIVATE_HTTP_PAYLOAD_MUST_NOT_BE_EXPORTED' not in text
    assert str(bundle['root']) not in text
    assert 'line_base64' not in text


def test_retained_source_tamper_fails_closed_without_hiding_unchanged_old_case(bundle):
    api.configure_console_cases(registry(bundle))
    pin = bundle['pins']['eve']
    target = bundle['root'] / pin.relative_path
    target.write_bytes(b'{"PRIVATE_INVALID_SOURCE":true}\n')
    with TestClient(api.app) as client:
        for path in ('/api/console/overview', '/api/console/cases/' + CASE_ID):
            response = client.get(path)
            assert response.status_code == 503
            assert 'PRIVATE_INVALID_SOURCE' not in response.text
            assert str(bundle['root']) not in response.text
        assert client.get('/api/console/cases/web-sql-20261124').status_code == 200


def test_duplicate_alert_identity_is_rejected_instead_of_counted_twice(bundle, monkeypatch):
    reg = registry(bundle)
    data = api.get_console_snapshot()
    data['alerts'][0]['id'] = reg.snapshot()['alerts'][0]['id']
    monkeypatch.setattr(api, 'get_console_snapshot', lambda: deepcopy(data))
    api.configure_console_cases(reg)
    with TestClient(api.app) as client:
        response = client.get('/api/console/overview')
    assert response.status_code == 503
    assert response.json()['detail'] == 'CONSOLE_EVIDENCE_UNAVAILABLE'


def test_new_case_does_not_expand_pcap_download_or_register_http_configuration(bundle):
    api.configure_console_cases(registry(bundle))
    with TestClient(api.app) as client:
        detail = client.get('/api/console/cases/' + CASE_ID).json()
        for item in detail['evidence']:
            assert client.get('/api/console/assets/' + item['id']).status_code == 404
        assert client.get('/api/console/cases/not-registered').status_code == 404
        assert client.post('/api/console/cases', json={}).status_code in (404, 405)


def test_disable_registry_removes_case_without_affecting_base_history(bundle):
    api.configure_console_cases(registry(bundle))
    api.configure_console_cases(None)
    with TestClient(api.app) as client:
        assert client.get('/api/console/cases/' + CASE_ID).status_code == 404
        assert client.get('/api/console/overview').json()['historical']['case_count'] == 3


def test_registry_rejects_arbitrary_configuration_objects():
    with pytest.raises(ValueError, match='EXPLICIT_REVIEWED_RETAINED_CASES_REQUIRED'):
        api.configure_console_cases({'case_id': CASE_ID})


def test_retained_case_api_couples_packet_locations_and_report_without_raw_download(bundle):
    api.configure_console_cases(registry(bundle))
    with TestClient(api.app) as client:
        response = client.get('/api/console/cases/' + CASE_ID)
    assert response.status_code == 200
    result = response.json()
    packet = result['packet_context']['alert_packet']
    assert packet['attachment_kind'] == 'ACK_WITHOUT_PAYLOAD' and packet['payload_bytes'] == 0
    assert packet['sha256'] in result['report_markdown']
    assert [capture['matched_record_ordinal'] for capture in result['packet_context']['captures']] == [2, 2]
    assert all(item['records'] == 2 and item['download_url'] is None for item in result['evidence'])
    assert result['case']['global_gates'] == 'BLOCKED' and result['case']['runtime_verified'] is False
