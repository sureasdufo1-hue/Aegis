"""Synthetic catalogue/API fixtures; source counts do not attest Lab runtime.

Expected IDs/counts below are literal expectations for three authored fixture
files, independent of the repository's growing production source catalogue.
"""
import importlib

import pytest
from fastapi.testclient import TestClient

from dashboard import telemetry
from dashboard.rules_manager import get_all_detection_rules, get_rule_by_id


@pytest.fixture
def rule_repo(tmp_path):
    for engine in ('suricata', 'snort', 'wazuh'):
        (tmp_path / engine / 'rules').mkdir(parents=True)
    (tmp_path/'suricata/rules/fixture.rules').write_text(
        '# SYNTHETIC source fixture, not native/deployment evidence.\n'
        'alert tcp any any -> any any (msg:"SYNTHETIC: Nmap Stealth NULL Scan source fixture"; flags:0; sid:9000001; rev:1; metadata:attack_technique T1046;)\n'
        'alert tcp any any -> any 22 (msg:"SOC-ANOMALY: SSH-port TCP SYN packet volume threshold matched (5 packets in 30 seconds)"; flags:S; sid:9020001; rev:3;)\n', encoding='utf-8')
    (tmp_path/'snort/rules/fixture.rules').write_text(
        '# SYNTHETIC offline source fixture.\n'
        'alert icmp any any -> any any (msg:"SYNTHETIC: Offline diagnostic source fixture"; sid:9100001; rev:2;)\n', encoding='utf-8')
    (tmp_path/'wazuh/rules/fixture.xml').write_text(
        '<group name="synthetic_source_fixture"><rule id="100103" level="8">'
        '<description>SYNTHETIC: Network volume source fixture</description>'
        '</rule></group>', encoding='utf-8')
    return tmp_path


@pytest.fixture(autouse=True)
def no_loaded_events(monkeypatch):
    def empty_events(**_kwargs):
        return []
    monkeypatch.setattr(telemetry, 'load_normalized_alerts', empty_events)


@pytest.fixture
def client(rule_repo, monkeypatch, tmp_path):
    # Keep optional import-time stores inside temporary storage and use the mock
    # provider. TestClient is in-memory; no services/native engines are invoked.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('LLM_PROVIDER', 'mock')
    module = importlib.import_module('dashboard.app')
    monkeypatch.setattr(module, 'get_all_detection_rules', lambda: get_all_detection_rules(rule_repo))
    with TestClient(module.app) as value:
        yield value


def assert_source_rows(rows):
    assert {value['id'] for value in rows} == {'suri-9000001', 'suri-9020001', 'snort-9100001', 'wazuh-100103'}
    for value in rows:
        assert value['status'] == 'SOURCE_ONLY'
        assert value['runtime_status'] == 'NOT VERIFIED'
        assert value['hits'] is None and value['last_hit'] is None
        assert value['hits_scope'] == value['hits_verification_status'] == 'NOT VERIFIED'
        assert value['file'] and value['raw']
    assert next(value for value in rows if value['sid'] == 9020001)['mitre_ids'] == []


def test_rules_manager_loads_all_repository_rules(rule_repo):
    data = get_all_detection_rules(rule_repo)
    assert data['total_rules'] == 4
    assert (data['suricata_count'], data['snort_count'], data['wazuh_count']) == (2, 1, 1)
    assert data['catalog_scope'] == 'REPOSITORY_SOURCE_ONLY'
    assert data['runtime_status'] == 'NOT VERIFIED'
    assert_source_rows(data['rules'])
    declared = get_rule_by_id('suri-9000001', rule_repo)
    assert declared['mitre_ids'] == ['T1046'] and declared['mitre_mapping_status'] == 'RULE_DECLARED'


def test_api_rules_endpoint(client):
    response = client.get('/api/rules')
    assert response.status_code == 200
    data = response.json()
    assert data['total_rules'] == data['repo_total_rules'] == data['filtered_count'] == 4
    assert (data['suricata_count'], data['snort_count'], data['wazuh_count']) == (2, 1, 1)
    assert_source_rows(data['rules'])


@pytest.mark.parametrize('engine,expected_ids', [
    ('suricata', ['suri-9000001', 'suri-9020001']),
    ('snort', ['snort-9100001']),
    ('wazuh', ['wazuh-100103']),
])
def test_api_rules_engine_filters(client, engine, expected_ids):
    response = client.get('/api/rules/' + engine)
    assert response.status_code == 200
    data = response.json()
    assert data['total_rules'] == data['filtered_count'] == len(expected_ids)
    assert data['repo_total_rules'] == 4
    assert [value['id'] for value in data['rules']] == expected_ids
    assert all(value['engine'].lower() == engine and value['status'] == 'SOURCE_ONLY' for value in data['rules'])


def test_api_rule_detail_endpoint(client):
    response = client.get('/api/rules/detail/9000001')
    assert response.status_code == 200
    value = response.json()
    assert (value['id'], value['sid'], value['gid'], value['rev']) == ('suri-9000001', 9000001, 1, 1)
    assert value['engine'] == 'Suricata' and 'Nmap Stealth NULL Scan' in value['msg']
    assert value['status'] == 'SOURCE_ONLY' and value['hits'] is None
    response = client.get('/api/rules/detail/snort-9100001')
    assert response.status_code == 200
    assert (response.json()['sid'], response.json()['rev']) == (9100001, 2)
    assert client.get('/api/rules/detail/99999999').status_code == 404


def test_api_asset_telemetry_detail(client):
    # Approved inventory lookup only; no actual VM health or packet delivery claim.
    response = client.get('/api/assets/10.77.30.20')
    assert response.status_code == 200
    value = response.json()
    assert value['asset_id'] == 'AST-VICTIM-01'
    assert value['zone'] == 'ZONE-VICTIM'
    assert value['mirroring']['role'] == 'Source'
    assert value['runtime_verified'] is False
    response = client.get('/api/assets/AST-SENSOR-01')
    assert response.status_code == 200
    value = response.json()
    assert value['ip'] == '10.77.10.20'
    assert value['mirroring']['role'] == 'Destination'
    assert value['runtime_verified'] is False
