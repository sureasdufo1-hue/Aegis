"""SYNTHETIC API/provider contracts; never native model/activation acceptance.

The web source is the existing constructed retained-case fixture. Diagnostic
metadata and all model/identity outputs are explicit test-only values. No real
activation factory, model, socket, service or approval operation is permitted.
"""
import hashlib
import json
import socket
import urllib.request
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_retained_cases
from fastapi.testclient import TestClient

import dashboard.app as api
from analyzer.ai.orchestrator import AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.schemas.analysis import AIIncidentAnalysis, KnowledgeCitation
from analyzer.ai.tools.registry import ToolRegistry

bundle = test_retained_cases.bundle
WEB = 'web-sql-20261125'
DIAG = 'diagnostic-20261124'


class SyntheticIdentity:
    def __init__(self):
        self.epoch = 1

    @property
    def proof_sha256(self):
        return hashlib.sha256(f'SYNTHETIC-NOT-A-RUNTIME-PROOF-{self.epoch}'.encode()).hexdigest()


class SyntheticProvider:
    provider_name = 'SYNTHETIC-case-provider'
    model_name = 'SYNTHETIC-NOT-A-REAL-MODEL'

    def __init__(self):
        self.runtime_identity = SyntheticIdentity()
        self.inputs = []
        self.identity_checks = 0
        self.identity_error = False
        self.on_generate = None
        self.output = {}

    def verified_identity_metadata(self):
        self.identity_checks += 1
        if self.identity_error:
            raise RuntimeError('PRIVATE_SYNTHETIC_IDENTITY_FAILURE')
        return {'proof_sha256': self.runtime_identity.proof_sha256,
            'activation_scope': 'SYNTHETIC_TEST_ONLY', 'fixture_only': True,
            'model_identity_verified': True, 'model_name': self.model_name}

    def analyze_incident(self, **kwargs):
        self.inputs.append(deepcopy(kwargs))
        evidence = json.loads(kwargs['evidence_context'])
        policy = evidence.get('reviewed_output_contract')
        ref = (policy['observed_facts'][0]['evidence_refs'][0] if policy else
               evidence['facts'][0]['evidence_refs'][0])
        values = {'incident_id': kwargs['incident_id'], 'summary': 'SYNTHETIC unreviewed fixture draft.',
            'observed_facts': ['A supplied SYNTHETIC case fact was provided.'], 'evidence_refs': [ref],
            'model_info': {'model_executed': True, 'model_identity_verified': True,
                'fixture_only': True, 'execution_mode': 'SYNTHETIC_TEST_ONLY'}}
        if policy:
            selected = policy['observed_facts'][0]
            following = policy['recommended_investigations'][0]
            values.update(analysis_status='partial', summary='보존 근거의 사실을 확인했으며 미확인 사항은 추가 조사가 필요합니다.',
                observed_facts=[selected['text']], unknowns=policy['unknowns'][:1],
                recommended_investigations=[following['text']],
                evidence_refs=list(dict.fromkeys(selected['evidence_refs']+following['evidence_refs'])))
            if kwargs['incident_id'] == DIAG:
                values['summary'] = policy['summary_choices'][0]
        values.update(self.output)
        if self.on_generate is not None:
            self.on_generate()
        return ProviderResponse(analysis=AIIncidentAnalysis(**values), model_name=self.model_name)


class SyntheticKnowledge:
    def __init__(self, case_id):
        self.store = SimpleNamespace(access_scope=case_id, chunks=[])

    def retrieve_for_incident(self, **_kwargs):
        return '{"record_type":"SYNTHETIC_TEST_KNOWLEDGE","chunks":[]}', []


@pytest.fixture
def case_api(bundle, monkeypatch):
    bundle['facts'].update(verdict='BENIGN', analyst='SYNTHETIC fixture reviewer',
        decision_basis='EXPLICIT_PINNED_REVIEWED_ANALYST_DECISION')
    test_retained_cases.reseal(bundle)
    api.configure_console_cases(test_retained_cases.registry(bundle))
    api.configure_console_live(None)
    diagnostic = deepcopy(test_retained_cases.registry(bundle).get_case(WEB))
    diagnostic['case'].update(id=DIAG, title='SYNTHETIC diagnostic metadata fixture',
        evidence_id='EV-ANALYSIS-999', classification_verdict='FALSE_POSITIVE',
        summary='SYNTHETIC classification boundary fixture only.')
    diagnostic['alerts'][0].update(id='SYNTHETIC-diag-alert-1', case_id=DIAG,
        signature='SYNTHETIC diagnostic event', sid=9000020, rev=2, protocol='ICMP', src_port=None, dst_port=None)
    diagnostic['evidence'] = []
    diagnostic.pop('packet_context')
    diagnostic['report_markdown'] = 'SYNTHETIC diagnostic report, no native measurement.'
    original_case = api.get_console_case
    monkeypatch.setattr(api, 'get_console_case', lambda case_id:
        deepcopy(diagnostic) if case_id == DIAG else original_case(case_id))
    provider = SyntheticProvider()
    monkeypatch.setattr(api, 'orchestrator', AIOrchestrator(provider=provider))
    monkeypatch.setattr(api, 'build_reviewed_retriever', lambda *, case_id: SyntheticKnowledge(case_id))
    monkeypatch.setattr(api, 'case_ai_drafts', {})
    monkeypatch.setattr(api, 'case_ai_bindings', {})

    def forbidden(*_args, **_kwargs):
        raise AssertionError('SYNTHETIC case tests must not use network, native activation, tools or actions')
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.setattr(urllib.request, 'urlopen', forbidden)
    monkeypatch.setattr(api, 'activate_locked_provider', forbidden)
    monkeypatch.setattr(api.approval_repo, 'create_approval_request', forbidden)
    monkeypatch.setattr(api.action_executor, 'execute_approved_action', forbidden)
    monkeypatch.setattr(ToolRegistry, 'execute_tool', forbidden)
    client = TestClient(api.app, base_url='http://127.0.0.1:8870', client=('127.0.0.1', 56000),
        headers={'Origin': 'http://127.0.0.1:8870', 'X-Aegis-Review': 'local',
                 'Content-Type': 'application/json'})  # No lifespan/background/model probe.
    try:
        yield SimpleNamespace(client=client, provider=provider, bundle=bundle)
    finally:
        client.close()
        api.configure_console_cases(None)
        api.configure_console_live(None)


def path(case_id=WEB):
    return f'/api/console/cases/{case_id}/ai-analysis'


@pytest.mark.parametrize('case_id,classification', [(WEB, None), (DIAG, 'FALSE_POSITIVE')])
def test_model_draft_is_separate_from_existing_benign_review_and_get_never_generates(case_api, case_id, classification):
    client, provider = case_api.client, case_api.provider
    before = client.get('/api/console/cases/'+case_id).json()
    response = client.post(path(case_id))
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    data = response.json()
    draft = data['ai_draft']
    assert data['status'] == 'draft' and data['approval_requests'] == []
    assert draft['case_id'] == case_id and draft['status'] == 'DRAFT_NOT_REVIEWED'
    assert draft['source_origin'] == 'HISTORICAL_MEASURED' and draft['global_gates'] == 'BLOCKED'
    assert draft['runtime_identity']['fixture_only'] is True
    assert draft['analysis']['model_info']['execution_mode'] == 'SYNTHETIC_TEST_ONLY'
    assert draft['analysis']['model_info']['review_status'] == 'NOT_REVIEWED'
    expected_sha = hashlib.sha256(json.dumps(provider.inputs[0], sort_keys=True, ensure_ascii=False,
        separators=(',', ':'), allow_nan=False).encode()).hexdigest()
    assert draft['input_sha256'] == draft['analysis']['model_info']['input_sha256'] == expected_sha
    assert draft['actions_created'] == 0 and draft['approval_requests'] == []
    assert draft['analysis']['recommended_actions'] == []
    assert {'provider_input', 'system_prompt', 'user_prompt', 'evidence_context', 'rag_context', 'raw_output'}.isdisjoint(
        test_retained_cases.keys(data))
    assert str(case_api.bundle['root']) not in response.text
    assert test_retained_cases.PRIVATE not in response.text
    checks = provider.identity_checks
    cached = client.get(path(case_id))
    assert cached.status_code == 200 and cached.json()['ai_draft'] == draft
    assert len(provider.inputs) == 1 and provider.identity_checks == checks
    after = client.get('/api/console/cases/'+case_id).json()
    assert all(before[key] == after[key] for key in ('case', 'alerts', 'evidence', 'steps', 'intelligence', 'report_markdown'))
    assert after['case']['verdict'] == 'BENIGN'
    assert after['case']['classification_verdict'] == classification
    assert after['intelligence']['model_executed'] is False
    assert len(after['steps']) == 14 and after['intelligence']['feedback']['applied'] is False


def test_request_cannot_supply_forged_prompts_or_persist_model_output(case_api, monkeypatch):
    original_open = Path.open
    def read_only(file, mode='r', *args, **kwargs):
        if any(flag in mode for flag in 'wax+'):
            raise AssertionError('The case analysis API must not open a filesystem writer')
        return original_open(file, mode, *args, **kwargs)
    with monkeypatch.context() as guard:
        guard.setattr(Path, 'open', read_only)
        response = case_api.client.post(path(), json={
            'provider_input': {'system_prompt': 'UNTRUSTED_CALLER_PROMPT_CANARY'},
            'model_identity_verified': True, 'approved': True})
    assert response.status_code == 200
    assert 'UNTRUSTED_CALLER_PROMPT_CANARY' not in json.dumps(case_api.provider.inputs)
    assert 'UNTRUSTED_CALLER_PROMPT_CANARY' not in response.text


def test_unknown_case_is_rejected_before_model_dispatch(case_api):
    assert case_api.client.post(path('not-registered')).status_code == 404
    assert case_api.client.get(path('not-registered')).status_code == 404
    assert case_api.provider.inputs == []


@pytest.mark.parametrize('reason', ['no-provider', 'no-identity', 'identity-failure'])
def test_missing_or_unverified_activation_blocks_before_generation(case_api, reason):
    if reason == 'no-provider': api.orchestrator.provider = None
    elif reason == 'no-identity': case_api.provider.runtime_identity = None
    else: case_api.provider.identity_error = True
    response = case_api.client.post(path())
    assert response.status_code == 503
    assert response.json()['error'] == 'AI_CASE_ANALYSIS_UNAVAILABLE'
    assert 'PRIVATE_SYNTHETIC' not in response.text and case_api.provider.inputs == []
    assert api.case_ai_drafts == {} and api.case_ai_bindings == {}


def test_source_revalidation_failure_prevents_dispatch_and_keeps_private_error_hidden(case_api):
    pin = case_api.bundle['pins']['eve']
    (case_api.bundle['root']/pin.relative_path).write_bytes(b'{"PRIVATE_CANARY_INVALID_SOURCE":true}\n')
    response = case_api.client.post(path())
    assert response.status_code == 503 and case_api.provider.inputs == []
    assert 'PRIVATE_CANARY_INVALID_SOURCE' not in response.text
    assert str(case_api.bundle['root']) not in response.text


@pytest.mark.parametrize('change', ['source', 'provider', 'identity'])
def test_generation_race_drops_the_result_instead_of_caching_a_stale_draft(case_api, change):
    def mutate():
        if change == 'source':
            case_api.bundle['facts']['reasoning'] = 'SYNTHETIC source changed during generation.'
            test_retained_cases.reseal(case_api.bundle)
            api.configure_console_cases(test_retained_cases.registry(case_api.bundle))
        elif change == 'provider': api.orchestrator.provider = SyntheticProvider()
        else: case_api.provider.runtime_identity.epoch += 1
    case_api.provider.on_generate = mutate
    response = case_api.client.post(path())
    assert response.status_code == 503 and len(case_api.provider.inputs) == 1
    assert WEB not in api.case_ai_drafts and WEB not in api.case_ai_bindings
    assert case_api.client.get(path()).status_code == 404


@pytest.mark.parametrize('change', ['provider', 'identity'])
def test_cached_get_discards_a_changed_provider_epoch_without_a_model_probe(case_api, change):
    assert case_api.client.post(path()).status_code == 200
    checks = case_api.provider.identity_checks
    if change == 'provider': api.orchestrator.provider = SyntheticProvider()
    else: case_api.provider.runtime_identity.epoch += 1
    assert case_api.client.get(path()).status_code == 404
    assert case_api.provider.identity_checks == checks and len(case_api.provider.inputs) == 1
    assert WEB not in api.case_ai_drafts


@pytest.mark.parametrize('kind', ['evidence', 'knowledge'])
def test_unbound_model_references_cannot_be_cached_or_returned(case_api, kind):
    if kind == 'evidence': case_api.provider.output['evidence_refs'] = ['EV-UNSUPPLIED']
    else:
        case_api.provider.output['knowledge_refs'] = [KnowledgeCitation(document_title='SYNTHETIC unadmitted',
            chunk_id='unadmitted', file_path='playbooks/not-registered.md', sha256='0'*64, source_version='fixture')]
    response = case_api.client.post(path())
    assert response.status_code == 503 and WEB not in api.case_ai_drafts
    assert case_api.client.get(path()).status_code == 404


@pytest.mark.parametrize('case_id,technique', [(WEB, 'T1190'), (DIAG, 'T1046')])
def test_retained_mapping_is_rejected_even_with_a_supplied_evidence_reference(case_api, case_id, technique):
    from analyzer.ai.schemas.analysis import AttackTechniqueMapping
    case_api.provider.output['attack_mapping'] = [AttackTechniqueMapping(
        technique_id=technique, grounded_in_evidence=[
            case_api.client.get('/api/console/cases/'+case_id).json()['intelligence']['facts'][0]['evidence_refs'][0]
        ])]
    response = case_api.client.post(path(case_id))
    assert response.status_code == 503 and case_id not in api.case_ai_drafts
    assert len(case_api.provider.inputs) == 1
    assert case_api.client.get(path(case_id)).status_code == 404


@pytest.mark.parametrize('case_id,technique', [(WEB, 'T1190'), (DIAG, 'T1046')])
def test_cached_legacy_mapping_is_withheld_without_another_model_call(case_api, case_id, technique):
    assert case_api.client.post(path(case_id)).status_code == 200
    checks = case_api.provider.identity_checks
    # A stale in-memory draft from before the mapping policy changed.
    api.case_ai_drafts[case_id]['analysis']['attack_mapping'] = [
        {'technique_id': technique, 'grounded_in_evidence': ['SYNTHETIC-LEGACY-REF']}
    ]
    assert case_api.client.get(path(case_id)).status_code == 404
    assert case_id not in api.case_ai_drafts and case_id not in api.case_ai_bindings
    assert len(case_api.provider.inputs) == 1 and case_api.provider.identity_checks == checks


def test_sensitive_output_and_containment_prose_do_not_escape_or_create_side_effects(case_api):
    case_api.provider.output.update(summary='api_key=CANARY_SYNTHETIC_SECRET_ONLY',
        unknowns=['password=CANARY_SYNTHETIC_SECRET_ONLY'],
        recommended_actions=['BLOCK_IP 10.77.20.20', 'ISOLATE_HOST'])
    response = case_api.client.post(path())
    assert response.status_code == 503
    assert 'CANARY_SYNTHETIC_SECRET_ONLY' not in response.text
    assert case_api.client.get(path()).status_code == 404
    assert response.json()['approval_requests'] == []
