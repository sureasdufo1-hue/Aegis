"""Synthetic home-card contracts; retained work never becomes live threat data."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which('node')
MODULE = Path(__file__).resolve().parents[1] / 'dashboard/static/canary-work-summary.js'


def row(ordinal, *, checked=False, synthetic=False, closed=False):
    return {'work_id': f'00000000-0000-4000-8000-{ordinal:012d}', 'status': 'CLOSED' if closed else 'NEW',
        'context': {'subject_type': 'observation', 'origin': 'unverified', 'source_origin': 'NOT_VERIFIED',
            'source_context_sha256': 'a' * 64, 'native_facts': {'canary_sha256': 'b' * 64,
                'source_review': 'NOT_VERIFIED', 'counts_as_accepted_alert': False, 'incident_verdict': 'UNRESOLVED',
                'model_executed': not synthetic,
                'observation': {'source_review': 'NOT_VERIFIED', 'counts_as_accepted_alert': False,
                    'signature': 'AI_DECEPTION_CANARY_CHECKED' if checked else 'AI_DECEPTION_CANARY_LEAK',
                    'rule_id': '100135' if checked else '100136', 'native_level': 3 if checked else 10,
                    'synthetic_marker_present': synthetic, 'manager_timestamp': '2026-11-30T13:12:10.488+0000'}}}}


def model():
    works = [row(1), row(2, checked=True), row(3, synthetic=True), row(4, closed=True)]
    works[0]['investigation_checklist'] = {'source_context_sha256': 'a' * 64,
        'items': [{'status': 'EVIDENCE_RECORDED'}, {'status': 'UNKNOWN'}]}
    return {'loading': False, 'list': {'scope': 'LOCAL_INVESTIGATION_WORK_ONLY', 'store_status': 'AVAILABLE',
        'works': works, 'followup_summary': {'scope': 'LOCAL_INVESTIGATION_FOLLOWUP_ONLY',
            'active_work_only': True, 'candidates_status': 'AVAILABLE', 'proposal_work_ids': [works[0]['work_id']]}}}


def run(value, render=False):
    if not NODE:
        pytest.skip('Node.js unavailable')
    script = """
const fs = require('node:fs'), vm = require('node:vm');
vm.runInThisContext(fs.readFileSync(process.argv[1], 'utf8'));
const model = JSON.parse(fs.readFileSync(0, 'utf8'));
if (process.argv[2] === 'render') {
 class Element {constructor(tag) {this.tag=tag;this.children=[];this.dataset={};this.attrs={};}
 append(...nodes){this.children.push(...nodes);} replaceChildren(...nodes){this.children=nodes;}
 setAttribute(key,value){this.attrs[key]=value;}}
 globalThis.document={createElement:tag=>new Element(tag)};
 const root=new Element('main'); AegisCanaryWorkSummary.render(root,model);
 process.stdout.write(JSON.stringify(root));
} else process.stdout.write(JSON.stringify(AegisCanaryWorkSummary.project(model)));
"""
    result = subprocess.run([NODE, '-e', script, str(MODULE), 'render' if render else 'project'],
        input=json.dumps(value), capture_output=True, text=True, encoding='utf-8', check=True)
    return json.loads(result.stdout)


def test_home_counts_work_not_alerts_excludes_synthetic_and_closed_and_preserves_audit_roles():
    data = run(model())
    assert data['status'] == 'AVAILABLE'
    assert data['counts'] == {'active': 2, 'checked': 1, 'leak': 1, 'unknownAnswers': 1,
                              'savedQuestions': 2, 'proposalWorks': 1}
    assert len(data['synthetic']) == data['closed'] == 1
    assert data['active'][0]['modelAudit'] is True
    assert data['synthetic'][0]['modelAudit'] is False


@pytest.mark.parametrize('value', [{'loading': True}, {'list': None}, {'list': {'store_status': 'UNAVAILABLE'}}])
def test_unavailable_and_loading_do_not_become_zero(value):
    data = run(value)
    assert data['status'] in {'UNAVAILABLE', 'LOADING'} and 'counts' not in data


@pytest.mark.parametrize('change', [
    lambda x: x['list']['works'][0]['context']['native_facts']['observation'].update(synthetic_marker_present=None),
    lambda x: x['list']['works'][0]['context']['native_facts']['observation'].update(signature='__proto__'),
    lambda x: x['list']['works'][0]['context']['native_facts']['observation'].update(rule_id='100135'),
    lambda x: x['list']['works'][0]['context']['native_facts'].update(model_executed='true'),
    lambda x: x['list']['works'][0]['context'].update(source_origin='MEASURED'),
    lambda x: x['list']['works'].append(deepcopy(x['list']['works'][0])),
])
def test_invalid_provenance_rule_or_duplicate_work_never_yields_plausible_counts(change):
    value = model(); change(value)
    assert run(value) == {'status': 'UNAVAILABLE'}


def test_partial_candidate_lookup_is_unknown_not_zero_and_empty_work_is_explicit():
    value = model(); value['list']['followup_summary']['candidates_status'] = 'PARTIAL'
    data = run(value)
    assert data['counts']['proposalWorks'] is None and data['active'][0]['candidateRetained'] is None
    value['list']['works'] = []
    assert run(value)['counts']['active'] == 0


def test_rendered_meters_and_drilldowns_keep_work_scope_without_live_or_approval_claims():
    rendered = run(model(), render=True)
    def flatten(element):
        yield element
        for child in element.get('children', []):
            yield from flatten(child)
    nodes = list(flatten(rendered)); text = ' '.join(node.get('textContent', '') for node in nodes)
    assert '실시간 경보·실제 비밀 유출 건수와 구분' in text and '현재 모델 실행·최신 AI 검토' in text
    meters = [node for node in nodes if node['tag'] == 'meter']
    assert [(node['value'], node['max']) for node in meters] == [(1, 2), (1, 2)]
    links = [node for node in nodes if node.get('dataset', {}).get('workAction') == 'open']
    assert {node['dataset']['workId'] for node in links} == {row(1)['work_id'], row(2)['work_id'], row(3)['work_id']}


def test_home_module_is_served_without_publishing_legacy_static_files():
    from fastapi.testclient import TestClient

    from dashboard.app import app

    with TestClient(app) as client:
        page = client.get('/')
        assert '/static/canary-work-summary.js' in page.text
        for name in ('canary-work-summary.js', 'canary-work-summary.css'):
            response = client.get('/static/' + name)
            assert response.status_code == 200
            assert response.headers['x-content-type-options'] == 'nosniff'
        assert client.get('/static/threat_matrix.html').status_code == 404
