"""Synthetic retained metadata; no source, model, service, or re-test execution."""
import json
from copy import deepcopy

import pytest

from dashboard.auth_observations import OUTCOME_AUTHORITY, RULE_OUTCOMES
from dashboard.investigation_handoff import build_handoff, handoff_markdown


def work(kind='auth', rule='5712', binding='UNAVAILABLE'):
    native={'agent_id':'002','agent_name':'soc-victim','manager_name':'soc-wazuh-manager','rule_id':rule,
            'source_scope':'MANAGER_SSH_AUTH_METADATA_ONLY','location':'/var/log/auth.log','decoder':'sshd',
            'native_level':RULE_OUTCOMES[rule][0],'auth_outcome':RULE_OUTCOMES[rule][1],
            'outcome_authority':OUTCOME_AUTHORITY,'timestamp':None,'manager_timestamp':'2026-12-01T00:00:00Z',
            'private_account':'SYNTHETIC_PRIVATE_ACCOUNT_MUST_NOT_APPEAR'}
    if kind=='web':
        native.update(source_scope='MANAGER_WEB_ACCESS_METADATA_ONLY',location='journald',decoder='soc-lab-python-http',
                      rule_id='100130',native_level=3,http_method='HEAD',http_status=200)
    return {'source_binding_status':binding,'context':{'subject_type':'observation','subject_id':'obs-'+'a'*64,
        'origin':'unverified','source_origin':'NOT_VERIFIED','title':'SYNTHETIC planning fixture',
        'source_context_sha256':'b'*64,'evidence_refs':['obs-'+'a'*64],
        'native_facts':{'observation':native,'source_review':'NOT_VERIFIED','counts_as_accepted_alert':False,
                        'incident_verdict':'UNRESOLVED'}}}


@pytest.mark.parametrize('binding',['CURRENT','STALE','UNAVAILABLE'])
@pytest.mark.parametrize('rule',list(RULE_OUTCOMES))
def test_saved_auth_plan_remains_specific_after_expiry_without_promoting_authority(binding,rule):
    row=work(rule=rule,binding=binding); before=deepcopy(row); plan=build_handoff(row); report=handoff_markdown(plan)
    assert plan['status']==('SOURCE_REVIEW' if binding=='CURRENT' else 'UNAVAILABLE')
    assert len(plan['steps'])==5 and 'auth-frequency' in {x['id'] for x in plan['steps']}
    assert '한 요청이 Invalid user와 Failed password' in report and r'FALSE\_POSITIVE' in report
    assert plan['retest']['status']=='PLANNING_ONLY' and plan['retest']['results_available'] is False
    assert plan['proposal'] is None and plan['candidate_review']['writable'] is False
    assert 'SYNTHETIC_PRIVATE_ACCOUNT' not in json.dumps(plan) and row==before
    assert all(x['evidence_refs']==row['context']['evidence_refs'] for x in plan['steps'])


@pytest.mark.parametrize('binding',['CURRENT','STALE','UNAVAILABLE'])
def test_web_plan_separates_response_from_execution_and_missing_server_evidence(binding):
    row=work('web',binding=binding); plan=build_handoff(row); report=handoff_markdown(plan)
    assert plan['status']==('SOURCE_REVIEW' if binding=='CURRENT' else 'UNAVAILABLE')
    assert len(plan['steps'])==4 and 'web-target' in {x['id'] for x in plan['steps']}
    assert 'HTTP200만으로 SQL 실행' in report and '다른 요청의 로그를 대신 쓰지' in report
    assert plan['retest']['results_available'] is False and '과거 요청의 실행 증거로 소급하지' in report


@pytest.mark.parametrize(('field','value'),[('agent_id','001'),('decoder','other'),('location','journald'),
    ('native_level',True),('native_level',5),('auth_outcome','SUCCESS'),('outcome_authority','UNVERIFIED'),
    ('rule_id','999999'),('source_scope','ELK_WAZUH_ALERT_METADATA_ONLY')])
def test_wrong_auth_source_or_classification_keeps_generic_source_review(field,value):
    row=work(); row['context']['native_facts']['observation'][field]=value
    assert [x['id'] for x in build_handoff(row)['steps']]==['source-review']


@pytest.mark.parametrize(('field','value'),[('http_method',[]),('http_method','POST'),('http_status',True),
    ('http_status',600),('decoder','sshd'),('rule_id','5712')])
def test_wrong_web_metadata_cannot_borrow_service_planning(field,value):
    row=work('web'); row['context']['native_facts']['observation'][field]=value
    assert [x['id'] for x in build_handoff(row)['steps']]==['source-review']
