"""Execute real JS case validator/render with constructed DOM/source fixtures."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from test_retained_cases import bundle, registry

NODE = shutil.which('node')
SCRIPT = Path(__file__).resolve().parents[1] / 'dashboard/static/console.js'
pytestmark = pytest.mark.skipif(NODE is None, reason='Node.js required for JS case rendering checks')
HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Initialization boundary changed');
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';}
 setAttribute(k,v){this.attributes[k]=v;}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
}
const elements=new Map();
const context={Intl,Date,performance:{now:()=>0},document:{
 createElement:tag=>new Node(tag),
 getElementById:id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);}
}};
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.testCase={validateDetail,renderCaseDetail,state};
})();`,context);
try{
 const a=context.testCase;
 a.state.scope='historical';a.state.selectedCase=input.case_id;
 a.state.detail=a.validateDetail(input.detail,input.case_id);
 a.renderCaseDetail();
 process.stdout.write(JSON.stringify({workspace:elements.get('case-workspace')}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message}));}
'''


def run(detail):
    result = subprocess.run([NODE, '-e', HARNESS, str(SCRIPT)],
        input=json.dumps({'detail': detail, 'case_id': detail['case']['id']}),
        capture_output=True, text=True, encoding='utf-8', timeout=10)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(root):
    yield root
    for child in root.get('children', []):
        if isinstance(child, dict):
            yield from nodes(child)


@pytest.mark.parametrize('status,label', [
    ('HISTORICAL_SCOPE_ONLY', '기존 관측 범위'), ('NOT VERIFIED', '미확인'),
    ('BLOCKED', '검증 대기'), ('FAIL', '과거 관측 FAIL')])
def test_actual_case_renderer_distinguishes_each_review_status(bundle, status, label):
    detail = registry(bundle).get_case('web-sql-20261125')
    detail['steps'][10]['status'] = status
    result = run(detail)
    assert not result.get('rejected'), result
    steps = [n for n in nodes(result['workspace']) if n.get('className') == 'step-row']
    assert len(steps) == 14
    labels = [n['textContent'] for n in nodes(steps[10]) if n.get('className', '').startswith('step-status')]
    assert labels == [label]


@pytest.mark.parametrize('status', ['PASS', 'UNKNOWN', '', 'NOT_VERIFIED', '<script>bad</script>'])
def test_unrecognized_step_status_rejects_detail_instead_of_showing_observed_scope(bundle, status):
    detail = registry(bundle).get_case('web-sql-20261125')
    detail['steps'][10]['status'] = status
    result = run(detail)
    assert result['rejected'] is True
    assert status not in result['message'] or status == ''


def test_packet_cards_show_source_matched_records_and_payloadless_ack_separately(bundle):
    """Constructed source/DOM fixture; not a browser or new packet measurement."""
    detail = registry(bundle).get_case('web-sql-20261125')
    context = detail['packet_context']
    result = run(detail)
    assert not result.get('rejected'), result
    rendered = list(nodes(result['workspace']))
    summary = next(item for item in rendered if item.get('className') == 'evidence-item packet-context')
    text = ' '.join(item['textContent'] for item in nodes(summary))
    assert 'ACK · payload 0 B' in text and '0x10' in text
    assert context['alert_packet']['sha256'] in text
    assert '전체 HTTP 요청이나 다른 IDS의 경보 패킷과 같은 뜻이 아닙니다.' in text
    assert '시계 동기화 미확인' in text
    assert '출발지→목적지 방향 프레임 가시성 확인' in text and '요청 프레임 가시성' not in text
    for capture in context['captures']:
        assert any(item['textContent'] == capture['matched_record_timestamp'] for item in rendered)
        assert any(item['textContent'] == f"#{capture['matched_record_ordinal']}" for item in rendered)
        assert any(item['textContent'] == f"{capture['records']}개 레코드" for item in rendered)
    assert len([item for item in rendered if item.get('className') == 'step-row']) == 14
    assert any(item.get('tag') == 'pre' and item['textContent'] == detail['report_markdown'] for item in rendered)


def test_cases_without_packet_context_or_record_metadata_keep_the_existing_evidence_cards(bundle):
    detail = registry(bundle).get_case('web-sql-20261125')
    detail.pop('packet_context')
    for item in detail['evidence']:
        for key in ('records', 'matched_record_ordinal', 'matched_record_timestamp'):
            item.pop(key)
    result = run(detail)
    assert not result.get('rejected'), result
    rendered = list(nodes(result['workspace']))
    assert not any(item.get('className') in ('evidence-item packet-context', 'packet-facts') for item in rendered)
    for item in detail['evidence']:
        assert any(row['textContent'] == 'SHA-256 ' + item['sha256'] for row in rendered)


def test_non_ack_attached_packet_does_not_receive_a_payloadless_ack_label(bundle):
    detail = registry(bundle).get_case('web-sql-20261125')
    detail['packet_context']['alert_packet'].update(tcp_flags=24, payload_bytes=5, attachment_kind='ALERT_PACKET')
    result = run(detail)
    assert not result.get('rejected'), result
    summary = next(item for item in nodes(result['workspace']) if item.get('className') == 'evidence-item packet-context')
    text = ' '.join(item['textContent'] for item in nodes(summary))
    assert '경보 첨부 프레임' in text and '0x18' in text and '5 B' in text
    assert 'ACK · payload 0 B' not in text


@pytest.mark.parametrize('change', [
    'scope', 'null-context', 'missing-capture', 'duplicate-evidence', 'foreign-evidence', 'role',
    'zero-records', 'ordinal-outside-capture', 'missing-time', 'unsafe-time', 'record-disagreement',
    'bad-hash', 'payload-outside-frame', 'ack-with-payload', 'fin-ack', 'wrong-ack-label',
    'fake-clock-pass', 'visibility-outside-capture',
])
def test_packet_metadata_cannot_show_unbound_or_inconsistent_capture_claims(bundle, change):
    detail = registry(bundle).get_case('web-sql-20261125')
    context = detail['packet_context']
    if change == 'scope': context['scope'] = 'CURRENT_RUNTIME_PASS'
    elif change == 'null-context': detail['packet_context'] = None
    elif change == 'missing-capture': context['captures'].pop()
    elif change == 'duplicate-evidence': context['captures'][1]['evidence_id'] = context['captures'][0]['evidence_id']
    elif change == 'foreign-evidence': context['captures'][0]['evidence_id'] = 'unreviewed-capture'
    elif change == 'role': context['captures'][0]['role'] = 'victim'
    elif change == 'zero-records': context['captures'][0]['records'] = 0
    elif change == 'ordinal-outside-capture': context['captures'][0]['matched_record_ordinal'] = context['captures'][0]['records'] + 1
    elif change == 'missing-time': context['captures'][0].pop('matched_record_timestamp')
    elif change == 'unsafe-time': context['captures'][0]['matched_record_timestamp'] = '<img src=x onerror=alert(1)>'
    elif change == 'record-disagreement': detail['evidence'][0]['records'] += 1
    elif change == 'bad-hash': context['alert_packet']['sha256'] = 'not-a-digest'
    elif change == 'payload-outside-frame': context['alert_packet']['payload_bytes'] = context['alert_packet']['bytes'] + 1
    elif change == 'ack-with-payload': context['alert_packet']['payload_bytes'] = 1
    elif change == 'fin-ack': context['alert_packet']['tcp_flags'] = 17
    elif change == 'wrong-ack-label': context['alert_packet']['attachment_kind'] = 'ALERT_PACKET'
    elif change == 'fake-clock-pass': context['visibility']['clock_synchronization'] = 'PASS'
    elif change == 'visibility-outside-capture': context['visibility']['sensor_request_frame_count'] = context['captures'][0]['records'] + 1
    result = run(detail)
    assert result.get('rejected') is True, result
    assert 'unreviewed-capture' not in result['message'] and '<img' not in result['message']


def test_packet_limitations_are_literal_text_without_links_or_markup(bundle):
    detail = registry(bundle).get_case('web-sql-20261125')
    sentinel = '<img src="https://example.invalid/raw.pcap" onerror="alert(1)">'
    detail['packet_context']['limitations'] = [sentinel]
    result = run(detail)
    assert not result.get('rejected'), result
    rendered = list(nodes(result['workspace']))
    assert any(item['textContent'] == sentinel and item['tag'] == 'p' for item in rendered)
    assert not any(item.get('tag') in ('img', 'script') for item in rendered)
    assert not any('example.invalid' in str(item.get('attributes', {})) for item in rendered)
