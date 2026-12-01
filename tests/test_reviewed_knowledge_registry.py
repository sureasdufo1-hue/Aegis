"""Local publication copies only; no model, runtime or human approval is faked."""
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from analyzer.ai.rag import reviewed_registry as registry
from analyzer.ai.rag.knowledge_store import KnowledgeStore

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'web-sql-20261125': 'web-marker-packet-context',
    'diagnostic-20261124': 'diagnostic-classification-boundary',
}


@pytest.fixture
def publication(tmp_path):
    """Copy the exact checked-in reviewed publication; mutations stay private."""
    raw = (ROOT / registry.CATALOG_PATH).read_bytes()
    catalog = json.loads(raw)
    files = [registry.CATALOG_PATH]
    for row in catalog['documents']:
        files.append('docs/06-detection/' + row['admission']['relative_path'])
        files.extend(source['path'] for source in row['source_evidence'])
    for relative in dict.fromkeys(files):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / relative).read_bytes())
    start = datetime.fromisoformat(catalog['documents'][0]['admission']['valid_from'])
    return {'root': tmp_path, 'catalog': catalog, 'raw': raw, 'now': start+timedelta(seconds=1)}


def build(publication, case_id=None, *, now=None):
    return registry.build_reviewed_retriever(root=publication['root'], case_id=case_id,
        clock=lambda: publication['now'] if now is None else now)


def document_ids(chunks):
    return {chunk.chunk_id.rsplit('-sec', 1)[0] for chunk in chunks}


def document_row(publication, case_id):
    return next(row for row in publication['catalog']['documents'] if row['case_ids'] == [case_id])


def test_default_store_stays_empty_while_explicit_catalog_admits_exact_two_documents(publication):
    assert KnowledgeStore().chunks == []
    assert hashlib.sha256(publication['raw']).hexdigest() == registry.CATALOG_SHA256
    assert document_ids(build(publication).store.chunks) == set(EXPECTED.values())
    extra = publication['root'] / 'docs/06-detection/knowledge/UNREVIEWED.md'
    extra.write_text('# Not registered\nCANARY_UNREVIEWED_CONTENT\n', encoding='utf-8')
    assert document_ids(build(publication).store.chunks) == set(EXPECTED.values())
    assert all('CANARY' not in chunk.content for chunk in build(publication).store.chunks)


def test_registered_sources_review_identity_and_user_selected_thirty_days_are_recorded(publication):
    catalog = publication['catalog']
    assert catalog['user_validity_days'] == 30
    assert catalog['decision_basis'] == 'USER_REQUESTED_REVIEW_REGISTRATION_AND_30_DAY_VALIDITY'
    for row in catalog['documents']:
        admission = row['admission']
        assert admission['review_status'] == 'APPROVED'
        assert admission['reviewed_by'] == 'Codex 증거 대조 검토(사용자 위임)'
        assert admission['review_reference'] == catalog['review_reference']
        start = datetime.fromisoformat(admission['valid_from'])
        until = datetime.fromisoformat(admission['valid_until'])
        assert datetime.fromisoformat(admission['reviewed_at']) == start
        assert until-start == timedelta(days=30)
        raw = (publication['root'] / 'docs/06-detection' / admission['relative_path']).read_bytes()
        assert len(raw) == admission['byte_length'] and hashlib.sha256(raw).hexdigest() == admission['sha256']
        for source in row['source_evidence']:
            assert hashlib.sha256((publication['root']/source['path']).read_bytes()).hexdigest() == source['sha256']


@pytest.mark.parametrize('case_id,query', [('web-sql-20261125', 'Suricata ACK'),
    ('diagnostic-20261124', 'ICMP')])
def test_case_selector_restricts_retrieval_and_citations_to_its_exact_document(publication, case_id, query):
    retriever = build(publication, case_id)
    assert document_ids(retriever.store.chunks) == {EXPECTED[case_id]}
    context, citations = retriever.retrieve_for_incident([query], [])
    output = json.loads(context)
    assert citations and len(citations) == len(output['chunks'])
    expected = document_row(publication, case_id)['admission']
    for citation, chunk in zip(citations, output['chunks'], strict=True):
        assert citation.chunk_id.startswith(EXPECTED[case_id]+'-sec')
        assert citation.sha256 == chunk['sha256'] == expected['sha256']
        assert citation.source_version == chunk['source_version'] == expected['source_version']
        assert citation.file_path == 'docs/06-detection/' + expected['relative_path']
    assert output['instructions_allowed'] is False
    assert output['retrieval_score_kind'] == 'KEYWORD_OVERLAP_NOT_CONFIDENCE'
    assert str(publication['root']) not in context


def test_unknown_cases_are_rejected_without_reflecting_the_selector(publication):
    case_id = '/var/log/CANARY_PRIVATE_CASE'
    with pytest.raises(registry.ReviewedKnowledgeUnavailable) as caught:
        build(publication, case_id)
    assert str(caught.value) == 'REVIEWED_KNOWLEDGE_CASE_NOT_REGISTERED'
    assert case_id not in str(caught.value)


def test_expiry_and_not_yet_valid_publication_cannot_yield_cached_knowledge(publication):
    row = publication['catalog']['documents'][0]['admission']
    assert build(publication).store.chunks
    until = datetime.fromisoformat(row['valid_until'])
    before = datetime.fromisoformat(row['valid_from'])-timedelta(microseconds=1)
    assert build(publication, now=until).store.chunks == []
    assert build(publication, now=before).store.chunks == []


def test_same_length_document_tamper_is_rejected_after_a_successful_read(publication):
    case_id = 'web-sql-20261125'
    retriever = build(publication, case_id)
    assert retriever.store.chunks
    row = document_row(publication, case_id)
    path = publication['root']/'docs/06-detection'/row['admission']['relative_path']
    raw = path.read_bytes()
    path.write_bytes(b'!' + raw[1:])
    assert retriever.store.chunks == []
    assert retriever.store.search('Suricata ACK') == []
    assert retriever.store.rejections == {EXPECTED[case_id]: 'KNOWLEDGE_SOURCE_OR_CONTENT_UNAVAILABLE'}
    assert document_ids(build(publication).store.chunks) == {EXPECTED['diagnostic-20261124']}


def test_unreviewed_secret_append_is_neither_exposed_nor_cited(publication):
    case_id = 'diagnostic-20261124'
    row = document_row(publication, case_id)
    path = publication['root']/'docs/06-detection'/row['admission']['relative_path']
    path.write_bytes(path.read_bytes()+b'\ntoken=CANARY_TEST_ONLY_NOT_A_REAL_SECRET\n')
    context, citations = build(publication, case_id).retrieve_for_incident(['ICMP'], [])
    assert citations == [] and 'CANARY' not in context
    assert json.loads(context)['admission_result'] == 'NO_APPROVED_MATCHING_KNOWLEDGE'


@pytest.mark.parametrize('change', ['same-ids-new-reviewer', 'same-ids-new-hash'])
def test_self_asserted_manifest_replacement_cannot_replace_the_publication_pin(publication, change):
    path = publication['root']/registry.CATALOG_PATH
    value = json.loads(publication['raw'])
    item = value['documents'][0]['admission']
    if change == 'same-ids-new-reviewer': item['reviewed_by'] = 'CANARY_UNREVIEWED_ADMIN'
    else: item['sha256'] = '0'*64
    path.write_text(json.dumps(value, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(registry.ReviewedKnowledgeUnavailable) as caught:
        build(publication)
    assert str(caught.value) == 'REVIEWED_KNOWLEDGE_PUBLICATION_UNAVAILABLE'
    assert 'CANARY' not in str(caught.value)


def test_missing_or_oversized_catalog_is_unavailable_without_fallback(publication):
    path = publication['root']/registry.CATALOG_PATH
    path.unlink()
    with pytest.raises(registry.ReviewedKnowledgeUnavailable, match='^REVIEWED_KNOWLEDGE_PUBLICATION_UNAVAILABLE$'):
        build(publication)
    path.write_bytes(b'x'*16385)
    with pytest.raises(registry.ReviewedKnowledgeUnavailable, match='^REVIEWED_KNOWLEDGE_PUBLICATION_UNAVAILABLE$'):
        build(publication)
