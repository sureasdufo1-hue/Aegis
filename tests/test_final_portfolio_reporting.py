"""Reporting-only regression tests; no DOCX, Word, gallery or host operations."""
import ast
import copy
import hashlib
import json
from pathlib import Path

import pytest

from scripts.final_portfolio import data_appendices, data_questions
from scripts.final_portfolio.report_status import (
    GATE_DESIGN,
    TEMPLATE_LABEL,
    TemplateRenderer,
    load_report_status,
    render_gate_review,
    summary_lines,
    template_text,
)
from scripts.verify_master_release_gate import APPROVED_PROFILE, GATE_IDS

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def declarations(tmp_path):
    """Synthetic fixture of the declaration format, never a host observation."""
    artifact = tmp_path / 'fixture-output.txt'
    artifact.write_text('fixture command output\n', encoding='utf-8')
    entry = {
        'status': 'PASS', 'scope': 'runtime', 'provenance': 'runtime',
        'observed_at': '2026-11-23T00:00:00+00:00', 'test_id': 'TC-DECLARATION-FIXTURE',
        'command': 'fixture command', 'expected': 'fixture expected', 'actual': 'fixture actual',
        'artifacts': [{'kind': 'command_output', 'path': artifact.name,
                       'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest()}],
    }
    data = {'schema_version': 1, 'profile': APPROVED_PROFILE.copy(),
            'gates': {gate: copy.deepcopy(entry) for gate in GATE_IDS}}
    path = tmp_path / 'fixture-registry.json'
    return path, data, artifact


def review_fixture(declarations):
    path, data, _ = declarations
    path.write_text(json.dumps(data), encoding='utf-8')
    return load_report_status(path, repo_root=path.parent)


def test_missing_registry_is_blocked_with_all_approved_gate_rows(tmp_path):
    report = load_report_status(repo_root=tmp_path)
    assert report['gate_review_status'] == 'BLOCKED'
    assert {row[0] for row in report['gate_rows']} == set(GATE_IDS)
    assert all(row[-1] == 'BLOCKED' for row in report['gate_rows'])
    assert report['implementation_status'] == 'IMPLEMENTATION IN PROGRESS'
    assert report['gate_counts'] == {'PASS': 0, 'FAIL': 0, 'BLOCKED': 14}
    assert report['release_approval'] == report['test_execution'] == 'NOT VERIFIED'


def test_invalid_registry_preserves_fail_and_never_fills_missing_gates_with_pass(tmp_path):
    path = tmp_path / 'invalid.json'
    path.write_text('not valid JSON', encoding='utf-8')
    report = load_report_status(path, repo_root=tmp_path)
    assert report['gate_review_status'] == 'FAIL'
    assert all(row[-1] == 'BLOCKED' for row in report['gate_rows'])


def test_complete_declarations_can_pass_only_offline_review(declarations):
    report = review_fixture(declarations)
    assert report['gate_review_status'] == 'PASS'
    assert all(row[-1] == 'PASS' and 'offline review only' in row[-2] for row in report['gate_rows'])
    assert report['implementation_status'] == 'IMPLEMENTATION IN PROGRESS'
    assert report['release_approval'] == report['test_execution'] == 'NOT VERIFIED'
    assert report['live_validation'].startswith('NOT VERIFIED')
    assert 'IMPLEMENTATION COMPLETE' not in '\n'.join(summary_lines(report))


def test_artifact_mutation_is_not_hidden_by_preexisting_positive_catalogs(declarations):
    report = review_fixture(declarations)
    assert report['gate_review_status'] == 'PASS'
    declarations[2].write_text('changed bytes\n', encoding='utf-8')
    report = load_report_status(declarations[0], repo_root=declarations[0].parent)
    assert report['gate_review_status'] == 'FAIL'
    assert not any(row[-1] == 'PASS' for row in report['gate_rows'])


def test_synthetic_declarations_cannot_be_promoted_by_report_builder(declarations):
    for entry in declarations[1]['gates'].values():
        entry['provenance'] = 'synthetic'
    report = review_fixture(declarations)
    assert report['gate_review_status'] == 'BLOCKED'
    assert all(row[-1] == 'BLOCKED' for row in report['gate_rows'])


def test_extra_prototype_gates_do_not_replace_baseline_gates(declarations):
    data = declarations[1]['gates']
    data['GATE-SOAR-01'] = data['GATE-TLS-01'] = copy.deepcopy(data['GATE-HOST-01'])
    report = review_fixture(declarations)
    assert [row[0] for row in report['gate_rows']] == [row[0] for row in GATE_DESIGN]
    assert len(report['gate_rows']) == len(GATE_IDS) == 14
    assert {'GATE-SIEM-01', 'GATE-ANALYSIS-01'} <= {row[0] for row in report['gate_rows']}


def test_mixed_release_counts_and_vmware_reference_do_not_certify_release(declarations):
    for name in ('GATE-ANALYSIS-01', 'GATE-TUNE-01', 'GATE-E2E-01', 'GATE-PORTFOLIO-01'):
        declarations[1]['gates'][name] = {'status': 'BLOCKED', 'reason': 'Full acceptance remains open'}
    report = review_fixture(declarations)
    assert report['gate_counts'] == {'PASS': 10, 'FAIL': 0, 'BLOCKED': 4}
    assert report['gate_review_status'] == 'BLOCKED'
    assert report['implementation_status'] == 'IMPLEMENTATION IN PROGRESS'
    assert report['release_approval'] == 'NOT VERIFIED'
    text = '\n'.join(summary_lines(report))
    assert 'PASS 10 / FAIL 0 / BLOCKED 4' in text
    assert 'VMware Workstation Pro' in report['gate_rows'][0][2]
    assert 'Hyper-V' not in str(report['gate_rows'])


class FakeRenderer:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def record(*args, **kwargs):
            self.calls.append((name, args, kwargs))
        return record


def test_gate_rendering_uses_evaluator_rows_without_document_construction(tmp_path):
    report = load_report_status(repo_root=tmp_path)
    renderer = FakeRenderer()
    render_gate_review(renderer, object(), report)
    table = next(call for call in renderer.calls if call[0] == 'add_custom_table')
    assert table[1][2] == report['gate_rows']
    assert all(row[-1] == 'BLOCKED' for row in table[1][2])
    assert '오프라인' in renderer.calls[0][1][1]


@pytest.mark.parametrize('method', ['add_body_p', 'add_bullet_p', 'add_code_box'])
def test_legacy_narratives_and_code_are_labeled_unknown(method):
    renderer = FakeRenderer()
    boundary = TemplateRenderer(renderer)
    getattr(boundary, method)(object(), '기존 실측/완료 수동서술')
    assert TEMPLATE_LABEL in renderer.calls[0][1][1]
    assert template_text(template_text('legacy')) == template_text('legacy')


def test_legacy_callout_cannot_be_mistaken_for_release_approval():
    renderer = FakeRenderer()
    TemplateRenderer(renderer).add_callout_box(object(), '공식 승인', '과거 수동 선언')
    assert all(value.startswith(TEMPLATE_LABEL) for value in renderer.calls[0][1][1:3])


@pytest.mark.parametrize('method', ['add_body_p', 'add_bullet_p'])
def test_bold_prefix_claims_remain_inside_the_unverified_quotation(method):
    renderer = FakeRenderer()
    getattr(TemplateRenderer(renderer), method)(object(), '본문', bold_prefix='실측 완료: ')
    _, args, kwargs = renderer.calls[0]
    assert args[1].startswith(TEMPLATE_LABEL) and '«실측 완료: 본문»' in args[1]
    assert 'bold_prefix' not in kwargs


def test_legacy_table_result_and_measurement_columns_are_never_actual_pass():
    renderer = FakeRenderer()
    TemplateRenderer(renderer).add_custom_table(
        object(), ['항목', '실측 달성치', '최종 판정'], [['MTTD', '0.08초', 'PASS']])
    table = renderer.calls[-1][1][2]
    assert table[0][0].startswith(TEMPLATE_LABEL)
    assert table[0][1:] == ['NOT VERIFIED', 'BLOCKED']


@pytest.mark.parametrize('original', [None, {'id': 'EV-LEGACY', 'result': 'PASS', 'details': '무손실'}])
def test_existing_image_labels_override_positive_badges_without_mutation(original):
    renderer = FakeRenderer()
    before = copy.deepcopy(original)
    TemplateRenderer(renderer).add_evidence_figure(object(), 'existing.jpg', '증거', '완료', meta_data=original)
    name, args, kwargs = renderer.calls[0]
    assert name == 'add_evidence_figure' and args[1] == 'existing.jpg'
    assert args[2].startswith(TEMPLATE_LABEL) and args[3].startswith(TEMPLATE_LABEL)
    assert kwargs['meta_data']['result'] == 'BLOCKED'
    assert kwargs['meta_data']['data_provenance'] == 'UNKNOWN'
    assert kwargs['meta_data']['details'].startswith(TEMPLATE_LABEL)
    assert original == before


def test_manual_question_answers_are_quoted_and_references_are_not_execution_evidence():
    assert len(data_questions.qa_list) == 23
    for question, answer, reference in data_questions.qa_list:
        assert question.startswith(TEMPLATE_LABEL) and answer.startswith(TEMPLATE_LABEL)
        assert '실행 증거 미연결' in reference and 'NOT VERIFIED' in reference


def test_appendix_catalogs_do_not_certify_evidence_mapping_or_test_counts():
    assert all(row[3] == 'BLOCKED' and row[2].startswith(TEMPLATE_LABEL) for row in data_appendices.EV_DATA)
    assert all(row[-1] == 'BLOCKED' for row in data_appendices.MITRE_CAT)
    assert all(row[1] == 'NOT VERIFIED' and row[-1] == 'BLOCKED' for row in data_appendices.TEST_CAT)
    assert all(row[0].startswith(TEMPLATE_LABEL) for row in data_appendices.CMD_DATA[1:])


def test_cli_summary_never_invents_current_test_counts_or_final_approval(tmp_path):
    text = '\n'.join(summary_lines(load_report_status(repo_root=tmp_path)))
    assert 'Offline gate review: BLOCKED' in text
    assert 'Test execution/counts: NOT VERIFIED' in text
    assert 'Release approval: NOT VERIFIED' in text
    assert not any(claim in text for claim in ('100%', '87', '193 Tests', 'IMPLEMENTATION COMPLETE'))


def test_sources_use_template_boundary_and_no_import_time_export():
    builder = ast.parse((ROOT / 'scripts/final_portfolio/builder.py').read_text(encoding='utf-8'))
    bindings = {target.id: node.value.attr for node in builder.body if isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name)
                and node.value.value.id == '_template' for target in node.targets if isinstance(target, ast.Name)}
    assert set(bindings) == {'add_body_p', 'add_bullet_p', 'add_callout_box', 'add_code_box',
                            'add_custom_table', 'add_evidence_figure'}
    for name in ('builder.py',):
        tree = ast.parse((ROOT / 'scripts/final_portfolio' / name).read_text(encoding='utf-8'))
        assert not any(isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                       and isinstance(node.value.func, ast.Name)
                       and node.value.func.id == 'build_master_portfolio_document' for node in tree.body)
    cli_source = (ROOT / 'scripts/generate_final_master_portfolio_docx.py').read_text(encoding='utf-8')
    assert 'summary_lines(status)' in cli_source and 'load_report_status(args.registry)' in cli_source
    assert 'ALL FINAL MASTER PORTFOLIO DELIVERABLES COMPLETED' not in cli_source
    assert '100% PASS' not in cli_source and '192 Passed' not in cli_source
