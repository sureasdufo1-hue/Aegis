"""Synthetic workflow fixtures; no model/source/network activation."""
import hashlib
from copy import deepcopy

from test_investigation_work_api import BASE, create, update
from test_investigation_work_api import (
    system as system,  # noqa: PLC0414 -- pytest fixture re-export
)

from dashboard.shift_handover import build_handover


def test_snapshot_is_read_only_available_with_sources_offline(system):
    client, console, state, path = system
    row = create(client, next_action="Review retained evidence").json()["work"]
    before = path.read_bytes()
    state["offline"] = True
    console.case_source = lambda *_: (_ for _ in ()).throw(AssertionError("NO_SOURCE_PROBE"))
    response = client.get(BASE + "/handover")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["counts"]["open"] == 1 and data["counts"]["questions_not_recorded"] == 1
    assert data["works"][0]["work_id"] == row["work_id"]
    assert data["works"][0]["source_binding_status"] == "NOT_CHECKED"
    assert data["writable"] is False and data["model_calls"] == data["actions_created"] == 0
    assert hashlib.sha256(data["report_markdown"].encode()).hexdigest() == data["report_sha256"]
    assert path.read_bytes() == before
    again = client.get(BASE + "/handover").json()
    assert again["snapshot_sha256"] == data["snapshot_sha256"]


def test_empty_is_not_unavailable_and_unknown_query_is_rejected(system):
    client, console, _, path = system
    data = client.get(BASE + "/handover").json()
    assert data["counts"]["total"] == 0 and not path.exists()
    assert client.get(BASE + "/handover?path=anything").status_code == 400
    assert client.get(BASE + "/handover?include_synthetic=true&include_synthetic=false").status_code == 400
    assert client.get(BASE + "/handover?include_synthetic=yes").status_code == 422
    assert client.get(BASE + "/handover", headers={"Origin": "https://external.invalid"}).status_code == 403
    console.configure(None)
    assert client.get(BASE + "/handover").status_code == 503


def test_synthetic_is_excluded_by_either_origin_label_and_rows_are_bounded(system):
    client, console, _, _ = system
    create(client)
    row = console.store.list()[0]
    synthetic = deepcopy(row)
    synthetic["context"]["source_origin"] = "SYNTHETIC"
    assert build_handover([synthetic])["counts"]["total"] == 0
    assert build_handover([synthetic], include_synthetic=True)["counts"]["total"] == 1
    copies = []
    for index in range(55):
        value = deepcopy(row)
        value["work_id"] = f"00000000-0000-4000-8000-{index:012d}"
        copies.append(value)
    view = build_handover(copies)
    assert view["counts"]["open"] == 55 and view["displayed"] == 50 and view["truncated"] is True
    assert "55" in view["report_markdown"]


def test_closed_is_business_state_and_question_evidence_is_not_pass(system):
    client, console, _, _ = system
    row = create(client).json()["work"]
    update(client, row, status="CLOSED", closure_summary="Synthetic workflow ended")
    data = client.get(BASE + "/handover").json()
    assert data["counts"]["closed"] == 1 and data["counts"]["open"] == 0
    assert not data["works"]
    row = deepcopy(console.store.list()[0]);row["status"] = "WAITING"
    row["investigation_checklist"] = {"items": [{"question": "<script>untrusted</script>", "status": "EVIDENCE_RECORDED"}]}
    view = build_handover([row])
    assert view["registered_question_counts"] == {"EVIDENCE_RECORDED": 1}
    assert "<script>" not in view["report_markdown"] and "검증 PASS가 아니" in view["report_markdown"]


def test_named_client_asset_is_published_without_opening_other_static_files():
    import asyncio

    import pytest
    from fastapi import HTTPException

    from dashboard.app import STATIC_DIR, ConsoleStaticFiles
    static = ConsoleStaticFiles(directory=str(STATIC_DIR))
    scope = {"type": "http", "method": "GET", "headers": []}
    response = asyncio.run(static.get_response("shift-handover.js", scope))
    assert response.status_code == 200 and response.headers["x-content-type-options"] == "nosniff"
    with pytest.raises(HTTPException):
        asyncio.run(static.get_response("../../AGENTS.md", scope))


def test_synthetic_input_marker_is_excluded_even_when_source_is_unverified(system):
    client, console, _, _ = system
    create(client)
    row = deepcopy(console.store.list()[0])
    row['context'].update(origin='unverified', source_origin='NOT_VERIFIED', subject_type='observation')
    row['context']['native_facts'] = {'observation': {'synthetic_marker_present': True}}
    assert build_handover([row])['synthetic_excluded_count'] == 1
    assert build_handover([row])['counts']['open'] == 0
    included = build_handover([row], include_synthetic=True)
    assert included['works'][0]['input_origin'] == 'SYNTHETIC_DECLARED'
    assert included['works'][0]['source_origin'] == 'NOT_VERIFIED'
    assert included['synthetic_excluded_count'] == 0


def test_channels_require_explicit_source_metadata_and_never_infer_from_title(system):
    client, console, _, _ = system
    create(client)
    base = console.store.list()[0]
    fixtures = [('MANAGER_SSH_AUTH_METADATA_ONLY', 'AUTHENTICATION'),
                ('MANAGER_WEB_ACCESS_METADATA_ONLY', 'WEB_ACCESS'), ('ELK_WAZUH_ALERT_METADATA_ONLY', 'ELK_METADATA')]
    for scope, channel in fixtures:
        row = deepcopy(base)
        row['context']['subject_type'] = 'observation'
        row['context']['native_facts'] = {'observation': {'source_scope': scope}}
        view = build_handover([row])
        assert view['works'][0]['channel'] == channel and view['channel_counts'][channel] == 1
        assert sum(view['channel_counts'].values()) == view['counts']['open']
    row['context']['title'] = 'SSH AI_DECEPTION_CANARY_LEAK web service'
    row['context']['native_facts'] = {'model_executed': False, 'observation': {'unknown_marker_present': True}}
    unknown = build_handover([row])
    assert unknown['works'][0]['channel'] == 'OTHER'
    assert unknown['works'][0]['input_origin'] == 'UNKNOWN_DECLARED'
    assert unknown['counts']['open'] == 1
    row['context']['native_facts']['observation'].update(source_scope=[], signature={}, rule_id=[])
    assert build_handover([row])['works'][0]['channel'] == 'OTHER'


def test_canary_channel_needs_rule_signature_and_digest_and_counts_only_open_work(system):
    client, console, _, _ = system
    create(client)
    row = deepcopy(console.store.list()[0])
    row['context'].update(subject_type='observation', origin='unverified', source_origin='NOT_VERIFIED')
    row['context']['native_facts'] = {'canary_sha256': 'a' * 64, 'observation': {
        'signature': 'AI_DECEPTION_CANARY_LEAK', 'rule_id': '100136', 'synthetic_marker_present': False}}
    view = build_handover([row])
    assert view['channel_counts']['AI_CANARY'] == 1
    assert view['works'][0]['input_origin'] == 'NOT_PROVIDED'
    row['context']['native_facts']['observation']['rule_id'] = '100135'
    assert build_handover([row])['works'][0]['channel'] == 'OTHER'
    row['status'] = 'CLOSED'
    view = build_handover([row])
    assert sum(view['channel_counts'].values()) == 0 and view['counts']['closed'] == 1



def test_handover_keeps_local_opinion_separate_and_never_exports_assessment_reason(system):
    client, console, _, _ = system
    create(client)
    row = deepcopy(console.store.list()[0])
    row["investigation_timeline"] = {"analyst_assessment": {
        "scope": "LOCAL_TIMELINE_ASSESSMENT_ONLY", "principal_trust": "LOCAL_SELF_REPORTED",
        "verdict": "BENIGN", "reason": "SYNTHETIC_PRIVATE_REASON_NOT_FOR_HANDOVER",
        "evidence_work_ids": [row["work_id"]]}}
    before = deepcopy(row)
    view = build_handover([row])
    assert view["counts"]["local_assessments_recorded"] == 1
    assert view["counts"]["local_assessments_missing"] == 0
    opinion = view["works"][0]["saved_analyst_assessment"]
    assert opinion["verdict"] == "BENIGN" and opinion["reassessed"] is False
    assert opinion["evidence_work_count"] == 1 and "reason" not in opinion
    assert "SYNTHETIC_PRIVATE_REASON" not in str(view)
    assert view["source_binding_status"] == "NOT_CHECKED" and view["actions_created"] == 0
    assert "현재 재검토 아님" in view["report_markdown"] and "판정 대상" in view["report_markdown"]
    assert row == before
    row["status"] = "CLOSED"
    assert build_handover([row])["counts"]["local_assessments_recorded"] == 0


def test_missing_opinion_never_inherits_source_verdict_or_ai_review(system):
    client, console, _, _ = system
    create(client)
    row = deepcopy(console.store.list()[0])
    row["context"]["native_facts"]["incident_verdict"] = "BENIGN"
    row["ai_review"] = {"decision": "ACCEPT"}
    view = build_handover([row])
    assert view["counts"]["local_assessments_recorded"] == 0
    assert view["counts"]["local_assessments_missing"] == 1
    assert view["works"][0]["saved_analyst_assessment"] is None
    assert "미기록은 무해" in view["report_markdown"]


def test_question_summary_labels_exclude_separate_manual_record_answers(system):
    client, console, _, _ = system
    create(client)
    row = deepcopy(console.store.list()[0])
    row["record_investigation"] = {"items": [{"status": "UNKNOWN", "answer": "Synthetic manual reason"}]}
    view = build_handover([row])
    assert view["counts"]["questions_not_recorded"] == 1
    assert view["registered_question_counts"] == {}
    assert view["works"][0]["questions_recorded"] is False
    report = view["report_markdown"]
    assert "AI 채택 질문 묶음 미등록 1" in report
    assert "AI 채택 질문만 집계하며 수동 ‘기록 확인’은 별도" in report
    assert "수동 ‘기록 확인’의 작성 여부나 전체 질문/답변/검토 상태를 추정하지 않습니다" in report


def test_assessment_counts_cover_all_open_works_before_display_limit_and_synthetic_filter(system):
    client, console, _, _ = system
    create(client)
    base = console.store.list()[0]
    rows = []
    for index in range(55):
        row = deepcopy(base)
        row["work_id"] = f"00000000-0000-4000-8000-{index:012d}"
        row["investigation_timeline"] = {"analyst_assessment": {
            "scope": "LOCAL_TIMELINE_ASSESSMENT_ONLY", "principal_trust": "LOCAL_SELF_REPORTED",
            "verdict": "UNRESOLVED", "evidence_work_ids": [row["work_id"]]}}
        rows.append(row)
    rows[0]["context"].update(origin="synthetic", source_origin="SYNTHETIC")
    view = build_handover(rows)
    assert view["displayed"] == 50 and view["counts"]["local_assessments_recorded"] == 54
    assert view["counts"]["local_assessments_missing"] == 0
    assert build_handover(rows, include_synthetic=True)["counts"]["local_assessments_recorded"] == 55
