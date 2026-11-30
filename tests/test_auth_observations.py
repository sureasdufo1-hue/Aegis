"""Synthetic SSH classifications only; no authentication, Docker or model calls."""
import json
import os
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from dashboard import collection_logs as collection
from dashboard.auth_observations import (
    OUTCOME_AUTHORITY,
    RULE_OUTCOMES,
    SCOPE,
    AuthenticationObservationUnavailable,
    authentication_observation_context,
    build_authentication_observations,
)
from dashboard.service_observations import build_service_observations

NOW = datetime(2026, 11, 29, 0, 20, tzinfo=UTC)
PRIVATE_USER = "SYNTHETIC_ACCOUNT_NEVER_PUBLIC"


def raw(rule_id="5715"):
    level, outcome = RULE_OUTCOMES[rule_id]
    return {"manager_name": "soc-wazuh-manager", "manager_alert_id": "1795911540.123",
            "agent_id": "002", "agent_name": "soc-victim", "agent_ip": "10.77.30.20",
            "location": "/var/log/auth.log", "decoder": "sshd", "rule_id": rule_id, "native_level": level,
            "auth_outcome": outcome, "user_ref": None, "src_ip": "10.77.20.20", "src_port": "54444",
            "manager_timestamp": "2026-11-29T00:19:00Z"}


def snapshot(rows=None, *, observed_at=NOW, source_available=True):
    return build_authentication_observations([raw()] if rows is None else rows,
                                            observed_at=observed_at, source_available=source_available)


@pytest.mark.parametrize("rule_id", ["5710", "5712", "5715", "5716", "5720", "5760", "5763"])
def test_exact_native_classification_never_becomes_a_compromise_verdict(rule_id):
    value = snapshot([raw(rule_id)])
    row = value["rows"][0]
    assert value["scope"] == SCOPE and value["status"] == "CONNECTED" and len(row) == 24
    assert (row["native_level"], row["auth_outcome"]) == RULE_OUTCOMES[rule_id]
    assert row["outcome_authority"] == OUTCOME_AUTHORITY
    assert row["source_review"] == "NOT_VERIFIED" and row["counts_as_accepted_alert"] is False
    assert row["incident_verdict"] == "UNRESOLVED"
    assert row["timestamp"] is row["index"] is row["document_id"] is None
    assert row["agent_ip"] == "10.77.30.20" and row["src_ip"] == "10.77.20.20" and "dst_ip" not in row
    assert row["src_port"] == 54444 and row["user_ref"] is None
    context = authentication_observation_context(value, row["id"], now=NOW)
    assert context["origin"] == "unverified" and context["signals"] == [] and context["observed_at"] is None
    assert len(context["native_facts"]["observation"]) <= 32


def test_absent_native_ip_port_and_user_are_not_guessed():
    value = snapshot([{**raw(), "src_ip": None, "src_port": None, "agent_ip": None}])
    row = value["rows"][0]
    assert row["src_ip"] is row["src_port"] is row["agent_ip"] is row["user_ref"] is None
    assert snapshot([{**raw(), "src_port": 0}])["rows"][0]["src_port"] == 0


def test_receipt_time_and_tail_order_do_not_change_manager_bound_identity():
    first = snapshot()
    later = snapshot([{**raw(), "manager_alert_id": "1795911540.124"}, raw()], observed_at=NOW + timedelta(seconds=20))
    identity = first["rows"][0]["id"]
    assert later["rows"][1] == first["rows"][0]
    original = authentication_observation_context(first, identity, now=NOW)
    updated = authentication_observation_context(later, identity, now=NOW + timedelta(seconds=20))
    assert original["source_context_sha256"] == updated["source_context_sha256"]
    assert original["native_facts"]["observed_at_utc"] != updated["native_facts"]["observed_at_utc"]
    assert len(snapshot([raw(), raw()])["rows"]) == 1
    web = {key: value for key, value in raw().items() if key not in {"auth_outcome", "user_ref", "src_port"}}
    web.update(location="journald", decoder="soc-lab-python-http", rule_id="100130", native_level=3,
               http_method="HEAD", http_status="200")
    assert build_service_observations([web], observed_at=NOW, source_available=True)["rows"][0]["id"] != identity


@pytest.mark.parametrize("change", ["outcome", "level", "rule", "source", "user", "port", "raw_field"])
def test_unknown_or_inconsistent_metadata_is_unavailable_and_never_echoed(change):
    item = raw()
    if change == "outcome":
        item["auth_outcome"] = "FAILURE"
    elif change == "level":
        item["native_level"] = 5
    elif change == "rule":
        item["rule_id"] = "5799"
    elif change == "source":
        item["location"] = "journald"
    elif change == "user":
        item["user_ref"] = PRIVATE_USER
    elif change == "port":
        item["src_port"] = True
    else:
        item["full_log"] = "PRIVATE_RAW_NEVER_PUBLIC"
    result = snapshot([item])
    assert result["status"] == "UNAVAILABLE" and result["rows"] == []
    assert "PRIVATE_" not in str(result)


def test_complete_empty_old_future_and_failed_source_remain_distinct():
    assert snapshot([])["status"] == "CONNECTED"
    unavailable = snapshot([], source_available=False)
    assert unavailable["status"] == "UNAVAILABLE" and unavailable["expires_at"] is None
    rows = [{**raw(), "manager_timestamp": "2026-11-29T00:04:59Z"},
            {**raw(), "manager_timestamp": "2026-11-29T00:20:01Z"}]
    assert snapshot(rows)["status"] == "CONNECTED" and snapshot(rows)["rows"] == []


@pytest.mark.parametrize("change", ["expired", "not_yet_observed", "stale", "accepted", "authority", "id"])
def test_expired_or_corrupted_cache_cannot_supply_a_new_intake(change):
    value, current = snapshot(), NOW
    identity = value["rows"][0]["id"]
    if change == "expired":
        current += timedelta(seconds=60)
    elif change == "not_yet_observed":
        current -= timedelta(seconds=1)
    elif change == "stale":
        value["status"] = "STALE"
    elif change == "accepted":
        value["rows"][0]["counts_as_accepted_alert"] = True
    elif change == "authority":
        value["rows"][0]["outcome_authority"] = "CONFIRMED_COMPROMISE"
    else:
        identity = "obs-" + "0" * 64
    before = deepcopy(value)
    with pytest.raises(AuthenticationObservationUnavailable, match="^AUTHENTICATION_OBSERVATION_UNAVAILABLE$"):
        authentication_observation_context(value, identity, now=current)
    assert value == before


def event(rule_id="5715", *, message=None):
    item = raw(rule_id)
    prefix = "Accepted password for " if item["auth_outcome"] == "SUCCESS" else "Failed password for invalid user " if rule_id in {"5710", "5712"} else "Failed password for "
    message = message or prefix + PRIVATE_USER + " from 10.77.20.20 port 54444 ssh2"
    return {"id": item["manager_alert_id"], "timestamp": item["manager_timestamp"], "manager": {"name": item["manager_name"]},
            "agent": {"id": "002", "name": "soc-victim", "ip": "10.77.30.20"},
            "rule": {"id": rule_id, "level": item["native_level"], "description": "SYNTHETIC account " + PRIVATE_USER},
            "decoder": {"name": "sshd"}, "predecoder": {"program_name": "sshd"}, "location": "/var/log/auth.log",
            "full_log": "Nov 29 00:19:00 victim sshd[1234]: " + message,
            "data": {"srcip": item["src_ip"], "srcport": item["src_port"], "dstuser": PRIVATE_USER,
                     "payload": "PRIVATE_PAYLOAD_NEVER_PUBLIC", "url": "/private?token=PRIVATE_QUERY_NEVER_PUBLIC"}}


def native_tail(tmp_path, monkeypatch, capsys, events):
    alerts, operations = tmp_path / "alerts.json", tmp_path / "ossec.log"
    alerts.write_bytes(b"".join(json.dumps(value).encode() + b"\n" for value in events))
    operations.write_bytes(b"")
    original_open = os.open
    paths = {"/var/ossec/logs/alerts/alerts.json": alerts, "/var/ossec/logs/ossec.log": operations}
    monkeypatch.setattr(os, "open", lambda path, flags: original_open(paths[path], flags))
    namespace = {}
    exec(collection.TAIL_PROGRAM, namespace)  # noqa: S102 - Fixed parser over temporary fixtures only.
    return json.loads(capsys.readouterr().out), namespace


@pytest.mark.parametrize("rule_id", ["5710", "5712", "5715", "5716", "5720", "5760", "5763"])
def test_native_rule_and_sshd_message_must_agree_without_exporting_accounts_or_raw_records(tmp_path, monkeypatch, capsys, rule_id):
    value, namespace = native_tail(tmp_path, monkeypatch, capsys, [event(rule_id)])
    auth = value["authentication_observations"]
    assert auth["source_available"] is True and len(auth["rows"]) == 1
    assert auth["rows"][0]["auth_outcome"] == RULE_OUTCOMES[rule_id][1]
    assert value["rows"][0]["message"] is None and value["rows"][0]["message_withheld"] is True
    assert PRIVATE_USER not in json.dumps(value) and "PRIVATE_PAYLOAD" not in json.dumps(value)
    assert "full_log" not in json.dumps(value) and "PRIVATE_QUERY" not in json.dumps(value)
    reference = namespace["user_reference"](PRIVATE_USER)
    assert reference.startswith("user-sha256:") and len(reference) == 76
    assert auth["rows"][0]["user_ref"] == reference
    assert reference == namespace["user_reference"](PRIVATE_USER)
    assert reference != namespace["user_reference"]("SYNTHETIC_DIFFERENT_ACCOUNT")


def test_normal_and_failure_share_only_source_bound_user_reference_and_journal_copy_is_excluded(tmp_path, monkeypatch, capsys):
    success, failure, duplicate = event(), event("5760"), event()
    failure["id"] = "1795911540.124"
    duplicate.update(id="1795911540.125", location="journald")
    value, _ = native_tail(tmp_path, monkeypatch, capsys, [success, failure, duplicate])
    rows = value["authentication_observations"]["rows"]
    assert len(rows) == 2 and rows[0]["user_ref"] == rows[1]["user_ref"]
    assert rows[0]["manager_alert_id"] != rows[1]["manager_alert_id"]
    assert PRIVATE_USER not in json.dumps(value) and len(value["rows"]) == 3


def test_missing_native_dstuser_does_not_fall_back_to_other_names_or_message_text(tmp_path, monkeypatch, capsys):
    selected = event()
    del selected["data"]["dstuser"]
    selected["data"]["user"] = PRIVATE_USER
    value, _ = native_tail(tmp_path, monkeypatch, capsys, [selected])
    assert value["authentication_observations"]["rows"][0]["user_ref"] is None
    assert PRIVATE_USER not in json.dumps(value)


def test_mismatched_success_rule_does_not_invent_success_or_break_existing_web_scope(tmp_path, monkeypatch, capsys):
    value, _ = native_tail(tmp_path, monkeypatch, capsys, [event("5715", message="Failed password for " + PRIVATE_USER)])
    assert value["authentication_observations"] == {"source_available": False, "rows": []}
    assert value["sources"][0]["status"] == "AVAILABLE"
    assert value["service_observations"] == [] and len(value["rows"]) == 1


@pytest.mark.parametrize('message', ['Invalid user SYNTHETIC_ACCOUNT_NEVER_PUBLIC from 10.77.20.20 port 54444',
    'Failed password for invalid user SYNTHETIC_ACCOUNT_NEVER_PUBLIC from 10.77.20.20 port 54444 ssh2'])
def test_nonexistent_user_native_classification_keeps_account_and_raw_log_private(tmp_path, monkeypatch, capsys, message):
    value, _ = native_tail(tmp_path, monkeypatch, capsys, [event('5710', message=message)])
    selected = value['authentication_observations']['rows'][0]
    assert selected['rule_id'] == '5710' and selected['auth_outcome'] == 'FAILURE'
    assert PRIVATE_USER not in json.dumps(value) and 'full_log' not in json.dumps(value)
    assert value['rows'][0]['message_withheld'] is True


def test_five_failure_rows_do_not_create_a_brute_force_verdict():
    rows = [{**raw('5710'), 'manager_alert_id': f'1795911540.{123+i}'} for i in range(5)]
    value = snapshot(rows)
    assert len(value['rows']) == 5
    assert all(item['auth_outcome'] == 'FAILURE' and item['incident_verdict'] == 'UNRESOLVED' and
               item['counts_as_accepted_alert'] is False for item in value['rows'])
    assert value['model_calls'] == value['actions_created'] == 0


def test_invalid_user_can_reach_retained_intelligence_and_source_derived_briefing_without_compromise_claim(tmp_path):
    from analyzer.ai.observation_briefing import prepare_observation_briefing
    from dashboard.investigation_work import WorkStore
    from dashboard.observation_intelligence import build_observation_intelligence

    value = snapshot([raw('5710')]); selected = value['rows'][0]
    context = authentication_observation_context(value, selected['id'], now=NOW)
    work = WorkStore(tmp_path / 'work.json').create(context, actor='SYNTHETIC reviewer', reason='Synthetic contract only')
    intelligence = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    prepared = prepare_observation_briefing(intelligence, reviewed_knowledge=[])
    assert intelligence['observation']['rule_id'] == '5710'
    assert intelligence['observation']['auth_outcome'] == 'FAILURE'
    assert intelligence['incident_verdict'] == 'UNRESOLVED' and intelligence['actions_created'] == 0
    summary = prepared['context']['auth_grounding']['summary_choices'][0]
    assert '5710' in summary and '인증 실패로 분류' in summary


@pytest.mark.parametrize('rule_id', ['5712', '5720', '5763'])
def test_native_correlation_reaches_intelligence_and_briefing_without_request_count_or_verdict(tmp_path, rule_id):
    from analyzer.ai.observation_briefing import prepare_observation_briefing
    from dashboard.investigation_work import WorkStore
    from dashboard.observation_intelligence import build_observation_intelligence

    value = snapshot([raw(rule_id)])
    context = authentication_observation_context(value, value['rows'][0]['id'], now=NOW)
    assert '반복 실패 상관' in context['title']
    work = WorkStore(tmp_path / 'work.json').create(context, actor='SYNTHETIC reviewer', reason='Synthetic correlation only')
    intelligence = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    prepared = prepare_observation_briefing(intelligence, reviewed_knowledge=[])
    summary = prepared['context']['auth_grounding']['summary_choices'][0]
    assert rule_id in summary and '반복 인증 실패 상관' in summary and '실제 요청 횟수와 침해는 미확인' in summary
    assert intelligence['incident_verdict'] == 'UNRESOLVED' and intelligence['counts_as_accepted_alert'] is False
    assert intelligence['actions_created'] == intelligence['model_calls'] == 0
    assert any(item['id'] == 'authentication-correlation-scope' for item in intelligence['unknowns'])
    assert '한 요청이 여러 SSH 로그' in summary
    assert '한 요청이 서로 다른 SSH 로그' in next(item['text'] for item in intelligence['unknowns'] if item['id'] == 'authentication-correlation-scope')
    assert 'journald' in next(item['text'] for item in intelligence['unknowns'] if item['id'] == 'authentication-correlation-scope')


@pytest.mark.parametrize('rule_id', ['5712', '5720', '5763'])
@pytest.mark.parametrize('change', ['single_level', 'success_message'])
def test_correlation_requires_native_level_and_failure_message(tmp_path, monkeypatch, capsys, rule_id, change):
    selected = event(rule_id)
    if change == 'single_level':
        selected['rule']['level'] = 5
    else:
        selected['full_log'] = 'Nov 29 00:19:00 victim sshd[1234]: Accepted password for ' + PRIVATE_USER
    result, _ = native_tail(tmp_path, monkeypatch, capsys, [selected])
    assert result['authentication_observations'] == {'source_available': False, 'rows': []}
    assert PRIVATE_USER not in json.dumps(result) and 'full_log' not in json.dumps(result)


def test_journald_correlation_copy_is_not_a_second_auth_intake(tmp_path, monkeypatch, capsys):
    primary, duplicate = event('5712'), event('5712')
    duplicate.update(id='1795911540.124', location='journald')
    result, _ = native_tail(tmp_path, monkeypatch, capsys, [primary, duplicate])
    assert len(result['rows']) == 2
    assert len(result['authentication_observations']['rows']) == 1
    assert result['authentication_observations']['rows'][0]['manager_alert_id'] == primary['id']


def test_correlation_remains_in_bounded_intake_after_child_log_burst(tmp_path, monkeypatch, capsys):
    events = [event('5712')] + [event('5710') for _ in range(25)]
    for index, item in enumerate(events):
        item['id'] = f'1795911540.{123+index}'
    result, _ = native_tail(tmp_path, monkeypatch, capsys, events)
    assert len(result['rows']) == len(result['authentication_observations']['rows']) == 20
    assert result['authentication_observations']['rows'][0]['rule_id'] == '5712'
    assert result['authentication_observations']['rows'][-1]['manager_alert_id'] == events[-1]['id']
    assert PRIVATE_USER not in json.dumps(result)


def test_only_three_latest_fixed_source_correlations_reserve_slots(tmp_path, monkeypatch, capsys):
    events = [event('5712') for _ in range(5)] + [event('5710') for _ in range(25)]
    for index, item in enumerate(events):
        item['id'] = f'1795911540.{123+index}'
    result, _ = native_tail(tmp_path, monkeypatch, capsys, events)
    rows = result['authentication_observations']['rows']
    assert len(rows) == 20
    assert [row['manager_alert_id'] for row in rows if row['rule_id'] == '5712'] == [item['id'] for item in events[2:5]]
