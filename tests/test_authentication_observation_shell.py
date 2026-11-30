"""Synthetic authentication UI contracts; no SSH, model or source execution."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_operational_continuity_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].replace(
    "serviceRegistrationAvailable,expireReceived", "serviceRegistrationAvailable,authenticationRegistrationAvailable,invalidateReceivedRegistration,expireReceived"
).replace("w.registrationSource='SERVICE'", "w.registrationSource='AUTHENTICATION'").replace(
    "available:input.subject?a.serviceRegistrationAvailable(input.subject):null", "available:input.subject?a.authenticationRegistrationAvailable(input.subject):null"
).replace(
    "if(input.action==='sensor-expiry')", "if(input.action==='web-expiry')a.invalidateReceivedRegistration('SERVICE');\n if(input.action==='sensor-expiry')"
)


def collection(rule="5715"):
    value = BASE["collection"]()
    level, outcome = (3, "SUCCESS") if rule == "5715" else (10 if rule in {"5712", "5720", "5763"} else 5, "FAILURE")
    row = {"id": "obs-" + "f" * 64, "source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY",
           "identity_basis": "MANAGER_EVENT_AND_SOURCE_IDENTITY", "manager_name": "soc-wazuh-manager",
           "manager_alert_id": "1795913999.5678", "agent_id": "002", "agent_name": "soc-victim", "agent_ip": "10.77.30.20",
           "location": "/var/log/auth.log", "decoder": "sshd", "rule_id": rule, "native_level": level,
           "auth_outcome": outcome, "outcome_authority": "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT",
           "user_ref": "user-sha256:" + "a" * 64, "src_ip": "10.77.20.20", "src_port": 45000,
           "timestamp": None, "manager_timestamp": "2026-11-29T00:59:59Z", "index": None, "document_id": None,
           "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    value["rows"].append({**deepcopy(value["rows"][0]), "id": "f" * 64,
                          "manager_alert_id": row["manager_alert_id"], "rule_id": rule, "rule_level": level})
    value["authentication_observations"] = {"schema_version": 1, "scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "status": "CONNECTED",
        "observed_at": value["observed_at_utc"], "expires_at": value["expires_at_utc"], "rows": [row], "limitations": [],
        "model_calls": 0, "actions_created": 0}
    return value


def sample():
    value = BASE["sample"](); row = collection()["authentication_observations"]["rows"][0]
    source = deepcopy(value["context"]["source"])
    source.update(subject_id=row["id"], title="SSH 인증 관측 · 성공 분류", evidence_refs=[row["id"]])
    source["native_facts"]["observation"] = {key: item for key, item in row.items() if key != "id"}
    value["context"]["source"] = deepcopy(source)
    value["detail"]["work"]["context"] = deepcopy(source)
    value["detail"]["history"][0]["context"] = deepcopy(source)
    value["list"]["works"][0]["context"] = deepcopy(source)
    return value


def subject():
    return {"subject_type": "observation", "subject_id": collection()["authentication_observations"]["rows"][0]["id"], "origin": "unverified"}


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                            str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(kwargs),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("rule", ["5710", "5715", "5716", "5760"])
def test_exact_authentication_rule_metadata_renders_a_separate_explicit_intake(rule):
    result = run(collection=collection(rule), subject=subject())
    assert not result.get("rejected"), result
    assert result["requests"] == [] and result["available"] is True
    content = text(result["root"])
    assert "인증 로그 조사 접수" in content and "서비스 로그 조사 접수" in content
    assert "성공·실패는 Wazuh 분류" in content and "침해·정탐·브루트포스 판정이 아닙니다" in content
    assert "TCP22=인증실패" not in content


@pytest.mark.parametrize("mutation", ["username", "raw-ref", "outcome", "source", "index", "joined-id", "level", "partial", "stale", "actions"])
def test_invalid_authentication_component_never_expands_web_scope_or_hides_web_intake(mutation):
    value = collection(); auth = value["authentication_observations"]; row = auth["rows"][0]
    if mutation == "username": row["dstuser"] = "PRIVATE_ACCOUNT_MUST_NOT_RENDER"
    elif mutation == "raw-ref": row["user_ref"] = "PRIVATE_ACCOUNT_MUST_NOT_RENDER"
    elif mutation == "outcome": row["auth_outcome"] = "FAILURE"
    elif mutation == "source": row["location"] = "journald"
    elif mutation == "index": row["index"] = "wazuh-alerts-4.x-2026.11.29"
    elif mutation == "joined-id": value["rows"][1]["manager_alert_id"] = "different"
    elif mutation == "level": row["native_level"] = 10
    elif mutation == "partial": value["status"] = "PARTIAL"
    elif mutation == "stale": auth.update(status="STALE", rows=[])
    else: auth["actions_created"] = 1
    result = run(collection=value, subject=subject())
    assert not result.get("rejected"), result
    assert result["collection"]["data"] is not None and result["available"] is False
    assert "인증 로그 조사 접수" not in text(result["root"]) and "PRIVATE_ACCOUNT_MUST_NOT_RENDER" not in text(result["root"])
    if mutation != "partial": assert "서비스 로그 조사 접수" in text(result["root"])
    assert result["requests"] == []


@pytest.mark.parametrize('rule_id', ['5712', '5720', '5763'])
def test_native_correlation_intake_is_labeled_without_claiming_auth_request_counts(rule_id):
    result = run(collection=collection(rule_id), subject=subject())
    assert not result.get('rejected'), result
    content = text(result['root'])
    assert result['available'] is True and result['requests'] == []
    assert '반복 실패 상관 분류 · Wazuh · 침해 판정 아님' in content
    assert '인증 로그 조사 접수' in content


@pytest.mark.parametrize('rule_id', ['5712', '5720', '5763'])
def test_correlation_with_single_failure_level_cannot_open_intake(rule_id):
    value = collection(rule_id)
    value['authentication_observations']['rows'][0]['native_level'] = 5
    result = run(collection=value, subject=subject())
    assert not result.get('rejected') and result['available'] is False
    assert '인증 로그 조사 접수' not in text(result['root'])


def test_authentication_context_and_identity_only_post_keep_source_and_outcome_authority_separate():
    data = sample()
    opened = run(action="register", collection=collection(), subject=subject(), responses=[
        {"status": 200, "body": data["list"]}, {"status": 200, "body": data["context"]}])
    assert not opened.get("rejected"), opened
    assert opened["work"]["registrationSource"] == "AUTHENTICATION"
    assert all(row["method"] == "GET" for row in opened["requests"])
    content = text(opened["workRoot"])
    for label in ("인증 수집 로그 보기", "성공 분류 · Wazuh", "원천 내 계정 참조 SHA-256", "다른 원천의 같은 사람을 뜻하지 않습니다", "Agent 등록 주소 · 목적 IP와 별도"):
        assert label in content
    saved = run(action="create", collection=collection(), registration=data["context"], subject=subject(), responses=[
        {"status": 200, "body": data["detail"]}, {"status": 200, "body": data["list"]}])
    assert not saved.get("rejected"), saved
    body = json.loads(next(row["body"] for row in saved["requests"] if row["method"] == "POST"))
    assert body["subject_id"] == subject()["subject_id"] and body["origin"] == "unverified"
    assert not {"source", "native_facts", "auth_outcome", "user_ref", "source_context_sha256"}.intersection(body)


def test_authentication_expiry_keeps_pending_input_and_saved_work_while_web_and_sensor_expiry_are_independent():
    data = sample()
    expired = run(action="expire-create", collection=collection(), registration=data["context"], subject=subject())
    assert not expired.get("rejected"), expired
    assert expired["requests"] == [] and expired["work"]["context"] is None and expired["available"] is False
    assert expired["work"]["createForm"]["reason"] == "Keep explicit service investigation"
    saved = run(action="expire-saved", collection=collection(), detail=data["detail"])
    assert not saved.get("rejected"), saved
    assert saved["work"]["detail"] == data["detail"] and saved["requests"] == []
    for action in ("sensor-expiry", "web-expiry"):
        current = run(action=action, collection=collection(), registration=data["context"], subject=subject())
        assert not current.get("rejected"), current
        assert current["work"]["context"] is not None and current["available"] is True


def test_late_authentication_context_after_collection_expiry_cannot_attach_or_post():
    data = sample()
    result = run(action="late-context", collection=collection(), subject=subject(), responses=[
        {"status": 200, "body": data["list"]}, {"status": 200, "body": data["context"], "deferred": True}])
    assert not result.get("rejected"), result
    assert result["work"]["context"] is None and result["work"]["writable"] is False
    assert all(row["method"] == "GET" for row in result["requests"])


def test_optional_source_metadata_stays_null_without_an_invented_destination_or_account():
    value = collection(); row = value["authentication_observations"]["rows"][0]
    row.update(src_ip=None, agent_ip=None, src_port=None, user_ref=None)
    result = run(collection=value, subject=subject())
    assert not result.get("rejected"), result
    assert result["available"] is True and result["requests"] == []
