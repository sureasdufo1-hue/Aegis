"""Candidate config and pure Ruby projection checks, not native Logstash/ES proof."""
import base64
import hashlib
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "infrastructure/elk/approved-profile"
RUBY = shutil.which("ruby")


def source():
    return {"timestamp": "2026-11-29T12:00:00.123+0000",
            "agent": {"id": "001", "name": "soc-sensor", "ip": "10.77.10.20"},
            "manager": {"name": "soc-wazuh-manager"}, "rule": {"id": "100122", "level": 6,
                "description": "Synthetic password=DoNotStoreFixture123! fixture@example.invalid"},
            "data": {"src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 45172,
                     "dest_port": 80, "payload": "PRIVATE_SYNTHETIC_PAYLOAD", "dstuser": "PRIVATE_SYNTHETIC_USER"},
            "full_log": "PRIVATE_SYNTHETIC_RAW", "aegis": {"provenance": "LIVE_MEASURED"},
            "event": {"severity": 10, "outcome": "success"}, "@timestamp": "2000-01-01T00:00:00Z"}


def canary_source(checked=False, native_strings=True):
    value = source()
    value['rule'] = {'id': '100135' if checked else '100136', 'level': 3 if checked else 10}
    value['data'] = {'integration': 'aegis_gateway_audit_v1', 'gateway_schema': '1' if native_strings else 1,
        'gateway_route': 'CHAT', 'gateway_phase': 'FINAL', 'gateway_decision': 'ALLOW' if checked else 'BLOCK',
        'gateway_reason_code': 'GATEWAY_OUTPUT_ALLOWED' if checked else 'AI_DECEPTION_CANARY_LEAK',
        'gateway_event_type': 'AI_DECEPTION_CANARY_CHECKED' if checked else 'AI_DECEPTION_CANARY_TRIGGERED',
        'gateway_canary_match_variant': 'NONE' if checked else 'DECODED',
        'gateway_request_id': '11111111-1111-4111-8111-111111111111',
        'gateway_record_id': '22222222-2222-4222-8222-222222222222',
        'gateway_source_sha256': 'a' * 64, 'gateway_canary_id_sha256': 'b' * 64,
        'gateway_input_provenance': 'SYNTHETIC', 'gateway_backend_attempted': 'true' if native_strings else True,
        'gateway_backend_response_received': 'true' if native_strings else True,
        'gateway_model_executed': 'false' if native_strings else False,
        'payload': 'PRIVATE_SYNTHETIC_CANARY_OR_PROMPT_MUST_NOT_EXPORT'}
    return value


@pytest.mark.parametrize('checked', [False, True])
@pytest.mark.parametrize('native_strings', [False, True])
def test_canary_identifiers_are_typed_and_do_not_promote_synthetic_or_compromise(checked, native_strings):
    event = project(raw(canary_source(checked, native_strings)))['event']
    gateway = event['aegis']['gateway']
    assert gateway['request_id'] == '11111111-1111-4111-8111-111111111111'
    assert gateway['model_executed'] is False and gateway['input_provenance'] == 'SYNTHETIC'
    assert gateway['event_type'] == ('AI_DECEPTION_CANARY_CHECKED' if checked else 'AI_DECEPTION_CANARY_TRIGGERED')
    assert event['aegis']['provenance'] == 'NOT_VERIFIED' and event['aegis']['incident_verdict'] == 'UNRESOLVED'
    assert event['aegis']['counts_as_accepted_alert'] is False
    assert 'PRIVATE_SYNTHETIC' not in json.dumps(event)


@pytest.mark.parametrize('key,value', [('gateway_model_executed', 'yes'), ('gateway_source_sha256', 'raw token'),
    ('gateway_request_id', 'not-a-uuid'), ('gateway_decision', 'ALLOW'), ('gateway_backend_attempted', 'false'),
    ('gateway_canary_match_variant', 'NONE'), ('gateway_schema', True)])
def test_invalid_canary_becomes_hash_only_ingest_error(key, value):
    record = canary_source()
    record['data'][key] = value
    event = project(raw(record))['event']
    assert event['event']['dataset'] == 'wazuh.ingest_error'
    assert event['aegis']['error_codes'] == ['SOURCE_CANARY_METADATA_INVALID']
    assert 'gateway' not in event['aegis'] and 'raw token' not in json.dumps(event)


def profile():
    return {"schema_version": 1, "source_id": "wazuh-manager-alerts", "source_binding_id": "synthetic-manager-instance",
            "provenance": "NOT_VERIFIED", "ingest_mode": "ONLINE", "manager_names": ["soc-wazuh-manager"],
            "agent_names": {"001": "soc-sensor", "002": "soc-victim"}}


def raw(value, ending=b"\n"):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + ending


def project(record, *, settings=None, codec_round_trip=False):
    if RUBY is None:
        pytest.skip("Ruby absent: pure projection unexecuted; native Logstash also NOT VERIFIED")
    harness = """
require 'base64'
input = JSON.parse(STDIN.read)
bytes = Base64.strict_decode64(input.fetch('record'))
if input['codec_round_trip']
  raise 'SYNTHETIC_FRAMING_INVALID' unless bytes.end_with?("\\n")
  message = bytes.byteslice(0, bytes.bytesize - 1).force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8)
  bytes = WazuhAlertsFragment.raw_record(message)
end
begin
  projector = WazuhAlertsFragment.new(input.fetch('profile'), 'a' * 64)
  result = projector.project(bytes, '2026-11-29T12:00:01.000Z')
  puts JSON.generate({'event' => result})
rescue StandardError => failure
  puts JSON.generate({'failure' => failure.message})
end
"""
    result = subprocess.run(
        [RUBY, "-r", str(PROFILE / "pipeline/wazuh_fragment.rb"), "-e", harness],
        input=json.dumps({"record": base64.b64encode(record).decode(), "profile": settings or profile(),
                         "codec_round_trip": codec_round_trip}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_candidate_has_one_read_only_path_no_extra_listener_or_uninspected_persistence():
    config = (PROFILE / "pipeline/wazuh.conf").read_text(encoding="utf-8")
    assert config.count('path => ["/var/ossec/logs/alerts/alerts.json"]') == 1
    assert 'mode => "tail"' in config and 'delimiter => "\\n"' in config
    assert 'start_position => "end"' in config
    assert 'charset => "ISO-8859-1"' in config
    assert 'sincedb_path => "/usr/share/logstash/data/wazuh-alerts.sincedb"' in config
    assert not any(value in config for value in ["tcp {", "udp {", "beats {", "codec => json", "stdout {", "changeme"])
    settings = yaml.safe_load((PROFILE / "config/logstash.yml").read_text(encoding="utf-8"))
    assert settings["queue.type"] == "memory" and settings["dead_letter_queue.enable"] is False
    assert settings["config.reload.automatic"] is False and settings["config.debug"] is False
    assert settings["config.support_escapes"] is True
    assert settings["api.http.host"] == "127.0.0.1"
    pipelines = yaml.safe_load((PROFILE / "config/pipelines.yml").read_text(encoding="utf-8"))
    assert len(pipelines) == 2 and pipelines[0]["path.config"].endswith("/wazuh.conf")
    assert pipelines[0]["queue.type"] == "memory"
    sink = pipelines[1]
    assert sink["path.config"].endswith("/metadata-sink.conf") and sink["queue.type"] == "persisted"
    assert sink["queue.max_bytes"] == "512mb" and sink["queue.checkpoint.writes"] == 1
    assert sink["queue.drain"] is False and "ensure_delivery => true" in config
    sink_config = (PROFILE / "pipeline/metadata-sink.conf").read_text(encoding="utf-8")
    assert 'input { pipeline { address => "reviewed_wazuh_metadata" } }' in sink_config
    assert "file {" not in sink_config and "elasticsearch {" not in config


def test_tls_scoped_keystore_create_only_targets_require_prepared_streams():
    config = (PROFILE / "pipeline/wazuh.conf").read_text(encoding="utf-8") + (PROFILE / "pipeline/metadata-sink.conf").read_text(encoding="utf-8")
    for value in ['https://soc-elasticsearch-81920:9200', '/usr/share/logstash/config/es-ca.crt',
                  '${SOC_ELK_WRITER_USER}', '${SOC_ELK_WRITER_PASSWORD}', '${SOC_WAZUH_PROFILE_SHA256}']:
        assert value in config
    assert config.count('ssl_verification_mode => "full"') == 2
    assert config.count('action => "create"') == config.count("manage_template => false") == 2
    assert config.count("ilm_enabled => false") == config.count("data_stream => false") == 2
    assert 'index => "logs-wazuh.alert-default"' in config
    assert 'index => "logs-wazuh.ingest_error-default"' in config
    assert config.count('document_id => "%{[event][id]}"') == 2


@pytest.mark.parametrize("ending", [b"\n", b"\r\n"])
def test_reversible_codec_carrier_preserves_complete_record_bytes_not_json_reserialization(ending):
    value = source()
    value["rule"]["description"] = "한글 비공개 설명"
    record = b"  " + raw(value, ending)
    event = project(record, codec_round_trip=True)["event"]
    assert event["aegis"]["source_record_sha256"] == hashlib.sha256(record).hexdigest()
    assert event["aegis"]["source_record_bytes"] == len(record)
    assert event["aegis"]["source_framing"] == "LF_COMPLETE_RECORD_NATIVE_NOT_VERIFIED"
    assert "raw_event_ref" not in event["aegis"] and "original" not in event["event"]


def test_dedup_identity_is_source_binding_and_actual_record_bytes_create_only():
    record = raw(source())
    first = project(record)["event"]
    assert first == project(record)["event"]
    changed = profile()
    changed["source_binding_id"] = "another-reviewed-instance"
    assert first["event"]["id"] != project(record, settings=changed)["event"]["event"]["id"]
    assert first["event"]["id"] != project(record[:-1] + b"\r\n")["event"]["event"]["id"]
    expected = hashlib.sha256(b"WAZUH_FRAGMENT_V1\0" + profile()["source_binding_id"].encode() + b"\0" + record).hexdigest()
    assert first["event"]["id"] == expected


@pytest.mark.parametrize("level", [0, 3, 6, 10, 13, 16])
def test_native_levels_categories_source_time_and_origin_never_become_unified_or_compromise(level):
    value = source()
    value["rule"]["level"] = level
    event = project(raw(value))["event"]
    assert event["wazuh"]["rule"]["level"] == level
    assert "severity" not in event["event"] and "outcome" not in event["event"]
    assert event["event"]["category"] == ["intrusion_detection"]
    assert event["@timestamp"] == "2026-11-29T12:00:00.123000000Z"
    assert event["wazuh"]["timestamp"] == value["timestamp"]
    assert event["event"]["ingested"] == "2026-11-29T12:00:01.000000000Z"
    assert event["aegis"]["timestamp_role"] == "WAZUH_MANAGER_ALERT_TIMESTAMP"
    assert event["aegis"]["provenance"] == "NOT_VERIFIED" and event["aegis"]["unified_event"] is False
    assert event["aegis"]["counts_as_accepted_alert"] is False and event["aegis"]["incident_verdict"] == "UNRESOLVED"
    assert "created" not in event["event"] and "trace_id" not in event["aegis"]


def test_whitelisted_metadata_omits_free_text_users_payload_source_roots_and_guessed_fields():
    event = project(raw(source()))["event"]
    serialized = json.dumps(event)
    for forbidden in ["PRIVATE_SYNTHETIC", "DoNotStoreFixture123", "fixture@example.invalid", "full_log", "payload", "description", "dstuser"]:
        assert forbidden not in serialized
    assert event["wazuh"]["agent"] == {"id": "001", "name": "soc-sensor", "ip": "10.77.10.20"}
    assert event["wazuh"]["manager"] == {"name": "soc-wazuh-manager"}
    assert "host" not in event and "user" not in event and "threat" not in event
    assert event["source"] == {"ip": "10.77.20.20", "port": 45172}
    assert event["destination"] == {"ip": "10.77.30.20", "port": 80}
    value = source()
    value.pop("agent")
    value.pop("manager")
    value.pop("data")
    missing = project(raw(value))["event"]
    assert "agent" not in missing["wazuh"] and "manager" not in missing["wazuh"]
    assert "source" not in missing and "destination" not in missing and "host" not in missing


def test_ports_accept_exact_wazuh_decimal_strings_without_inventing_the_other_side():
    value = source()
    value["data"]["dest_port"] = "80"
    event = project(raw(value))["event"]
    assert event["source"]["port"] == 45172 and event["destination"]["port"] == 80
    for invalid in ["080", "80.0", "+80", " 80", "65536", True, 80.0]:
        value["data"]["dest_port"] = invalid
        rejected = project(raw(value))["event"]
        assert "port" not in rejected["destination"] and rejected["aegis"]["omitted_fields"] == ["destination.port"]


def test_suricata_coordinates_are_optional_typed_and_separate_from_manager_time():
    value = source()
    value["decoder"] = {"name": "json"}; value["rule"]["groups"] = ["suricata", "ids"]
    value["data"].update(event_type="alert", timestamp="2026-11-29T11:59:59.987654+0000", proto="TCP",
                          src_port="45172", dest_port="80", alert={"signature_id": "9000011", "rev": "3", "severity": "3",
                                                                  "signature": "PRIVATE_SYNTHETIC_FREE_SIGNATURE"})
    event = project(raw(value))["event"]
    assert event["wazuh"]["suricata"] == {"contract": "SURICATA_ALERT_COORDINATES_V1",
        "timestamp": "2026-11-29T11:59:59.987654000Z", "signature_id": 9000011, "rev": 3}
    assert event["network"] == {"transport": "tcp"} and event["source"]["port"] == 45172
    assert event["@timestamp"] == "2026-11-29T12:00:00.123000000Z"
    assert "PRIVATE_SYNTHETIC" not in json.dumps(event)
    value["data"]["alert"]["signature_id"] = "09000011"
    value["data"]["timestamp"] = "2020-01-01T00:00:00Z"
    partial = project(raw(value))["event"]
    assert partial["wazuh"]["suricata"] == {"contract": "SURICATA_ALERT_COORDINATES_V1", "rev": 3}
    assert set(partial["aegis"]["omitted_fields"]) == {"wazuh.suricata.timestamp", "wazuh.suricata.signature_id"}
    value["rule"]["groups"] = ["other"]
    assert "suricata" not in project(raw(value))["event"]["wazuh"]


@pytest.mark.parametrize("change", ["rule_level", "agent", "manager", "ip", "timestamp", "old_online"])
def test_invalid_ambiguous_or_unreviewed_source_metadata_goes_to_digest_only_error(change):
    value = source()
    if change == "rule_level":
        value["rule"]["level"] = 6.0
    elif change == "agent":
        value["agent"]["name"] = "PRIVATE_SYNTHETIC_USER"
    elif change == "manager":
        value["manager"]["name"] = "PRIVATE_SYNTHETIC_OTHER_MANAGER"
    elif change == "ip":
        value["data"]["src_ip"] = "PRIVATE_SYNTHETIC_NOT_IP"
    elif change == "timestamp":
        value["timestamp"] = "2026-11-29T12:00:00"
    else:
        value["timestamp"] = "2020-01-01T00:00:00Z"
    event = project(raw(value))["event"]
    assert event["event"]["kind"] == "pipeline_error" and event["event"]["dataset"] == "wazuh.ingest_error"
    assert event["@metadata"]["wazuh_route"] == "INGEST_ERROR"
    assert "wazuh" not in event and "source" not in event and "destination" not in event
    assert "PRIVATE_SYNTHETIC" not in json.dumps(event)
    assert event["aegis"]["source_record_sha256"] == hashlib.sha256(raw(value)).hexdigest()


@pytest.mark.parametrize("record", [b'{"rule":\n', b'{"timestamp":1,"timestamp":2}\n', b'\xff\n'])
def test_bad_json_duplicate_keys_or_invalid_utf8_never_export_raw_or_defaults(record):
    event = project(record)["event"]
    assert event["event"]["kind"] == "pipeline_error" and len(event["aegis"]["error_codes"]) == 1
    assert event["aegis"]["source_record_sha256"] == hashlib.sha256(record).hexdigest()
    assert set(event) == {"@timestamp", "@metadata", "event", "aegis"}


def test_explicit_replay_preserves_old_manager_time_and_unset_profile_is_rejected():
    value, settings = source(), profile()
    value["timestamp"] = "2020-01-01T00:00:00Z"
    settings["ingest_mode"] = "OFFLINE_REPLAY"
    settings["provenance"] = "HISTORICAL_MEASURED"
    event = project(raw(value), settings=settings)["event"]
    assert event["@timestamp"] == "2020-01-01T00:00:00.000000000Z"
    assert event["aegis"]["ingest_mode"] == "OFFLINE_REPLAY" and event["event"]["ingested"].startswith("2026-")
    invalid = deepcopy(settings)
    invalid.pop("provenance")
    assert project(raw(value), settings=invalid) == {"failure": "WAZUH_PROFILE_INVALID"}
