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


def test_ports_are_not_invented_for_the_other_side_or_coerced_from_native_strings():
    value = source()
    value["data"]["dest_port"] = "80"
    event = project(raw(value))["event"]
    assert event["source"]["port"] == 45172 and "port" not in event["destination"]
    assert event["aegis"]["omitted_fields"] == ["destination.port"]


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
