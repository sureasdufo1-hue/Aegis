"""Synthetic transport/CA fixtures, not an Elasticsearch or TLS runtime proof."""
import json
import ssl
import urllib.error
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from dashboard import elk_client as elk

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)
INDEX = ".ds-logs-wazuh.alert-default-2026.11.29-000001"


def row(*, provenance="LIVE_MEASURED"):
    return {"_index": INDEX, "_id": "a" * 64, "_source": {
        "@timestamp": "2026-11-24T00:00:00Z",
        "event": {"id": "b" * 64, "module": "wazuh", "dataset": "wazuh.alert",
                  "ingested": "2026-11-29T11:59:59Z"},
        "rule": {"id": "100130"}, "source": {"ip": "10.77.20.20", "port": 40123},
        "wazuh": {"rule": {"level": 3}, "agent": {"id": "002", "name": "soc-victim"}},
        "aegis": {"source_id": "wazuh-manager-alerts", "provenance": provenance,
                  "source_record_sha256": "c" * 64, "source_record_bytes": 512}}}


def response(rows=None):
    rows = [row()] if rows is None else rows
    return {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0, "skipped": 0},
            "hits": {"total": {"value": len(rows), "relation": "eq"}, "hits": rows},
            "aggregations": {name: {"buckets": []} for name in ("by_module", "by_severity", "by_technique")}}


class Transport:
    def __init__(self):
        self.calls, self.value, self.fail, self.after = [], response(), False, None
        self.identity = {"username": "soc_reader", "roles": ["soc_metadata_reader"], "enabled": True}

    def request(self, method, path, payload=None):
        self.calls.append((method, path, deepcopy(payload)))
        if self.fail:
            raise ValueError("SYNTHETIC_PRIVATE_BACKEND_ERROR_MUST_NOT_ESCAPE")
        if path == "/_security/_authenticate":
            return deepcopy(self.identity)
        if path == "/_cluster/health":
            return {"status": "green", "cluster_name": "fixture", "number_of_nodes": 1}
        if self.after:
            self.after()
        return deepcopy(self.value)


@pytest.fixture(autouse=True)
def isolated_reader():
    elk.configure_elk_reader(None)
    yield
    elk.configure_elk_reader(None)


@pytest.fixture
def configured(tmp_path):
    ca = tmp_path / "fixture-public-ca.pem"
    ca.write_bytes(b"SYNTHETIC PUBLIC CA BYTES; native SSL is tested separately with a stub")
    config = elk.ElkReaderConfig(endpoint="https://127.0.0.1:9201", ca_file=ca,
        ca_sha256=sha256(ca.read_bytes()).hexdigest(), username="soc_reader",
        password=SecretStr("synthetic-password-only"), indices=(INDEX,),
        expected_roles=frozenset({"soc_metadata_reader"}), review_expires_at=NOW + timedelta(hours=1),
        provenance="LIVE_MEASURED")
    transport, clock = Transport(), [NOW]
    elk.configure_elk_reader(config, transport=transport, clock=lambda: clock[0])
    return config, transport, clock


def test_default_off_does_not_use_environment_credentials_or_network(monkeypatch):
    monkeypatch.setenv("ELASTICSEARCH_URL", "http://127.0.0.1:9200")
    monkeypatch.setenv("ELASTICSEARCH_USER", "elastic")
    def forbidden(*args, **kwargs):
        pytest.fail("No configured reader may open a network connection")
    monkeypatch.setattr(elk.urllib.request, "urlopen", forbidden)
    assert elk.get_elk_events()["total"] is None
    assert elk.get_elk_timeline("10.77.20.20")["total"] is None
    assert elk.get_elk_stats()["total_documents"] is None
    health = elk.get_elk_cluster_health()
    assert health["cluster_status"] == "UNKNOWN" and health["nodes"] is None
    assert health["kibana"]["available"] is None


@pytest.mark.parametrize("changes", [
    {"endpoint": "http://127.0.0.1:9201"}, {"endpoint": "https://127.0.0.1:9200"},
    {"endpoint": "https://example.invalid:9201"}, {"endpoint": "https://127.0.0.1:9201/"},
    {"indices": ("logs-*",)}, {"indices": ("logs-wazuh.alert-default",)},
    {"indices": (INDEX, INDEX)}, {"username": "elastic"}, {"username": "logstash_writer"},
    {"password": SecretStr("changeme-placeholder")}, {"expected_roles": frozenset({"superuser"})},
    {"review_expires_at": NOW.replace(tzinfo=None)}, {"provenance": "RUNTIME"},
    {"window_seconds": 901}, {"window_seconds": True}, {"time_field": "event.original"},
])
def test_trusted_config_rejects_unsafe_profiles(configured, changes):
    config, _, _ = configured
    with pytest.raises((ValueError, TypeError)):
        replace(config, **changes)
    assert "synthetic-password-only" not in repr(config)


def test_search_has_exact_backing_source_provenance_received_window_and_no_raw(configured):
    _, transport, _ = configured
    value = elk.get_elk_events(limit=2, module="wazuh", severity=3)
    assert value["status"] == "CONNECTED" and value["total"] == value["count"] == 1
    method, path, query = transport.calls[-1]
    assert method == "POST" and path == "/" + INDEX + "/_search"
    filters = query["query"]["bool"]["filter"]
    assert {"term": {"aegis.source_id": elk.SOURCE_ID}} in filters
    assert {"term": {"aegis.provenance": "LIVE_MEASURED"}} in filters
    assert {"term": {"wazuh.rule.level": 3}} in filters
    assert {"range": {"event.ingested": {"gte": "2026-11-29T11:45:00Z", "lte": "2026-11-29T12:00:00Z"}}} in filters
    assert "event.original" not in query["_source"] and "full_log" not in json.dumps(query)
    event = value["events"][0]
    assert event["timestamp"] == "2026-11-24T00:00:00Z" and event["received_at"] != event["timestamp"]
    assert event["severity"] is event["host"] is event["rule_name"] is None
    assert event["native_level"] == 3 and event["incident_verdict"] == "UNRESOLVED"
    assert event["counts_as_accepted_alert"] is value["runtime_verified"] is False
    assert "agent_id" not in value["query"] and "rule_id" not in value["query"]


@pytest.mark.parametrize("agent_id,rule_id", [("002", "100130"), ("00000002", "0000100130"),
                                               ("0", None), (None, "0")])
def test_optional_native_id_filters_are_exact_terms_and_preserve_leading_zeroes(configured, agent_id, rule_id):
    _, transport, _ = configured
    source = transport.value["hits"]["hits"][0]["_source"]
    if agent_id is not None:
        source["wazuh"]["agent"]["id"] = agent_id
    if rule_id is not None:
        source["rule"]["id"] = rule_id
    result = elk.get_elk_events(agent_id=agent_id, rule_id=rule_id)
    assert result["status"] == "CONNECTED" and result["total"] == 1
    filters = transport.calls[-1][2]["query"]["bool"]["filter"]
    for name, field, value in (("agent_id", "wazuh.agent.id", agent_id), ("rule_id", "rule.id", rule_id)):
        if value is not None:
            assert {"term": {field: value}} in filters
            assert result["query"][name] == result["events"][0][name] == value
        else:
            assert name not in result["query"]
            assert all(field not in part.get("term", {}) for part in filters)


@pytest.mark.parametrize("kwargs", [
    {"agent_id": ""}, {"agent_id": "000000001"}, {"agent_id": "001 OR *"},
    {"agent_id": "١"}, {"agent_id": 1}, {"agent_id": True},
    {"rule_id": ""}, {"rule_id": "00000100130"}, {"rule_id": "100130 "},
    {"rule_id": "rule.id:*"}, {"rule_id": "５７１５"}, {"rule_id": 5715},
])
def test_invalid_native_id_filter_revokes_old_intake_without_backend_dispatch(configured, kwargs):
    _, transport, _ = configured
    selected = row()
    selected["_source"]["event"]["id"] = selected["_id"]
    selected["_source"]["aegis"].update(source_binding_id="synthetic-source-binding",
        profile_sha256="e" * 64, ingest_mode="ONLINE")
    selected["_source"]["wazuh"]["manager"] = {"name": "synthetic-manager"}
    transport.value = response([selected])
    initial = elk.get_elk_events(agent_id="002", rule_id="100130")
    identity = initial["investigation_observations"]["rows"][0]["id"]
    assert elk.get_elk_observation_context(identity)["subject_id"] == identity
    calls = len(transport.calls)
    rejected = elk.get_elk_events(**kwargs)
    assert rejected["status"] == "UNAVAILABLE" and rejected["error"] == "ELK_READER_UNAVAILABLE"
    assert rejected["total"] is rejected["count"] is rejected["query"] is None
    assert rejected["events"] == [] and len(transport.calls) == calls
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls


@pytest.mark.parametrize("kwargs", [{"agent_id": "001"}, {"rule_id": "5715"}])
def test_backend_rows_outside_selected_native_id_filter_are_unavailable(configured, kwargs):
    _, transport, _ = configured
    rejected = elk.get_elk_events(**kwargs)
    assert rejected["status"] == "UNAVAILABLE" and rejected["total"] is rejected["count"] is None
    assert rejected["events"] == []
    assert transport.calls[-1][0] == "POST"


@pytest.mark.parametrize("kwargs", [{"limit": 0}, {"limit": 101}, {"limit": True}, {"severity": True},
    {"module": "suricata"}, {"provenance": "ALL"}, {"time_field": "raw"},
    {"start": NOW - timedelta(seconds=901)}, {"end": NOW + timedelta(seconds=1)}])
def test_invalid_query_is_rejected_before_any_backend_request(configured, kwargs):
    _, transport, _ = configured
    assert elk.get_elk_events(**kwargs)["total"] is None
    assert transport.calls == []


def test_history_and_synthetic_are_explicit_filters_not_runtime_inference(configured):
    _, transport, _ = configured
    transport.value = response([row(provenance="HISTORICAL_MEASURED")])
    value = elk.get_elk_events(provenance="HISTORICAL_MEASURED")
    assert value["events"][0]["provenance"] == "HISTORICAL_MEASURED"
    assert elk.get_elk_events()["total"] is None
    transport.value = response([row(provenance="SYNTHETIC")])
    assert elk.get_elk_events(provenance="SYNTHETIC")["runtime_verified"] is False


def test_http_utc_time_strings_preserve_scope_but_naive_time_is_rejected(configured):
    _, transport, _ = configured
    value = elk.get_elk_events(start="2026-11-29T11:45:00Z", end="2026-11-29T12:00:00+00:00")
    assert value["total"] == 1 and value["query"]["end"] == "2026-11-29T12:00:00Z"
    calls = len(transport.calls)
    assert elk.get_elk_events(start="2026-11-29T11:45:00")["total"] is None
    assert len(transport.calls) == calls


@pytest.mark.parametrize("mutation", ["timeout", "shards", "lower-bound", "foreign-index", "raw-field",
                                       "wrong-source", "no-received-time", "duplicate", "native-default"])
def test_untrusted_or_incomplete_search_never_returns_partial_counts(configured, mutation):
    _, transport, _ = configured
    value = transport.value
    if mutation == "timeout": value["timed_out"] = True
    elif mutation == "shards": value["_shards"]["failed"] = 1
    elif mutation == "lower-bound": value["hits"]["total"]["relation"] = "gte"
    elif mutation == "foreign-index": value["hits"]["hits"][0]["_index"] = ".ds-unreviewed-000001"
    elif mutation == "raw-field": value["hits"]["hits"][0]["_source"]["event"]["original"] = "SYNTHETIC_RAW_SENTINEL"
    elif mutation == "wrong-source": value["hits"]["hits"][0]["_source"]["aegis"]["source_id"] = "other"
    elif mutation == "no-received-time": del value["hits"]["hits"][0]["_source"]["event"]["ingested"]
    elif mutation == "duplicate":
        value["hits"]["hits"].append(deepcopy(value["hits"]["hits"][0])); value["hits"]["total"]["value"] = 2
    else: value["hits"]["hits"][0]["_source"]["wazuh"]["rule"]["level"] = True
    result = elk.get_elk_events()
    assert result["total"] is result["count"] is None and result["events"] == []
    assert "SYNTHETIC_RAW_SENTINEL" not in json.dumps(result)


def test_identity_failure_never_dispatches_search_and_backend_error_is_fixed(configured):
    _, transport, _ = configured
    transport.identity["roles"].append("superuser")
    assert elk.get_elk_events()["total"] is None and len(transport.calls) == 1
    transport.fail = True
    assert "SYNTHETIC_PRIVATE" not in json.dumps(elk.get_elk_events())


def _admitted_selection(transport):
    selected = row()
    selected["_source"]["event"]["id"] = selected["_id"]
    selected["_source"]["aegis"].update(source_binding_id="synthetic-source-binding",
        profile_sha256="e" * 64, ingest_mode="ONLINE")
    selected["_source"]["wazuh"]["manager"] = {"name": "synthetic-manager"}
    transport.value = response([selected])
    result = elk.get_elk_events()
    identity = result["investigation_observations"]["rows"][0]["id"]
    return identity, elk.get_elk_observation_context(identity)


def test_health_privilege_403_preserves_exact_fresh_intake_without_renewal(configured, monkeypatch):
    _, transport, clock = configured
    identity, context = _admitted_selection(transport)
    original = transport.request

    def limited_reader(method, path, payload=None):
        if path == "/_cluster/health":
            transport.calls.append((method, path, deepcopy(payload)))
            raise urllib.error.HTTPError("https://127.0.0.1:9201" + path, 403,
                                         "SYNTHETIC_PRIVATE_NATIVE_DIAGNOSTIC", None, None)
        return original(method, path, payload)

    monkeypatch.setattr(transport, "request", limited_reader)
    before = len(transport.calls)
    health = elk.get_elk_cluster_health()
    assert health["status"] == health["elasticsearch"]["status"] == "UNAVAILABLE"
    assert health["error"] == "ELK_CLUSTER_HEALTH_FORBIDDEN" and health["cluster_status"] == "UNKNOWN"
    assert health["nodes"] is health["active_primary_shards"] is health["active_shards_percent"] is None
    assert "SYNTHETIC_PRIVATE" not in json.dumps(health)
    assert [call[1] for call in transport.calls[before:]] == ["/_security/_authenticate", "/_cluster/health"]
    assert elk.get_elk_observation_context(identity) == context
    clock[0] = NOW + timedelta(seconds=60)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


@pytest.mark.parametrize("operation,path,code,expire_during_request", [
    ("health", "/_security/_authenticate", 403, False),
    ("events", "/" + INDEX + "/_search", 403, False),
    ("health", "/_cluster/health", 401, False),
    ("health", "/_cluster/health", 403, True),
])
def test_auth_search_and_expired_health_failures_still_revoke_intake(
        configured, monkeypatch, operation, path, code, expire_during_request):
    config, transport, clock = configured
    identity, _ = _admitted_selection(transport)
    original = transport.request

    def denied(method, requested_path, payload=None):
        if requested_path == path:
            transport.calls.append((method, requested_path, deepcopy(payload)))
            if expire_during_request:
                clock[0] = config.review_expires_at
            raise urllib.error.HTTPError("https://127.0.0.1:9201" + path, code,
                                         "SYNTHETIC_PRIVATE_NATIVE_DIAGNOSTIC", None, None)
        return original(method, requested_path, payload)

    monkeypatch.setattr(transport, "request", denied)
    result = elk.get_elk_cluster_health() if operation == "health" else elk.get_elk_events()
    assert result["status"] == "UNAVAILABLE" and result["error"] == "ELK_READER_UNAVAILABLE"
    assert "SYNTHETIC_PRIVATE" not in json.dumps(result)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


def test_expiry_clock_regression_and_reconfiguration_invalidate_results(configured):
    config, transport, clock = configured
    clock[0] = config.review_expires_at
    assert elk.get_elk_events()["total"] is None and transport.calls == []
    clock[0] = NOW - timedelta(seconds=1)
    assert elk.get_elk_events()["total"] is None
    clock[0] = NOW
    transport.after = lambda: elk.configure_elk_reader(None)
    assert elk.get_elk_events()["total"] is None


def test_empty_success_differs_from_unavailable_statistics(configured):
    _, transport, _ = configured
    transport.value = response([])
    assert elk.get_elk_events()["total"] == 0
    stats = elk.get_elk_stats()
    assert stats["total_documents"] == 0 and stats["modules"] == {}
    assert stats["top_techniques"] is None and stats["top_techniques_status"] == "NOT_COLLECTED"
    assert "by_technique" not in transport.calls[-1][2]["aggs"]
    del transport.value["aggregations"]["by_severity"]
    assert elk.get_elk_stats()["total_documents"] is None


def test_native_level_statistics_and_timeline_reuse_exact_source_filter(configured):
    _, transport, _ = configured
    transport.value = response([])
    transport.value["hits"]["total"]["value"] = 1
    transport.value["aggregations"]["by_severity"]["buckets"] = [{"key": 3, "doc_count": 1}]
    transport.value["aggregations"]["by_technique"]["buckets"] = [{"key": "T1046", "doc_count": 1}]
    stats = elk.get_elk_stats()
    assert stats["severities"] == {"3": 1} and stats["top_techniques"] is None
    assert stats["top_techniques_status"] == "NOT_COLLECTED"
    transport.value = response()
    value = elk.get_elk_timeline("10.77.20.20")
    assert value["total"] == 1
    should = transport.calls[-1][2]["query"]["bool"]["filter"][-1]["bool"]
    assert should["minimum_should_match"] == 1 and should["should"] == [
        {"term": {"source.ip": "10.77.20.20"}}, {"term": {"destination.ip": "10.77.20.20"}}]
    before = len(transport.calls)
    assert elk.es_request("_delete_by_query", {}, method="POST")["error"] == "ELK_ARBITRARY_REQUEST_DISABLED"
    assert len(transport.calls) == before


def test_tls_ca_pin_hostname_verification_no_proxy_redirect_and_no_ca_adoption(configured, monkeypatch):
    config, _, _ = configured
    captured = {}
    def context(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(check_hostname=True, verify_mode=ssl.CERT_REQUIRED)
    def opener(*handlers):
        captured["handlers"] = handlers
        return SimpleNamespace(open=lambda *args, **kwargs: pytest.fail("No network allowed"))
    monkeypatch.setattr(elk.ssl, "create_default_context", context)
    monkeypatch.setattr(elk.urllib.request, "build_opener", opener)
    native = elk._TlsTransport(config)
    assert captured["cadata"].encode("ascii") == config.ca_file.read_bytes()
    assert native.context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert captured["handlers"][0].proxies == {}
    assert any(type(handler) is elk._NoRedirect for handler in captured["handlers"])
    with pytest.raises(elk.ElkReaderUnavailable):
        elk._NoRedirect().redirect_request(None, None, 302, None, None, "https://example.invalid")
    config.ca_file.write_bytes(b"SYNTHETIC changed public CA")
    with pytest.raises(elk.ElkReaderUnavailable):
        native.request("GET", "/_security/_authenticate")
