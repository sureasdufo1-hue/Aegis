"""Synthetic copies and fake HTTPS only; no live Indexer/model/credentials."""

import base64
import copy
import hashlib
import json
import socket
import ssl
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import analyzer.ai.tools.siem_tool as siem
from analyzer.models import DataProvenance

ROOT = Path(__file__).resolve().parents[1]
PEER = b"synthetic-fake-connection-leaf; not an actual TLS handshake"
PASSWORD = "SYNTHETIC-UNIT-TEST-SECRET"
ARGS = {"ip": "10.77.20.20", "start_time": "2026-11-24T15:00:00Z",
        "end_time": "2026-11-24T15:10:00Z"}


def source_copies():
    """SYNTHETIC_CONSTRUCTED: Manager sources plus document identities, not captured HTTP."""
    folder = ROOT / "evidence/EV-SIEM-003"
    docs = json.loads((folder / "selected-documents.json").read_bytes())["documents"]
    raw = (folder / "syn-manager.ndjson").read_bytes().splitlines()
    raw += (folder / "diagnostic-manager.ndjson").read_bytes().splitlines()
    sources = {x["id"]: x for x in map(json.loads, raw)}
    return [{"_index": d["_index"], "_id": "synthetic-copy-" + d["_id"],
             "_source": copy.deepcopy(sources[d["_source_projection"]["id"]])} for d in docs]


def envelope(hits):
    return {"timed_out": False, "_shards": {"failed": 0},
            "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}


@pytest.fixture(scope="module")
def public_ca(tmp_path_factory):
    # A temporary test CA only; private key stays in memory and is never written.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Test CA")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    body = cert.public_bytes(serialization.Encoding.PEM)
    path = tmp_path_factory.mktemp("synthetic-siem-ca") / "public-ca.txt"
    path.write_bytes(body)
    return path, hashlib.sha256(body).hexdigest()


@pytest.fixture
def rig(monkeypatch, public_ca):
    state = {"body": json.dumps(envelope(source_copies())).encode(), "status": 200,
             "headers": {"Content-Type": "application/json"}, "connections": [], "requests": [],
             "peer": PEER, "reads": 0}

    class FakeSocket:
        def getpeercert(self, binary_form=False):
            assert binary_form is True
            return state["peer"]

        def settimeout(self, value):
            assert 0 < value <= siem.TOTAL_TIMEOUT_SECONDS

        def shutdown(self, direction): state["socket_shutdown"] = direction
        def close(self): state["socket_closed"] = True

    class FakeResponse:
        def __init__(self):
            self.offset = 0
            if state.get("apply_source_projection"):
                body = json.loads(state["body"])
                fields = state["requests"][-1][0]["_source"]
                for hit in body["hits"]["hits"]:
                    hit["_source"] = {k: v for k, v in hit["_source"].items() if k in fields}
                state["body"] = json.dumps(body).encode()
        def close(self): state["response_closed"] = True
        @property
        def status(self): return state["status"]
        def getheader(self, name, default=None): return state["headers"].get(name, default)
        def read1(self, size):
            assert 0 < size <= 16384
            state["reads"] += 1
            if state.get("read_error"): raise state["read_error"]
            chunk = state["body"][self.offset:self.offset + size]
            self.offset += len(chunk)
            return chunk

    class FakeConnection:
        def __init__(self, host, port, *, context, timeout):
            assert (host, port) == ("127.0.0.1", 9200)
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
            assert context.cert_store_stats()["x509_ca"] == 1
            assert timeout == 5.0
            self.sock = FakeSocket()
            state["connections"].append(self)
        def set_debuglevel(self, value): assert value == 0
        def connect(self):
            if state.get("connect_error"): raise state["connect_error"]
            state["connected"] = True
        def request(self, method, path, *, body, headers):
            assert state.get("connected") and state["peer"] == PEER
            assert self.auto_open == 0
            assert method == "POST" and path == "/wazuh-alerts-4.x-*/_search"
            state["requests"].append((json.loads(body), headers))
        def getresponse(self): return FakeResponse()
        def close(self): state["connection_closed"] = True

    monkeypatch.setattr(siem.http.client, "HTTPSConnection", FakeConnection)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("Live socket forbidden"))
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("urllib/proxy/fallback forbidden"))
    path, digest = public_ca
    state["config"] = {"ca_file": path, "ca_sha256": digest, "leaf_der_sha256": hashlib.sha256(PEER).hexdigest(),
                       "read_only_username": "synthetic-reader", "password": PASSWORD}
    state["tool"] = siem.SiemQueryTool(**state["config"])
    return state


def test_four_fixture_copies_preserve_exact_event_identity_times_and_rule_mitre(rig):
    result = rig["tool"].execute(**ARGS)
    assert result.success, result.error_message
    assert result.records_returned == 4
    for normalized, hit in zip(result.data, source_copies()):
        src = hit["_source"]
        eve = json.loads(src["full_log"])
        assert normalized["timestamp"] == datetime.fromisoformat(eve["timestamp"])
        assert normalized["source"]["document_or_flow_id"] == hit["_id"]
        assert normalized["source"]["index_or_path"] == hit["_index"]
        assert normalized["alert"]["sid"] == eve["alert"]["signature_id"]
        assert normalized["network"]["protocol"] == eve["proto"]
        assert normalized["data_provenance"] == DataProvenance.UNKNOWN
        facts = normalized["observed_facts"]
        assert facts["eve_timestamp"] == eve["timestamp"]
        assert facts["manager_timestamp"] == src["timestamp"]
        assert facts["queried_at"] != facts["eve_timestamp"]
        assert facts["full_log_utf8_sha256"] == hashlib.sha256(src["full_log"].encode()).hexdigest()
        assert facts["flow_id"] == eve["flow_id"]
        assert facts["mitre_field_present"] == ("mitre" in src["rule"])
        assert normalized["alert"]["mitre_technique"] == ("T1046" if eve["proto"] == "TCP" else None)
        if eve["proto"] == "ICMP":
            assert normalized["network"]["src_port"] is None and normalized["network"]["dst_port"] is None
        assert src["full_log"] not in str(normalized)  # no raw payload in AI tool output


def test_query_is_explicit_bounded_and_auth_not_tool_argument(rig):
    assert rig["tool"].execute(**ARGS).success
    query, headers = rig["requests"][0]
    assert query["size"] == 10 and query["timeout"] == "2s"
    assert "rule" in query["_source"] and "full_log" in query["_source"]
    assert {"range": {"timestamp": {"gte": 1795532400000, "lte": 1795533000000, "format": "epoch_millis"}}} in query["query"]["bool"]["filter"]
    assert base64.b64decode(headers["Authorization"].split()[1]).decode() == "synthetic-reader:" + PASSWORD
    assert headers["Accept-Encoding"] == "identity"
    assert "password" not in rig["tool"].parameter_schema["properties"]
    assert rig["connection_closed"] and rig["response_closed"]


def test_no_configuration_or_registration_io(rig, monkeypatch):
    monkeypatch.setattr(Path, "open", lambda *a, **k: pytest.fail("Construction must do no I/O"))
    tool = siem.SiemQueryTool()
    assert tool.name == "query_siem_alerts"
    assert not tool.execute(**ARGS).success
    assert rig["connections"] == []


@pytest.mark.parametrize("ip", ["999.1.2.3", "10.77.20.20/24", "10.77.20.20; cmd", "::1", "", None, 1])
def test_bad_ipv4_does_not_connect(rig, ip):
    result = rig["tool"].execute(**{**ARGS, "ip": ip})
    assert not result.success and result.data == [] and "Invalid IPv4 address format" in result.error_message
    assert not rig["connections"]


@pytest.mark.parametrize("change", [
    {"limit": True}, {"limit": "3"}, {"limit": 0}, {"limit": 26},
    {"start_time": None}, {"start_time": "2026-11-24T15:00:00"},
    {"start_time": "2026-11-22T15:00:00Z"}, {"end_time": "2026-11-24T14:00:00Z"},
    {"end_time": "2999-11-24T15:10:00Z"}, {"start_time": "2026-11-24T15:00:00.000001Z"},
    {"endpoint": "https://evil.invalid"}, {"password": PASSWORD},
])
def test_invalid_window_limit_or_extra_args_do_not_connect(rig, change):
    result = rig["tool"].execute(**{**ARGS, **change})
    assert not result.success and result.data == [] and not rig["connections"]
    assert PASSWORD not in result.error_message


@pytest.mark.parametrize("change", [
    {"endpoint": "http://127.0.0.1:9200"}, {"endpoint": "https://localhost:9200"},
    {"endpoint": "https://127.0.0.1:9200/"}, {"endpoint": "https://127.0.0.1:9200@evil.invalid"},
    {"ca_sha256": "0" * 64}, {"leaf_der_sha256": None}, {"read_only_username": "admin"},
    {"read_only_username": "reader:other"}, {"password": None},
])
def test_configuration_guards_precede_connect(rig, change):
    tool = siem.SiemQueryTool(**{**rig["config"], **change})
    result = tool.execute(**ARGS)
    assert not result.success and not rig["connections"]


@pytest.mark.parametrize("failure", [ssl.SSLCertVerificationError(PASSWORD), TimeoutError(PASSWORD), OSError(PASSWORD)])
def test_tls_and_connect_errors_never_send_auth_or_leak_exception(rig, failure, capsys):
    rig["connect_error"] = failure
    result = rig["tool"].execute(**ARGS)
    assert not result.success and not rig["requests"] and rig["connection_closed"]
    assert PASSWORD not in str(result.model_dump()) + str(capsys.readouterr())


def test_wrong_leaf_never_sends_auth(rig):
    rig["peer"] = b"wrong synthetic leaf"
    result = rig["tool"].execute(**ARGS)
    assert not result.success and not rig["requests"]


@pytest.mark.parametrize("status", [301, 302, 307, 308, 401, 403, 500])
def test_redirect_and_http_errors_return_no_evidence_and_do_not_follow(rig, status):
    rig["status"] = status
    rig["headers"]["Location"] = "https://evil.invalid/" + PASSWORD
    result = rig["tool"].execute(**ARGS)
    assert not result.success and result.data == [] and len(rig["requests"]) == 1 and rig["reads"] == 0
    assert PASSWORD not in result.error_message
    assert rig["response_closed"] and rig["connection_closed"]


@pytest.mark.parametrize("mode", ["declared-too-large", "stream-too-large", "encoded", "wrong-type", "short-body", "read-timeout"])
def test_bounded_response_and_read_failure(rig, mode):
    if mode == "declared-too-large": rig["headers"]["Content-Length"] = str(siem.MAX_RESPONSE_BYTES + 1)
    if mode == "stream-too-large": rig["body"] = b"x" * (siem.MAX_RESPONSE_BYTES + 1)
    if mode == "encoded": rig["headers"]["Content-Encoding"] = "gzip"
    if mode == "wrong-type": rig["headers"]["Content-Type"] = "text/html"
    if mode == "short-body": rig["headers"]["Content-Length"] = str(len(rig["body"]) + 1)
    if mode == "read-timeout": rig["read_error"] = TimeoutError(PASSWORD)
    result = rig["tool"].execute(**ARGS)
    assert not result.success and result.data == [] and rig["connection_closed"]
    assert PASSWORD not in result.error_message


@pytest.mark.parametrize("mutation", [
    "missing-index", "missing-id", "index-outside", "host-log", "missing-full-log", "missing-time",
    "missing-manager-time", "missing-sid", "missing-proto", "missing-port", "wrong-data-time",
    "wrong-data-sid", "wrong-flow-decimal", "wrong-packet", "wrong-ip", "manager-outside-window",
    "wrong-mitre-type", "empty-mitre", "bool-port", "bool-sid", "missing-data-field", "extra-data-field",
])
def test_malformed_or_inconsistent_record_fails_whole_query_closed(rig, mutation):
    hits = source_copies(); hit = hits[0]; src = hit["_source"]; eve = json.loads(src["full_log"])
    if mutation == "missing-index": del hit["_index"]
    if mutation == "missing-id": del hit["_id"]
    if mutation == "index-outside": hit["_index"] = ".opendistro_security"
    if mutation == "host-log": src["location"] = "/var/log/auth.log"
    if mutation == "missing-full-log": del src["full_log"]
    if mutation == "missing-manager-time": del src["timestamp"]
    if mutation == "wrong-data-time": src["data"]["timestamp"] = "2026-11-24T15:00:00+0000"
    if mutation == "wrong-data-sid": src["data"]["alert"]["signature_id"] = "86601"
    if mutation == "wrong-flow-decimal": src["data"]["flow_id"] += "1"
    if mutation == "wrong-packet": src["data"]["packet"] = "changed"
    if mutation == "wrong-ip": eve["src_ip"] = src["data"]["src_ip"] = "10.77.20.21"
    if mutation == "manager-outside-window": src["timestamp"] = "2026-11-24T16:00:00+0000"
    if mutation == "wrong-mitre-type": src["rule"]["mitre"] = None
    if mutation == "empty-mitre": src["rule"]["mitre"] = {"id": []}
    if mutation == "missing-time": eve.pop("timestamp"); src["data"].pop("timestamp")
    if mutation == "missing-sid": eve["alert"].pop("signature_id"); src["data"]["alert"].pop("signature_id")
    if mutation == "missing-proto": eve.pop("proto"); src["data"].pop("proto")
    if mutation == "missing-port": eve.pop("src_port"); src["data"].pop("src_port")
    if mutation == "bool-port": eve["src_port"] = src["data"]["src_port"] = True
    if mutation == "bool-sid": eve["alert"]["signature_id"] = src["data"]["alert"]["signature_id"] = True
    if mutation == "missing-data-field": src["data"].pop("proto")
    if mutation == "extra-data-field": src["data"]["invented_field"] = "not in the original"
    if mutation not in {"missing-full-log", "wrong-data-time", "wrong-data-sid", "wrong-flow-decimal", "wrong-packet"}:
        src["full_log"] = json.dumps(eve, separators=(",", ":"))
    rig["body"] = json.dumps(envelope(hits)).encode()
    result = rig["tool"].execute(**ARGS)
    assert not result.success and result.data == [] and result.records_returned == 0


@pytest.mark.parametrize("mode", ["timeout", "failed-shard", "duplicate-doc", "too-many", "bad-total", "truncated-hit-list", "duplicate-json"])
def test_search_envelope_does_not_turn_partial_or_duplicate_response_into_success(rig, mode):
    body = envelope(source_copies())
    if mode == "timeout": body["timed_out"] = True
    if mode == "failed-shard": body["_shards"]["failed"] = 1
    if mode == "duplicate-doc": body["hits"]["hits"][1] = copy.deepcopy(body["hits"]["hits"][0])
    if mode == "too-many": body["hits"]["hits"] *= 7
    if mode == "bad-total": body["hits"]["total"]["value"] = True
    if mode == "truncated-hit-list": body["hits"]["hits"].pop()
    rig["body"] = json.dumps(body).encode()
    if mode == "duplicate-json": rig["body"] = b'{"timed_out":false,"timed_out":false}'
    result = rig["tool"].execute(**ARGS)
    assert not result.success and result.data == []


def test_full_identity_avoids_old_first_eight_character_collision(rig):
    hits = source_copies()[:2]
    hits[0]["_id"], hits[1]["_id"] = "samehead-one", "samehead-two"
    rig["body"] = json.dumps(envelope(hits)).encode()
    result = rig["tool"].execute(**ARGS)
    assert result.success
    assert result.data[0]["evidence_id"] != result.data[1]["evidence_id"]
    assert len(result.data[0]["evidence_id"]) == len("EV-SIEM-") + 64


def test_only_exact_collector_declaration_can_supply_runtime_origin(rig):
    hits = source_copies(); first = hits[0]
    declaration = {(first["_index"], first["_id"]): DataProvenance.RUNTIME}
    tool = siem.SiemQueryTool(**rig["config"], collector_provenance=declaration)
    declaration.clear()  # caller mutation must not alter this configured query
    result = tool.execute(**ARGS)
    assert result.success
    assert [x["data_provenance"] for x in result.data] == [DataProvenance.RUNTIME] + [DataProvenance.UNKNOWN] * 3


def test_raw_runtime_marker_does_not_infer_runtime_but_synthetic_wins(rig):
    hits = source_copies(); first = hits[0]; eve = json.loads(first["_source"]["full_log"])
    eve["data_provenance"] = first["_source"]["data"]["data_provenance"] = "RUNTIME"
    first["_source"]["full_log"] = json.dumps(eve)
    rig["body"] = json.dumps(envelope(hits)).encode()
    assert rig["tool"].execute(**ARGS).data[0]["data_provenance"] == DataProvenance.UNKNOWN
    eve["synthetic"] = first["_source"]["data"]["synthetic"] = True
    first["_source"]["full_log"] = json.dumps(eve)
    rig["body"] = json.dumps(envelope(hits)).encode()
    tool = siem.SiemQueryTool(**rig["config"], collector_provenance={(first["_index"], first["_id"]): DataProvenance.RUNTIME})
    assert tool.execute(**ARGS).data[0]["data_provenance"] == DataProvenance.SYNTHETIC


def test_legacy_synthetic_origin_overrides_a_collector_runtime_declaration(rig):
    hits = source_copies(); first = hits[0]
    first["_source"]["data_origin"] = "SYNTHETIC"
    rig["apply_source_projection"] = True
    rig["body"] = json.dumps(envelope(hits)).encode()
    tool = siem.SiemQueryTool(**rig["config"], collector_provenance={(first["_index"], first["_id"]): DataProvenance.RUNTIME})
    result = tool.execute(**ARGS)
    assert result.success and result.data[0]["data_provenance"] == DataProvenance.SYNTHETIC


@pytest.mark.parametrize("marker", [
    {"data_provenance": "SYNTHETIC"}, {"provenance": {"kind": "SYNTHETIC"}},
    {"synthetic": True}, {"simulation": True}, {"simulated": True},
    {"generator": "synthetic-fixture"}, {"source": "synthetic-collector"},
    {"scenario_id": "unit-fixture"}, {"scenario": "unit-fixture"},
    {"http": {"http_user_agent": "Aegis-RedTeam-Simulator"}},
])
def test_known_synthetic_markers_survive_the_actual_requested_projection(rig, marker):
    hits = source_copies(); first = hits[0]; first["_source"].update(marker)
    rig["apply_source_projection"] = True
    rig["body"] = json.dumps(envelope(hits)).encode()
    tool = siem.SiemQueryTool(**rig["config"], collector_provenance={(first["_index"], first["_id"]): DataProvenance.RUNTIME})
    result = tool.execute(**ARGS)
    assert result.success and result.data[0]["data_provenance"] == DataProvenance.SYNTHETIC


def test_no_match_is_empty_search_not_benign_verdict(rig):
    rig["body"] = json.dumps(envelope([])).encode()
    result = rig["tool"].execute(**ARGS)
    assert result.success and result.data == [] and result.records_returned == 0


def test_real_public_projection_is_not_a_complete_search_source(rig):
    projections = json.loads((ROOT / "evidence/EV-SIEM-003/selected-documents.json").read_bytes())["documents"]
    hits = [{"_index": x["_index"], "_id": x["_id"], "_source": x["_source_projection"]} for x in projections]
    rig["body"] = json.dumps(envelope(hits)).encode()
    result = rig["tool"].execute(**ARGS)
    assert not result.success and result.data == []


def test_large_integral_flow_id_is_compared_without_float_rounding(rig):
    hits = source_copies()[:1]; src = hits[0]["_source"]; eve = json.loads(src["full_log"])
    eve["flow_id"] = 2**53 + 1
    src["data"]["flow_id"] = str(eve["flow_id"]) + ".000000"
    src["full_log"] = json.dumps(eve)
    rig["body"] = json.dumps(envelope(hits)).encode()
    result = rig["tool"].execute(**ARGS)
    assert result.success and result.data[0]["observed_facts"]["flow_id"] == 2**53 + 1
    src["data"]["flow_id"] = str(2**53) + ".000000"
    rig["body"] = json.dumps(envelope(hits)).encode()
    assert not rig["tool"].execute(**ARGS).success


def test_deadline_expiry_before_auth_closes_owned_connection(rig, monkeypatch):
    class ExpiredTimer:
        def __init__(self, duration, callback): self.callback = callback
        def start(self): self.callback()
        def cancel(self): pass
        def join(self, timeout): pass
    monkeypatch.setattr(siem.threading, "Timer", ExpiredTimer)
    result = rig["tool"].execute(**ARGS)
    assert not result.success and not rig["requests"]
    assert rig["socket_shutdown"] == socket.SHUT_RDWR and rig["socket_closed"] and rig["connection_closed"]


def test_aggregate_mitre_ids_are_retained_without_selecting_an_unjustified_one(rig):
    hits = source_copies()[:1]
    hits[0]["_source"]["rule"]["mitre"]["id"] = ["T1046", "T1595"]
    rig["body"] = json.dumps(envelope(hits)).encode()
    result = rig["tool"].execute(**ARGS)
    assert result.success
    assert result.data[0]["alert"]["mitre_technique"] is None
    assert result.data[0]["observed_facts"]["mitre_technique_ids"] == ["T1046", "T1595"]
