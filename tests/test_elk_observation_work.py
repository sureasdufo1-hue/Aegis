"""Synthetic ELK metadata -> existing local work; no services/models/native data."""
from copy import deepcopy
from datetime import timedelta
from hashlib import sha256

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from test_elk_reader_contract import INDEX, NOW, Transport, response, row

from analyzer.investigation import _md
from dashboard import elk_client as elk
from dashboard import elk_observations as module
from dashboard.elk_observations import (
    ElkObservationCache,
    ElkObservationUnavailable,
    append_elk_observation_markdown,
)
from dashboard.investigation_work import WorkStore
from dashboard.investigation_work_api import WorkConsole
from dashboard.observation_intelligence import build_observation_intelligence

BASE = "/api/console/investigation-work"
ORIGIN = "http://127.0.0.1:8878"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local"}


def bound_row(provenance="NOT_VERIFIED"):
    value = row(provenance=provenance)
    value["_source"]["event"]["id"] = value["_id"]
    value["_source"]["aegis"].update(source_binding_id="wazuh-manager-" + "d" * 64,
        profile_sha256="e" * 64, ingest_mode="ONLINE")
    value["_source"]["wazuh"]["manager"] = {"name": "soc-wazuh-manager"}
    return value


@pytest.fixture
def reader(tmp_path):
    elk.configure_elk_reader(None)
    ca = tmp_path / "fixture-public-ca.pem"
    ca.write_bytes(b"SYNTHETIC public CA bytes, injected transport only")
    config = elk.ElkReaderConfig(endpoint="https://127.0.0.1:9201", ca_file=ca,
        ca_sha256=sha256(ca.read_bytes()).hexdigest(), username="soc_reader", password=SecretStr("synthetic-password"),
        indices=(INDEX,), expected_roles=frozenset({"soc_metadata_reader"}),
        review_expires_at=NOW + timedelta(seconds=300), provenance="NOT_VERIFIED")
    transport, clock = Transport(), [NOW]
    transport.value = response([bound_row()])
    elk.configure_elk_reader(config, transport=transport, clock=lambda: clock[0])
    yield config, transport, clock
    elk.configure_elk_reader(None)


def selected():
    envelope = elk.get_elk_events()["investigation_observations"]
    assert envelope["scope"] == module.SCOPE and len(envelope["rows"]) == 1
    return envelope["rows"][0]["id"]


def test_receipt_is_cache_only_stable_and_does_not_invent_source_identity_or_times(reader):
    _, transport, clock = reader
    identity = selected()
    calls = len(transport.calls)
    original = elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    native = original["native_facts"]["observation"]
    assert original["source_origin"] == "NOT_VERIFIED" and original["origin"] == "unverified"
    assert original["observed_at"] is native["timestamp"] is native["manager_alert_id"] is None
    assert native["manager_timestamp"] == "2026-11-24T00:00:00Z"
    assert native["elk_ingested_at"] == "2026-11-29T11:59:59Z"
    assert native["document_id"] == native["event_id"] == "a" * 64
    assert native["sid"] is native["rev"] is native["signature"] is None
    assert native["source_scope"] == module.SCOPE and native["incident_verdict"] == "UNRESOLVED"
    clock[0] += timedelta(seconds=1)
    assert selected() == identity
    refreshed = elk.get_elk_observation_context(identity)
    assert refreshed["source_context_sha256"] == original["source_context_sha256"]
    assert refreshed["native_facts"]["observed_at_utc"] != original["native_facts"]["observed_at_utc"]


def test_failed_refresh_and_reader_replacement_revoke_intake_without_network_retry(reader):
    config, transport, clock = reader
    identity = selected()
    transport.fail = True
    assert elk.get_elk_events()["total"] is None
    calls = len(transport.calls)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    transport.fail = False
    selected()
    elk.configure_elk_reader(config, transport=transport, clock=lambda: clock[0])
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


def test_invalid_clock_and_expiry_cannot_resurrect_old_intake(reader):
    _, _, clock = reader
    identity = selected()
    clock[0] = None
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    clock[0] = NOW
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    selected()
    clock[0] = NOW + timedelta(seconds=60)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


def test_monotonic_ttl_and_review_deadline_are_both_required(reader, monkeypatch):
    _, _, _ = reader
    identity = selected()
    source = elk.get_elk_events()["events"][0]
    tick = [1.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: tick[0])
    cache = ElkObservationCache()
    short = cache.publish([source], observed_at=NOW, review_expires_at=NOW + timedelta(seconds=5))
    assert short["expires_at"] == "2026-11-29T12:00:05Z"
    assert cache.context(identity, now=NOW)["subject_id"] == identity
    tick[0] = 6.0
    with pytest.raises(ElkObservationUnavailable):
        cache.context(identity, now=NOW)


@pytest.mark.parametrize("missing", ["source_binding_id", "profile_sha256", "agent_id", "source_record_sha256"])
def test_unbound_rows_remain_visible_but_never_gain_intake_permission(reader, missing):
    _, transport, _ = reader
    value = transport.value["hits"]["hits"][0]["_source"]
    if missing == "agent_id":
        del value["wazuh"]["agent"]["id"]
    else:
        del value["aegis"][missing]
    result = elk.get_elk_events()
    assert result["total"] == 1 and result["investigation_observations"]["rows"] == []
    assert result["investigation_observations"]["omitted_unbound_rows"] == 1


def test_intelligence_retains_explicit_elk_scope_and_never_uses_doc_id_as_manager_id(reader, tmp_path):
    _, transport, _ = reader
    transport.value = response([bound_row("SYNTHETIC")])
    result = elk.get_elk_events(provenance="SYNTHETIC")
    identity = result["investigation_observations"]["rows"][0]["id"]
    context = elk.get_elk_observation_context(identity)
    work = WorkStore(tmp_path / "work.json").create(context, actor="Fixture analyst", reason="Synthetic explicit intake")
    intel = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    observed = intel["observation"]
    assert observed["source_scope"] == module.SCOPE and observed["manager_alert_id"] is None
    assert observed["timestamp"] is None and observed["source_declared_provenance"] == "SYNTHETIC"
    assert intel["source_review"] == "NOT_VERIFIED" and intel["counts_as_accepted_alert"] is False
    assert "ELK" in intel["references"][0]["label"]
    assert any(item["id"] == "elk-source-scope" for item in intel["unknowns"])


def test_existing_work_api_intake_idempotence_report_and_expired_source_preserve_journal(reader, tmp_path):
    _, transport, clock = reader
    identity = selected()
    calls = len(transport.calls)
    def forbidden(*args, **kwargs):
        pytest.fail("ELK receipt must not invoke case/asset/model/source producers")
    console = WorkConsole(case_source=forbidden, asset_source=forbidden, case_report=forbidden,
        asset_report=forbidden, observation_source=elk.get_elk_observation_context)
    store = WorkStore(tmp_path / "work-journal.json")
    console.configure(store)
    console.observation_report = lambda wid, markdown: append_elk_observation_markdown(markdown, console._detail(wid)["work"])
    app = FastAPI(); app.include_router(console.router)
    client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000), headers=HEADERS)
    body = {"subject_type": "observation", "subject_id": identity, "origin": "unverified",
            "actor": "Fixture analyst", "reason": "Synthetic explicit intake"}
    first = client.post(BASE, json=body)
    assert first.status_code == 200
    work = first.json()["work"]
    again = client.post(BASE, json=body)
    assert again.status_code == 200 and again.json()["work"]["work_id"] == work["work_id"]
    assert client.post(BASE, json={**body, "source_context_sha256": "f" * 64}).status_code == 422
    preserved = (tmp_path / "work-journal.json").read_bytes()
    clock[0] += timedelta(seconds=61)
    detail = client.get(BASE + "/" + work["work_id"])
    assert detail.status_code == 200 and detail.json()["work"]["context"] == work["context"]
    report = client.get(BASE + "/" + work["work_id"] + "/report").json()["report_markdown"]
    assert "ELK 선택 수신 자료의 범위" in report and "실제 네트워크 발생시각" in report
    assert _md("2026-11-24T00:00:00Z") in report and _md("2026-11-29T11:59:59Z") in report
    assert (tmp_path / "work-journal.json").read_bytes() == preserved
    assert len(transport.calls) == calls


def test_app_callback_uses_same_cache_only_context_and_old_report_is_unchanged(reader):
    import dashboard.app as api
    identity = selected()
    _, transport, _ = reader
    calls = len(transport.calls)
    assert api._received_observation_source(identity) == elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    old = "SYNTHETIC old report\r\n"
    assert append_elk_observation_markdown(old, {"context": {"native_facts": {}}}) == old
    native = deepcopy(elk.get_elk_observation_context(identity)["native_facts"]["observation"])
    native["manager_alert_id"] = native["document_id"]
    with pytest.raises(ValueError):
        module.validate_elk_native(native)
