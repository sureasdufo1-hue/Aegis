"""SYNTHETIC metadata/profile tests; no server, account, TLS or FLS acceptance."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
import hashlib
import json
import traceback

import pytest

from dashboard.wazuh_reader_profile import (
    CORE_FIELDS, PROVENANCE_FIELDS, SOURCE_FILTER, QueryWindow, ReaderProfile, ReaderProfileError,
    build_role, build_role_mapping, build_search_query, document_path, projection_fields,
    search_path, validate_authinfo, validate_search_response,
)

NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)
INDEX = "wazuh-alerts-4.x-2026.11.25"


def encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def profile(**changes):
    values = dict(username="synthetic_console_reader", role_name="synthetic_console_metadata", indices=(INDEX,), max_hits=10)
    values.update(changes)
    return ReaderProfile(**values)


def window(**changes):
    values = dict(start=NOW - timedelta(minutes=10), end=NOW, queried_at=NOW + timedelta(milliseconds=1), limit=10)
    values.update(changes)
    return QueryWindow(**values)


def hit(**source_changes):
    source = {"timestamp": "2026-11-25T07:59:00.000+0000", "id": "1764057540.123",
        "agent": {"id": "001", "name": "soc-sensor"}, "manager": {"name": "soc-wazuh-manager"},
        "decoder": {"name": "json"}, "location": "/var/log/suricata/eve.json",
        "rule": {"id": "100120", "level": 3, "description": "Synthetic fixture description"},
        "data": {"timestamp": "2026-11-25T07:58:59.123456+00:00", "event_type": "alert",
            "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": "42000", "dest_port": 80,
            "proto": "TCP", "flow_id": "123456789", "alert": {"signature_id": "9039001", "rev": "1",
                "signature": "harmless fixture", "category": "fixture category", "severity": "2"}}}
    source.update(source_changes)
    return {"_index": INDEX, "_id": "synthetic-doc-01", "_score": None, "_source": source}


def response(hits=None):
    hits = [hit()] if hits is None else hits
    return {"took": 1, "timed_out": False, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}


def authinfo(**changes):
    value = {"user_name": "synthetic_console_reader", "roles": ["synthetic_console_metadata"],
             "backend_roles": [], "principal": None, "user_requested_tenant": None}
    value.update(changes)
    return value


def test_role_has_exact_indices_include_fls_and_identical_fixed_source_dls():
    selected = profile()
    role = build_role(selected)
    assert role["cluster_permissions"] == role["tenant_permissions"] == []
    assert len(role["index_permissions"]) == 1
    permissions = role["index_permissions"][0]
    assert permissions["index_patterns"] == [INDEX]
    assert permissions["allowed_actions"] == ["indices:data/read/get", "indices:data/read/search"]
    assert permissions["fls"] == list(projection_fields())
    assert all("*" not in name for name in permissions["fls"])
    assert set(permissions["fls"]).isdisjoint({"full_log", "message", "data.packet", "data.payload", "event.original"})
    for prefix in ("", "data."):
        assert set(permissions["fls"]).isdisjoint(prefix + name for name in ("provenance", "source", "scenario", "generator"))
    dls = json.loads(permissions["dls"])
    query = build_search_query(selected, window())
    assert dls["bool"]["filter"] == query["query"]["bool"]["filter"][:-1]
    assert dls["bool"]["filter"] == [{"term": {name: value}} for name, value in SOURCE_FILTER.items()]


def test_role_and_mapping_return_independent_copies_and_no_wildcard_assignment():
    selected = profile()
    role = build_role(selected)
    role["index_permissions"][0]["fls"].append("full_log")
    assert "full_log" not in build_role(selected)["index_permissions"][0]["fls"]
    assert build_role_mapping(selected) == {"backend_roles": [], "and_backend_roles": [],
                                          "users": [selected.username], "hosts": []}


@pytest.mark.parametrize("changes", [
    {"username": "admin"}, {"username": "synthetic_admin_reader"}, {"role_name": "root_role"},
    {"role_name": "synthetic_console_reader"}, {"indices": [INDEX]}, {"indices": ()},
    {"indices": (INDEX, INDEX)}, {"indices": ("wazuh-alerts-*",)},
    {"indices": ("wazuh-alerts-4.x-2026.02.30",)}, {"indices": ("outside-index",)},
    {"max_hits": True}, {"max_hits": 101},
])
def test_invalid_profile_never_becomes_a_broad_reader(changes):
    with pytest.raises(ReaderProfileError):
        profile(**changes)


def test_profile_is_frozen_and_mutation_bypass_is_rechecked_before_query():
    selected = profile()
    with pytest.raises(FrozenInstanceError):
        selected.max_hits = 100
    object.__setattr__(selected, "indices", ("*",))
    with pytest.raises(ReaderProfileError):
        build_role(selected)


def test_exact_sole_role_authinfo_is_configuration_validation_only():
    raw = encoded(authinfo())
    receipt = validate_authinfo(profile(), raw)
    assert receipt["authinfo_sha256"] == hashlib.sha256(raw).hexdigest()
    assert receipt["effective_roles"] == ["synthetic_console_metadata"]
    assert receipt["runtime_verified"] is False
    assert receipt["backend_fls_or_negative_privileges_verified"] is False


@pytest.mark.parametrize("change", [
    {"roles": ["synthetic_console_metadata", "own_index"]}, {"roles": ["all_access"]},
    {"roles": []}, {"backend_roles": ["admin"]}, {"backend_roles": None},
    {"user_name": "other_user"}, {"principal": "CN=admin"}, {"user_requested_tenant": "global_tenant"},
    {"is_proxy": True}, {"is_proxy": 0}, {"proxied_user": "other_user"},
])
def test_any_additional_role_or_proxy_context_is_rejected(change):
    with pytest.raises(ReaderProfileError):
        validate_authinfo(profile(), authinfo(**change))


def test_query_is_explicit_bounded_manager_time_and_exact_projection():
    selected, when = profile(), window()
    query = build_search_query(selected, when)
    assert query["track_total_hits"] is True and query["size"] == 10 and query["timeout"] == "2s"
    assert query["_source"] == list(projection_fields())
    assert query["query"]["bool"]["filter"][-1]["range"]["timestamp"]["format"] == "epoch_millis"
    assert query["sort"] == [{"timestamp": {"order": "asc"}}]
    assert search_path(selected) == "/" + INDEX + "/_search?allow_no_indices=false&ignore_unavailable=false"
    assert document_path(selected, INDEX, "doc/a?x") == "/" + INDEX + "/_doc/doc%2Fa%3Fx"


@pytest.mark.parametrize("changes", [
    {"end": NOW + timedelta(seconds=1)}, {"start": NOW},
    {"start": NOW - timedelta(hours=2)}, {"start": NOW - timedelta(microseconds=1)},
    {"start": NOW.replace(tzinfo=None)},
    {"end": NOW.astimezone(timezone(timedelta(hours=9)))}, {"limit": True}, {"limit": 101},
])
def test_invalid_window_does_not_generate_a_query(changes):
    with pytest.raises(ReaderProfileError):
        window(**changes)


def test_window_limit_cannot_exceed_reviewed_profile_budget():
    with pytest.raises(ReaderProfileError):
        build_search_query(profile(max_hits=1), window(limit=2))


def test_complete_empty_query_reports_measured_zero_without_runtime_admission():
    snapshot = validate_search_response(profile(), window(), encoded(response([])))
    assert snapshot.rows() == []
    receipt = snapshot.metadata_receipt()
    assert receipt["reported_total"] == receipt["returned_count"] == 0
    assert receipt["response_window_complete"] is True
    assert receipt["runtime_admitted_count"] == 0 and receipt["runtime_verified"] is False


def test_metadata_rows_preserve_native_types_and_never_infer_runtime_from_absence():
    raw = encoded(response())
    snapshot = validate_search_response(profile(), window(), raw)
    row = snapshot.rows()[0]
    assert row["metadata"]["data.src_port"] == "42000"
    assert row["metadata"]["data.dest_port"] == 80
    assert row["metadata"]["data.timestamp"] == "2026-11-25T07:58:59.123456+00:00"
    assert row["manager_timestamp"] == "2026-11-25T07:59:00.000+0000"
    assert row["declared_provenance"] == "UNKNOWN"
    assert row["unknown_marker_present"] is False
    assert row["provenance_status"] == "NOT_ADMITTED" and row["source_runtime_claim"] is False
    assert snapshot.metadata_receipt()["response_sha256"] == hashlib.sha256(raw).hexdigest()
    assert "/var/log" not in json.dumps(snapshot.metadata_receipt())
    row["metadata"]["data.src_port"] = "changed"
    assert snapshot.rows()[0]["metadata"]["data.src_port"] == "42000"


@pytest.mark.parametrize("flow", ["1962749172518982.000000", "837337556190469.000000",
                                 "1632104176930560.000000", "18446744073709551615.000000", 123])
def test_exact_integral_wazuh_flow_representation_is_preserved_without_float(flow):
    selected = hit()
    selected["_source"]["data"]["flow_id"] = flow
    row = validate_search_response(profile(), window(), encoded(response([selected]))).rows()[0]
    assert row["metadata"]["data.flow_id"] == flow
    assert type(row["metadata"]["data.flow_id"]) is type(flow)


@pytest.mark.parametrize("flow", ["1.000001", "18446744073709551616.000000", "1e18", "01.000", True, 1.0])
def test_flow_precision_loss_or_fraction_is_refused(flow):
    selected = hit()
    selected["_source"]["data"]["flow_id"] = flow
    with pytest.raises(ReaderProfileError):
        validate_search_response(profile(), window(), encoded(response([selected])))


@pytest.mark.parametrize("markers", [
    {"synthetic": True}, {"simulation": True}, {"simulated": True}, {"scenario_id": "fixture-case"},
    {"data_provenance": "SYNTHETIC"}, {"data_origin": "SYNTHETIC"},
    {"provenance": {"kind": "SYNTHETIC"}},
    {"http": {"http_user_agent": "Aegis-RedTeam-Simulator/1"}},
])
def test_explicit_synthetic_markers_override_runtime_claim_and_marker_strings_are_not_exported(markers):
    selected = hit(data_provenance="RUNTIME", **markers) if "data_provenance" not in markers else hit(**markers)
    row = validate_search_response(profile(), window(), encoded(response([selected]))).rows()[0]
    assert row["declared_provenance"] == "SYNTHETIC" and row["synthetic_marker_present"] is True
    assert not any(name in row["metadata"] for name in PROVENANCE_FIELDS)


@pytest.mark.parametrize("marker", ["UNKNOWN", "unrecognized", None, {}])
def test_explicit_unknown_is_distinct_from_absence_and_stays_unadmitted(marker):
    row = validate_search_response(profile(), window(), encoded(response([hit(provenance={"kind": marker})]))).rows()[0]
    assert row["declared_provenance"] == "UNKNOWN" and row["unknown_marker_present"] is True
    assert row["provenance_status"] == "NOT_ADMITTED"


def test_runtime_label_is_only_a_claim_and_nested_synthetic_always_withholds():
    selected = hit(data_provenance="RUNTIME")
    selected["_source"]["data"]["synthetic"] = True
    row = validate_search_response(profile(), window(), encoded(response([selected]))).rows()[0]
    assert row["source_runtime_claim"] is True and row["synthetic_marker_present"] is True
    assert row["declared_provenance"] == "SYNTHETIC"


@pytest.mark.parametrize("parents", [
    {"source": {"raw": "PRIVATE_SOURCE"}}, {"scenario": {"payload": "PRIVATE_PAYLOAD"}},
    {"provenance": {"private": "PRIVATE_MARKER"}}, {"generator": "unprojected-simulator"},
])
def test_unprojected_freeform_parent_never_escapes_as_metadata(parents):
    with pytest.raises(ReaderProfileError):
        validate_search_response(profile(), window(), encoded(response([hit(**parents)])))


@pytest.mark.parametrize("change", [
    lambda body: body.update(timed_out=True),
    lambda body: body.update(terminated_early=True),
    lambda body: body.update(error={"reason": "PRIVATE_SERVER_ERROR"}),
    lambda body: body["_shards"].update(failed=1),
    lambda body: body["_shards"].update(successful=0),
    lambda body: body["_shards"].update(total=True),
    lambda body: body["hits"]["total"].update(relation="gte"),
    lambda body: body["hits"]["total"].update(value=2),
    lambda body: body["hits"]["total"].update(value=True),
])
def test_incomplete_error_or_truncated_response_never_produces_a_zero_or_success(change):
    body = response()
    change(body)
    with pytest.raises(ReaderProfileError):
        validate_search_response(profile(), window(), encoded(body))


@pytest.mark.parametrize("change", [
    lambda row: row.update(_index="wazuh-alerts-4.x-2026.11.24"),
    lambda row: row["_source"].update(timestamp="2026-11-24T07:59:00Z"),
    lambda row: row["_source"]["agent"].update(id="002"),
    lambda row: row["_source"]["decoder"].update(name="ssh"),
    lambda row: row["_source"]["data"].update(event_type="flow"),
    lambda row: row["_source"].update(full_log="PRIVATE_ORIGINAL_VALUE"),
    lambda row: row["_source"]["data"].update(packet="PRIVATE_PACKET_VALUE"),
    lambda row: row["_source"]["data"].update(src_port=True),
    lambda row: row["_source"]["data"].update(src_ip="127.000.000.001"),
    lambda row: row["_source"]["rule"].update(level="3"),
    lambda row: row["_source"].update(synthetic="false"),
    lambda row: row.update(sort=[0]),
    lambda row: row.update(fields={"full_log": ["PRIVATE_OTHER_SOURCE"]}),
])
def test_unapproved_raw_malformed_or_foreign_source_is_refused_without_echo(change):
    selected = hit()
    change(selected)
    with pytest.raises(ReaderProfileError) as caught:
        validate_search_response(profile(), window(), encoded(response([selected])))
    assert "PRIVATE_" not in "".join(traceback.format_exception(caught.value))


def test_duplicate_doc_or_reingested_manager_event_is_not_double_counted():
    selected = hit()
    with pytest.raises(ReaderProfileError, match="DUPLICATE_DOCUMENT"):
        validate_search_response(profile(), window(), encoded(response([selected, deepcopy(selected)])))
    duplicate = deepcopy(selected)
    duplicate["_id"] = "different-storage-doc"
    with pytest.raises(ReaderProfileError, match="DUPLICATE_MANAGER_EVENT"):
        validate_search_response(profile(), window(), encoded(response([selected, duplicate])))


def test_duplicate_json_key_and_oversized_body_are_rejected_without_echo():
    for raw in (b'{"timed_out":false,"timed_out":true}', b"x" * (512 * 1024 + 1)):
        with pytest.raises(ReaderProfileError):
            validate_search_response(profile(), window(), raw)
