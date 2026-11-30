"""Offline saved-object contracts and synthetic transport; no ELK/native calls."""
import hashlib
import importlib.util
import json
import ssl
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "infrastructure/elk/scripts/provision_kibana_dashboard.py"
SPEC = importlib.util.spec_from_file_location("soc_kibana_provisioner", SCRIPT)
provision = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provision)


def draft(origin="LIVE_MEASURED", **changes):
    return provision.build_draft(origin, fields=dict(provision.FIELD_TYPES) | changes)


def objects(value, kind=None):
    return [row for row in value["objects"] if kind is None or row["type"] == kind]


def test_canary_columns_are_explicit_optional_and_do_not_change_legacy_drafts():
    original = provision.serialize_draft(draft())
    extended = provision.build_draft("LIVE_MEASURED", fields=provision.FIELD_TYPES | provision.CANARY_FIELD_TYPES)
    search = objects(extended, "search")[0]
    assert "aegis.gateway.request_id" in search["attributes"]["columns"]
    assert "aegis.gateway.canary_sha256" in search["attributes"]["columns"]
    assert provision.serialize_draft(draft()) == original
    assert not any(column.startswith("aegis.gateway.") for column in objects(draft(), "search")[0]["attributes"]["columns"])


def filters(row):
    if row["type"] == "lens":
        return row["attributes"]["state"]["filters"]
    return json.loads(row["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])["filter"]


def test_exact_stream_six_neutral_panels_share_receiver_time_source_and_origin():
    value = draft()
    assert value["scope"] == "RECEIVED_WAZUH_ALERT_METADATA"
    assert value["stream"] == "logs-wazuh.alert-default" and value["query_ready"]
    assert len(value["panels"]) == 6 and len(value["objects"]) == 8
    view = objects(value, "index-pattern")[0]
    assert view["attributes"]["title"] == value["stream"]
    assert view["attributes"]["timeFieldName"] == "event.ingested"
    dashboard = objects(value, "dashboard")[0]
    assert len(json.loads(dashboard["attributes"]["panelsJSON"])) == 6
    assert dashboard["attributes"]["timeFrom"] == "now-15m"
    assert dashboard["attributes"]["refreshInterval"]["pause"] is True
    for row in [dashboard, *objects(value, "lens"), *objects(value, "search")]:
        assert [item["query"] for item in filters(row)] == [
            {"match_phrase": {"aegis.source_id": "wazuh-manager-alerts"}},
            {"match_phrase": {"aegis.provenance": "LIVE_MEASURED"}},
        ]
    assert value["source_records_modified"] == 0 and value["native_data_validation"] == "NOT_VERIFIED"


@pytest.mark.parametrize("origin", provision.ORIGINS)
def test_provenance_uses_separate_ids_and_exact_terms_without_automatic_promotion(origin):
    value = draft(origin)
    assert origin in objects(value, "dashboard")[0]["attributes"]["title"]
    assert all(filters(row)[1]["query"] == {"match_phrase": {"aegis.provenance": origin}}
               for row in [*objects(value, "lens"), *objects(value, "search")])
    other = "NOT_VERIFIED" if origin != "NOT_VERIFIED" else "SYNTHETIC"
    assert {row["id"] for row in objects(value)}.isdisjoint(row["id"] for row in objects(draft(other)))


def test_document_count_native_level_and_missing_buckets_do_not_claim_incidents_or_sensor_health():
    value = draft()
    lenses = objects(value, "lens")
    assert len(lenses) == 4
    for row in lenses:
        columns = row["attributes"]["state"]["datasourceStates"]["formBased"]["layers"]["layer1"]["columns"]
        assert columns["count"]["operationType"] == "count"
        assert columns["count"]["label"] == "수신 문서 수"
        if columns["bucket"]["operationType"] == "terms":
            assert columns["bucket"]["params"]["missingBucket"] is True
            assert columns["bucket"]["params"]["otherBucket"] is True
    level = next(row for row in lenses if row["id"].endswith("-levels"))
    columns = level["attributes"]["state"]["datasourceStates"]["formBased"]["layers"]["layer1"]["columns"]
    assert columns["bucket"]["sourceField"] == "wazuh.rule.level"
    assert "formula" not in json.dumps(value)


def test_lens_input_format_declares_formbased_migration_boundary_without_claiming_native_completion():
    value = draft()
    for row in objects(value, "lens"):
        assert row["migrationVersion"] == {"lens": "8.6.0"}
        assert "formBased" in row["attributes"]["state"]["datasourceStates"]
    assert all("migrationVersion" not in row for row in value["objects"] if row["type"] != "lens")
    objects(value, "lens")[0]["migrationVersion"]["lens"] = "8.19.20"
    with pytest.raises(provision.ProvisioningError):
        provision.validate_draft(value)


def test_discover_searches_keep_source_identity_manager_time_separate_and_no_raw_content():
    searches = objects(draft(), "search")
    assert [row["attributes"]["rowsPerPage"] for row in searches] == [100, 1]
    assert [row["attributes"]["sampleSize"] for row in searches] == [100, 1]
    for row in searches:
        attributes = row["attributes"]
        assert attributes["sort"] == [["event.ingested", "desc"]]
        assert "@timestamp" in attributes["columns"]
        assert "event.id" in attributes["columns"] and "aegis.source_record_sha256" in attributes["columns"]
        assert not {"event.original", "full_log", "message", "payload"} & set(attributes["columns"])
        assert "Manager" in attributes["description"]
        assert row["references"][0]["type"] == "index-pattern"


@pytest.mark.parametrize("field", ["wazuh.rule.level", "wazuh.agent.id", "rule.id"])
def test_missing_or_wrong_type_field_is_unknown_placeholder_not_zero(field):
    fields = dict(provision.FIELD_TYPES)
    del fields[field]
    value = provision.build_draft("LIVE_MEASURED", fields=fields)
    entry = next(row for row in value["panels"] if row["field"] == field)
    panel = next(row for row in value["objects"] if row["id"] == entry["id"])
    assert entry["status"] == "FIELD_UNAVAILABLE" and panel["type"] == "visualization"
    assert "미확인" in json.loads(panel["attributes"]["visState"])["params"]["markdown"]
    wrong = provision.build_draft("LIVE_MEASURED", fields=fields | {field: "text"})
    assert next(row for row in wrong["panels"] if row["field"] == field)["status"] == "FIELD_UNAVAILABLE"


def test_without_receiver_or_origin_fields_all_six_panels_are_unknown_and_apply_cannot_query():
    value = provision.build_draft("NOT_VERIFIED")
    assert not value["query_ready"]
    assert len(objects(value, "visualization")) == 6
    importer = provision.KibanaImporter.__new__(provision.KibanaImporter)
    importer._request = lambda *_args, **_kwargs: pytest.fail("UNKNOWN_FIELDS_MUST_NOT_QUERY")
    with pytest.raises(provision.ProvisioningError):
        importer.apply(value, expected_sha256=hashlib.sha256(provision.serialize_draft(value)).hexdigest())


@pytest.mark.parametrize("change", ["index", "origin", "filter", "raw-column", "bool-schema", "extra"])
def test_reviewed_draft_tampering_is_rejected_before_transport(change):
    value = draft()
    if change == "index":
        objects(value, "index-pattern")[0]["attributes"]["title"] = "logs-*"
    elif change == "origin":
        value["provenance"] = "SYNTHETIC"
    elif change == "filter":
        objects(value, "lens")[0]["attributes"]["state"]["filters"] = []
    elif change == "raw-column":
        objects(value, "search")[0]["attributes"]["columns"].append("event.original")
    elif change == "bool-schema":
        value["schema_version"] = True
    else:
        value["endpoint"] = "https://synthetic.invalid/"
    with pytest.raises(provision.ProvisioningError):
        provision.validate_draft(value)


def test_offline_draft_cli_never_opens_network_and_never_overwrites(tmp_path, monkeypatch, capsys):
    def forbidden(*_args, **_kwargs):
        pytest.fail("OFFLINE_DRAFT_MUST_NOT_OPEN_TRANSPORT")
    monkeypatch.setattr(provision.urllib.request, "build_opener", forbidden)
    fields = tmp_path / "fields.json"
    fields.write_text(json.dumps(provision.FIELD_TYPES), encoding="utf-8")
    output = tmp_path / "reviewed.json"
    argv = ["draft", "--provenance", "SYNTHETIC", "--fields", str(fields), "--output", str(output)]
    assert provision.main(argv) == 0
    raw = output.read_bytes()
    printed = json.loads(capsys.readouterr().out)
    assert printed["sha256"] == hashlib.sha256(raw).hexdigest()
    assert provision.main(argv) == 1 and output.read_bytes() == raw
    assert capsys.readouterr().err.strip() == "KIBANA_PROVISIONING_UNAVAILABLE"


def config(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_text("SYNTHETIC_TEST_CA_NOT_DEPLOYABLE", encoding="ascii")
    return {"kibana_url": "https://127.0.0.1:5602", "ca_file": str(ca),
            "api_key_env": "SOC_SYNTHETIC_KIBANA_KEY", "permission_profile": provision.PROFILE,
            "space_id": "soc-test"}


@pytest.mark.parametrize("change", ["http", "remote", "embedded-user", "missing-profile", "missing-key", "missing-ca", "extra-key", "default-space"])
def test_apply_configuration_has_no_http_default_credential_or_permission_fallback(tmp_path, monkeypatch, change):
    settings = config(tmp_path)
    monkeypatch.setenv("SOC_SYNTHETIC_KIBANA_KEY", "SYNTHETIC_KEY_NOT_DEPLOYABLE")
    if change == "http":
        settings["kibana_url"] = "http://127.0.0.1:5602"
    elif change == "remote":
        settings["kibana_url"] = "https://synthetic.invalid:5602"
    elif change == "embedded-user":
        settings["kibana_url"] = "https://synthetic@127.0.0.1:5602"
    elif change == "missing-profile":
        del settings["permission_profile"]
    elif change == "missing-key":
        monkeypatch.delenv("SOC_SYNTHETIC_KIBANA_KEY")
    elif change == "missing-ca":
        Path(settings["ca_file"]).unlink()
    elif change == "default-space":
        settings["space_id"] = "default"
    else:
        settings["password"] = "SYNTHETIC_PRIVATE_CANARY"
    with pytest.raises((provision.ProvisioningError, OSError)):
        provision.KibanaImporter(settings)


def test_exact_version_create_only_import_is_fixed_kibana_path_and_metadata_only_result(tmp_path, monkeypatch):
    value = draft()
    digest = hashlib.sha256(provision.serialize_draft(value)).hexdigest()
    contexts, requests = [], []

    class FakeContext:
        def __init__(self, protocol):
            self.protocol = protocol
            contexts.append(self)
        def load_verify_locations(self, **kwargs):
            self.ca = kwargs

    class Response:
        status = 200
        def __init__(self, content):
            self.content = json.dumps(content).encode()
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def read(self, size):
            assert size == provision.MAX_BYTES + 1
            return self.content

    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            assert timeout == 15
            if len(requests) == 1:
                return Response({"version": {"number": "8.19.20"}})
            return Response({"success": True, "successCount": len(value["objects"]),
                             "successResults": [{"type": row["type"], "id": row["id"]} for row in value["objects"]]})

    monkeypatch.setattr(provision.ssl, "SSLContext", FakeContext)
    monkeypatch.setattr(provision.urllib.request, "build_opener", lambda *_handlers: Opener())
    monkeypatch.setenv("SOC_SYNTHETIC_KIBANA_KEY", "SYNTHETIC_KEY_NOT_DEPLOYABLE")
    importer = provision.KibanaImporter(config(tmp_path))
    result = importer.apply(value, expected_sha256=digest)
    assert contexts[0].protocol == ssl.PROTOCOL_TLS_CLIENT
    assert contexts[0].check_hostname is True and contexts[0].verify_mode == ssl.CERT_REQUIRED
    assert contexts[0].ca == {"cadata": "SYNTHETIC_TEST_CA_NOT_DEPLOYABLE"}
    assert [(row.get_method(), row.full_url) for row in requests] == [
        ("GET", "https://127.0.0.1:5602/s/soc-test/api/status"),
        ("POST", "https://127.0.0.1:5602/s/soc-test/api/saved_objects/_import?overwrite=false"),
    ]
    assert b"event.original" not in requests[1].data and b"full_log" not in requests[1].data
    assert result == {"scope": provision.SCOPE, "status": "OBJECTS_IMPORTED_ONLY", "objects": 8,
                      "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}


@pytest.mark.parametrize("failure", ["hash", "version", "partial", "wrong-ids"])
def test_wrong_digest_version_partial_import_or_unexpected_ids_never_report_success(failure):
    value = draft()
    importer = provision.KibanaImporter.__new__(provision.KibanaImporter)
    calls = []

    def request(path, *_args):
        calls.append(path)
        if path == "/api/status":
            return {"version": {"number": "8.17.3" if failure == "version" else "8.19.20"}}
        if failure == "partial":
            return {"success": False, "successCount": 1, "errors": [{"error": "SYNTHETIC_PRIVATE_CANARY"}]}
        return {"success": True, "successCount": 8,
                "successResults": [{"type": "dashboard", "id": "wrong"}] * 8}

    importer._request = request
    digest = "0" * 64 if failure == "hash" else hashlib.sha256(provision.serialize_draft(value)).hexdigest()
    with pytest.raises(provision.ProvisioningError, match="^KIBANA_PROVISIONING_UNAVAILABLE$"):
        importer.apply(value, expected_sha256=digest)
    assert len(calls) == (0 if failure == "hash" else 1 if failure == "version" else 2)


def test_redirect_never_forwards_kibana_authorization_to_another_origin():
    with pytest.raises(provision.ProvisioningError):
        provision._NoRedirect().redirect_request(None, None, 302, "", {}, "https://synthetic.invalid/")


def test_same_fd_change_still_fails_even_when_windows_cross_api_projection_omits_ctime(tmp_path, monkeypatch):
    source = tmp_path / "declared-fields.json"
    source.write_bytes(b'{"field":"synthetic"}')
    original = provision.os.fstat
    calls = []

    def changed_fstat(descriptor):
        actual = original(descriptor)
        calls.append(actual)
        if len(calls) == 1:
            return actual
        # Cross-API ctime differences can be normal on Windows; a change between
        # two observations of this *same* FD must never be normalized away.
        fields = {name: getattr(actual, name) for name in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        fields["st_ctime_ns"] += 1
        return SimpleNamespace(**fields)

    monkeypatch.setattr(provision.os, "fstat", changed_fstat)
    with pytest.raises(provision.ProvisioningError):
        provision._read(source)
    assert len(calls) == 2


def test_changed_named_path_during_read_cannot_be_admitted_as_the_original_file(tmp_path, monkeypatch):
    source = tmp_path / "declared-fields.json"
    source.write_bytes(b'{"field":"first"}')
    replacement = tmp_path / "replacement.json"
    replacement.write_bytes(b'{"field":"other"}')
    replacement_stat = replacement.lstat()
    original = Path.lstat
    calls = []

    def replaced_name(path, *args, **kwargs):
        actual = original(path, *args, **kwargs)
        if path == source:
            calls.append(actual)
            if len(calls) == 2:
                return replacement_stat
        return actual

    # Simulate a replaced path without depending on Windows open-file rename
    # sharing privileges. The real descriptor still identifies the first file.
    monkeypatch.setattr(Path, "lstat", replaced_name)
    with pytest.raises(provision.ProvisioningError):
        provision._read(source)
    assert len(calls) == 2 and source.read_bytes() == b'{"field":"first"}'
