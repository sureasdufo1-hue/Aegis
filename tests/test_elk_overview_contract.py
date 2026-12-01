"""Offline overview contracts; no native service, browser, model or network."""
import copy
import hashlib
import json

import pytest

from infrastructure.elk.scripts import provision_kibana_overview as overview

base = overview.base


def draft(origin="NOT_VERIFIED", *, space="soc-lab-live"):
    return overview.build_overview_draft(origin, fields=dict(base.FIELD_TYPES), space_id=space)


def native_existing(value):
    rows = copy.deepcopy(value["existing_objects"])
    view = rows[0]["id"]
    for row in rows:
        if row["type"] != "search":
            continue
        source = json.loads(row["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
        for index, item in enumerate(source["filter"]):
            name = "native-filter-index-" + str(index)
            item["meta"].pop("index")
            item["meta"]["indexRefName"] = name
            row["references"].append({"name": name, "id": view, "type": "index-pattern"})
        row["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"] = json.dumps(source)
    return rows


def test_existing_accepted_draft_bytes_and_eight_objects_are_unchanged():
    original = base.build_draft("NOT_VERIFIED", fields=dict(base.FIELD_TYPES))
    before = base.serialize_draft(original)
    assert hashlib.sha256(before).hexdigest() == "9ebee143b72b8ecef657c189288dd0b500d85e8164eb58486fd7e1f5132c4de3"
    value = draft()
    assert base.serialize_draft(original) == before
    assert value["existing_objects"] == original["objects"][:-1]
    assert len(value["existing_objects"]) == 7 and len(value["objects"]) == 3
    assert {row["id"] for row in value["objects"]}.isdisjoint(row["id"] for row in original["objects"])
    assert value["objects"][-1]["id"] == "soc-wazuh-overview-not-verified-v1"


def test_overview_hierarchy_reuses_last_one_row_and_each_of_the_six_panels_once():
    value = draft()
    dashboard = value["objects"][-1]
    panels = json.loads(dashboard["attributes"]["panelsJSON"])
    refs = {row["name"]: row["id"] for row in dashboard["references"]}
    assert len(panels) == 8
    assert refs[panels[0]["panelRefName"]].endswith("-count")
    assert refs[panels[1]["panelRefName"]].endswith("-last")
    assert refs[panels[2]["panelRefName"]].endswith("-guide")
    assert refs[panels[3]["panelRefName"]].endswith("-timeline")
    old_panels = {row["id"] for row in value["existing_objects"][1:]}
    assert set(refs.values()) & old_panels == old_panels
    last = next(row for row in value["existing_objects"] if row["id"].endswith("-last"))
    assert last["attributes"]["sampleSize"] == last["attributes"]["rowsPerPage"] == 1
    for index, first in enumerate(panels):
        a = first["gridData"]
        assert a["x"] >= 0 and a["x"] + a["w"] <= 48
        for second in panels[index + 1:]:
            b = second["gridData"]
            assert a["x"] + a["w"] <= b["x"] or b["x"] + b["w"] <= a["x"] or a["y"] + a["h"] <= b["y"] or b["y"] + b["h"] <= a["y"]


def test_operations_addresses_share_filters_and_preserve_v1_objects():
    before = base.serialize_draft(draft())
    value = overview.build_operations_draft("NOT_VERIFIED", fields=dict(overview.OPERATIONS_FIELDS), space_id="soc-lab-live")
    assert base.serialize_draft(draft()) == before
    assert value["existing_objects"] == draft()["existing_objects"]
    assert value["view_kind"] == overview.OPERATIONS_KIND and len(value["objects"]) == 6
    for side in ("source", "destination"):
        obj = next(row for row in value["objects"] if row["id"].endswith("-" + side))
        state = obj["attributes"]["state"]
        column = state["datasourceStates"]["formBased"]["layers"]["layer1"]["columns"]["bucket"]
        assert column["sourceField"] == side + ".ip" and column["params"]["missingBucket"] is True
        assert state["filters"] == value["existing_objects"][1]["attributes"]["state"]["filters"]
    recent = next(row for row in value["objects"] if row["type"] == "search")
    assert recent["attributes"]["columns"][-2:] == ["source.ip", "destination.ip"]
    assert len(json.loads(value["objects"][-1]["attributes"]["panelsJSON"])) == 10
    guide = json.loads(value["objects"][1]["attributes"]["visState"])["params"]["markdown"]
    assert "공격자·국가·침해 판정이 아닙니다" in guide
    assert "현재 필터를 자동 전달하지 않습니다" in guide
    assert overview.validate_operations_draft(value) is value


def test_operations_missing_address_fields_stay_unknown_and_raw_columns_are_rejected():
    value = overview.build_operations_draft("NOT_VERIFIED", fields=dict(base.FIELD_TYPES), space_id="soc-lab-live")
    for side in ("source", "destination"):
        obj = next(row for row in value["objects"] if row["id"].endswith("-" + side))
        assert obj["type"] == "visualization" and "미확인" in obj["attributes"]["title"]
    recent = next(row for row in value["objects"] if row["type"] == "search")
    assert "source.ip" not in recent["attributes"]["columns"]
    recent["attributes"]["columns"].append("event.original")
    with pytest.raises(base.ProvisioningError):
        overview.validate_operations_draft(value)


@pytest.mark.parametrize("origin", base.ORIGINS)
def test_count_is_native_document_count_with_fixed_source_and_exact_provenance(origin):
    value = draft(origin)
    count = value["objects"][0]
    assert count["attributes"]["visualizationType"] == "lnsMetric"
    state = count["attributes"]["state"]
    assert state["visualization"] == {"layerId": "layer1", "layerType": "data", "metricAccessor": "count"}
    column = state["datasourceStates"]["formBased"]["layers"]["layer1"]["columns"]["count"]
    assert column["operationType"] == "count" and column["sourceField"] == "___records___"
    assert state["filters"][1]["query"] == {"match_phrase": {"aegis.provenance": origin}}
    assert count["migrationVersion"] == {"lens": "8.6.0"}
    assert "unique_count" not in json.dumps(value)


def test_unknown_collection_and_verdicts_and_visible_manual_navigation_are_explicit():
    value = draft()
    guide = value["objects"][1]
    markdown = json.loads(guide["attributes"]["visState"])["params"]["markdown"]
    assert "수집기 상태: 미확인" in markdown and "고유 탐지·조사 대기: 미확인" in markdown
    assert overview.CONSOLE_URL in markdown
    assert "/s/soc-lab-live/app/discover#/view/soc-wazuh-received-not-verified-recent" in markdown
    assert "자동 전달하지 않습니다" in markdown
    assert "선택 조회 → 문서 ID·원천 hash 대조 → 사용자 명시 접수" in markdown
    assert value["source_records_modified"] == 0 and value["native_data_validation"] == "NOT_VERIFIED"


def test_missing_receiver_fields_keep_count_unknown_and_cannot_apply():
    value = overview.build_overview_draft("NOT_VERIFIED", space_id="soc-lab-live")
    assert not value["query_ready"] and value["objects"][0]["type"] == "visualization"
    importer = overview.OverviewImporter.__new__(overview.OverviewImporter)
    importer._request = lambda *_args: pytest.fail("UNKNOWN_FIELDS_MUST_NOT_CONNECT")
    with pytest.raises(base.ProvisioningError):
        importer.apply(value, expected_sha256=hashlib.sha256(base.serialize_draft(value)).hexdigest())


@pytest.mark.parametrize("space", [None, "default", "../soc", "two spaces", "x" * 65])
def test_explicit_dedicated_space_is_required(space):
    with pytest.raises(base.ProvisioningError):
        draft(space=space)


@pytest.mark.parametrize("change", ["existing-filter", "raw-column", "new-id", "external-url", "extra", "schema-bool"])
def test_overview_and_base_contracts_do_not_become_mutually_permissive(change):
    value = draft()
    if change == "existing-filter":
        value["existing_objects"][1]["attributes"]["state"]["filters"] = []
    elif change == "raw-column":
        next(row for row in value["existing_objects"] if row["type"] == "search")["attributes"]["columns"].append("event.original")
    elif change == "new-id":
        value["objects"][0]["id"] = "arbitrary"
    elif change == "external-url":
        value["objects"][1]["attributes"]["visState"] = "https://synthetic.invalid/"
    elif change == "schema-bool":
        value["schema_version"] = True
    else:
        value["untrusted_endpoint"] = "https://synthetic.invalid/"
    with pytest.raises(base.ProvisioningError):
        overview.validate_overview_draft(value)
    with pytest.raises(base.ProvisioningError):
        base.validate_draft(draft())
    with pytest.raises(base.ProvisioningError):
        overview.validate_overview_draft(base.build_draft("NOT_VERIFIED", fields=dict(base.FIELD_TYPES)))


def importer_fixture(value, *, dependency_change=None):
    importer = overview.OverviewImporter.__new__(overview.OverviewImporter)
    importer._space_id = value["space_id"]
    importer._base = "https://localhost:5602/s/" + value["space_id"]
    importer._key = "SYNTHETIC_NOT_DEPLOYABLE"
    calls = []
    rows = native_existing(value)
    if dependency_change == "filter":
        rows[1]["attributes"]["state"]["filters"] = []
    elif dependency_change == "reference":
        rows[1]["references"][0]["id"] = "other-view"
    elif dependency_change == "missing":
        rows.pop()
    elif dependency_change == "raw-column":
        next(row for row in rows if row["type"] == "search")["attributes"]["columns"].append("event.original")

    class Response:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def read(self, size):
            assert size == base.MAX_BYTES + 1
            return json.dumps({"saved_objects": rows}).encode()

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == importer._base + "/api/saved_objects/_bulk_get"
            assert request.get_method() == "POST" and timeout == 15
            assert json.loads(request.data) == [{"type": r["type"], "id": r["id"]} for r in value["existing_objects"]]
            calls.append("DEPENDENCY_READ")
            return Response()

    importer._opener = Opener()

    def request(path, body=None, _content_type=None):
        if path == "/api/status":
            calls.append("STATUS")
            return {"version": {"number": "8.19.20"}}
        assert path == "/api/saved_objects/_import?overwrite=false"
        calls.append("IMPORT_NEW_THREE" if len(value["objects"]) == 3 else "IMPORT_NEW_SIX")
        payload = body.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
        submitted = [json.loads(line) for line in payload.splitlines()]
        assert submitted == value["objects"]
        return {"success": True, "successCount": len(submitted),
                "successResults": [{"type": r["type"], "id": r["id"]} for r in value["objects"]]}

    importer._request = request
    return importer, calls


def test_import_reuses_guards_checks_existing_native_references_and_sends_only_three_new_objects():
    value = draft()
    importer, calls = importer_fixture(value)
    result = importer.apply(value, expected_sha256=hashlib.sha256(base.serialize_draft(value)).hexdigest())
    assert calls == ["STATUS", "DEPENDENCY_READ", "IMPORT_NEW_THREE"]
    assert result == {"scope": base.SCOPE, "status": "OVERVIEW_OBJECTS_IMPORTED_ONLY", "objects": 3,
                      "reused_objects": 7, "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}
    assert issubclass(overview.OverviewImporter, base.KibanaImporter)


def test_operations_import_is_create_only_and_does_not_send_reused_objects():
    value = overview.build_operations_draft("NOT_VERIFIED", fields=dict(overview.OPERATIONS_FIELDS), space_id="soc-lab-live")
    importer, calls = importer_fixture(value)
    result = importer.apply(value, expected_sha256=hashlib.sha256(base.serialize_draft(value)).hexdigest())
    assert calls == ["STATUS", "DEPENDENCY_READ", "IMPORT_NEW_SIX"]
    assert result["objects"] == 6 and result["source_records_modified"] == 0
    assert result["native_data_validation"] == "NOT_VERIFIED"


@pytest.mark.parametrize("change", ["filter", "reference", "missing", "raw-column"])
def test_changed_existing_object_prevents_import_instead_of_overwriting_it(change):
    value = draft()
    importer, calls = importer_fixture(value, dependency_change=change)
    with pytest.raises(base.ProvisioningError):
        importer.apply(value, expected_sha256=hashlib.sha256(base.serialize_draft(value)).hexdigest())
    assert calls == ["STATUS", "DEPENDENCY_READ"]


def test_reviewed_hash_and_space_are_rechecked_before_any_transport():
    value = draft()
    importer, calls = importer_fixture(value)
    with pytest.raises(base.ProvisioningError):
        importer.apply(value, expected_sha256="0" * 64)
    importer._space_id = "other-space"
    with pytest.raises(base.ProvisioningError):
        importer.apply(value, expected_sha256=hashlib.sha256(base.serialize_draft(value)).hexdigest())
    assert calls == []


def test_offline_cli_creates_separate_overview_and_never_instantiates_a_transport(tmp_path, monkeypatch, capsys):
    def forbidden(*_args, **_kwargs):
        pytest.fail("OFFLINE_OVERVIEW_MUST_NOT_CONNECT")
    monkeypatch.setattr(overview.OverviewImporter, "__init__", forbidden)
    fields = tmp_path / "fields.json"
    fields.write_text(json.dumps(base.FIELD_TYPES), encoding="utf-8")
    output = tmp_path / "overview.json"
    args = ["draft", "--provenance", "NOT_VERIFIED", "--space-id", "soc-lab-live",
            "--fields", str(fields), "--output", str(output)]
    assert overview.main(args) == 0
    before = output.read_bytes()
    assert json.loads(capsys.readouterr().out)["sha256"] == hashlib.sha256(before).hexdigest()
    assert overview.main(args) == 1 and output.read_bytes() == before
