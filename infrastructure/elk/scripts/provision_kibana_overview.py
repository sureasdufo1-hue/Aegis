#!/usr/bin/env python3
"""Separate SOC overview draft; never replaces the accepted six-panel objects.

The metric shape follows pinned Kibana 8.19.20 MetricVisualizationState and
LENS_METRIC_ID, not the incompatible legacy metric accessor format:
https://github.com/elastic/kibana/blob/v8.19.20/x-pack/platform/plugins/shared/lens/public/visualizations/metric/types.ts
https://github.com/elastic/kibana/blob/v8.19.20/x-pack/platform/plugins/shared/lens/public/visualizations/metric/constants.ts
Source generation/import does not validate native rendering or data values.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from infrastructure.elk.scripts import provision_kibana_dashboard as base

KIND = "SOC_OVERVIEW_V1"
OPERATIONS_KIND = "SOC_OPERATIONS_V2"
OPERATIONS_FIELDS = {**base.FIELD_TYPES, "source.ip": "ip", "destination.ip": "ip"}
CONSOLE_URL = "http://127.0.0.1:8878/#collection"


def _need(value):
    if not value:
        raise base.ProvisioningError()


def _decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def _count(identity, view, origin, ready, unknown):
    if not ready:
        result = copy.deepcopy(unknown)
        result["id"] = identity
        result["attributes"]["title"] = "선택 기간 수신문서 수 · 미확인"
        state = _decode(result["attributes"]["visState"])
        state["title"] = result["attributes"]["title"]
        result["attributes"]["visState"] = base._json(state)
        return result
    column = {"label": "선택 기간 수신문서 수", "dataType": "number", "operationType": "count",
              "scale": "ratio", "sourceField": "___records___", "isBucketed": False}
    return {"type": "lens", "id": identity, "migrationVersion": {"lens": "8.6.0"},
            "attributes": {"title": "선택 기간 수신문서 수",
                "description": "같은 출처·기간에 조회된 문서 수입니다. 고유 탐지·사건·침해 건수나 수집기 건강을 뜻하지 않습니다.",
                "visualizationType": "lnsMetric", "state": {
                    "query": {"language": "kuery", "query": ""}, "filters": base._filters(origin, view),
                    "datasourceStates": {"formBased": {"layers": {"layer1": {
                        "columns": {"count": column}, "columnOrder": ["count"], "incompleteColumns": {}}}}},
                    "visualization": {"layerId": "layer1", "layerType": "data", "metricAccessor": "count"}}},
            "references": base._reference(view)}


def build_overview_draft(provenance, *, fields=None, space_id):
    _need(type(space_id) is str and space_id != "default" and
          re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", space_id))
    original = base.build_draft(provenance, fields=fields)
    view = original["objects"][0]["id"]
    received = original["objects"][-1]["id"]
    prefix = "soc-wazuh-overview-" + provenance.lower().replace("_", "-") + "-v1"
    count = _count(prefix + "-count", view, provenance, original["query_ready"], original["objects"][1])
    discover = "/s/" + space_id + "/app/discover#/view/" + received + "-recent?_g=(time:(from:now-15m,to:now))"
    guidance = (
        "### 수집·판정 상태\n"
        "- **수집기 상태: 미확인.** 마지막 수신문서는 heartbeat나 현재 가동 증명이 아닙니다.\n"
        "- **고유 탐지·조사 대기: 미확인.** 수신문서 수로 사건·침해·조치 승인을 대신하지 않습니다.\n"
        "- 원문·payload 없이 선택 Wazuh metadata만 표시합니다. 현재 출처: **" + provenance + "**.\n\n"
        "### 조회에서 조사로\n"
        "[기본 15분 Discover 열기](" + discover + ") · "
        "[기존 관제 수집 화면 열기](" + CONSOLE_URL + ")\n\n"
        "고정 Discover 링크는 기본 15분이며 변경한 기간·추가 필터를 자동 전달하지 않습니다. "
        "패널 메뉴의 Discover 기능을 사용하거나 같은 기간·출처를 직접 선택하세요. "
        "기존 수집 화면에서 **선택 조회 → 문서 ID·원천 hash 대조 → 사용자 명시 접수**로 이어갑니다. "
        "같은 IP만으로 사건을 합치지 않으며 자동 접수·AI 생성·판정·조치 승인은 하지 않습니다. "
        "수신 시각(event.ingested)과 Manager 기록 시각(@timestamp)은 별개입니다."
    )
    guide = {"type": "visualization", "id": prefix + "-guide", "attributes": {
        "title": "수집 상태·Discover·조사 이동", "visState": base._json({"title": "수집 상태·조사 이동",
            "type": "markdown", "params": {"markdown": guidance, "fontSize": 14,
                "openLinksInNewTab": True}, "aggs": []}), "uiStateJSON": "{}",
        "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"}}, "references": []}
    reused = copy.deepcopy(original["objects"][:-1])
    by_suffix = {row["id"].removeprefix(received + "-"): row for row in reused[1:]}
    layout = [(count, 0, 0, 12, 9), (by_suffix["last"], 12, 0, 36, 9),
              (guide, 0, 9, 48, 10), (by_suffix["timeline"], 0, 19, 48, 14),
              (by_suffix["sources"], 0, 33, 24, 13), (by_suffix["levels"], 24, 33, 24, 13),
              (by_suffix["rules"], 0, 46, 48, 12), (by_suffix["recent"], 0, 58, 48, 20)]
    panels, references = [], []
    for index, (obj, x, y, w, h) in enumerate(layout):
        name = "overview-panel-" + str(index)
        panels.append({"version": base.VERSION, "type": obj["type"], "panelIndex": name,
                       "panelRefName": name, "embeddableConfig": {},
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": name}})
        references.append({"name": name, "type": obj["type"], "id": obj["id"]})
    dashboard = {"type": "dashboard", "id": prefix, "attributes": {
        "title": "SOC 수신 상황 한눈에 · " + provenance,
        "description": "선택 Wazuh metadata의 수신문서 수·마지막 수신·추이·분포·최근 문서입니다. 수집기 건강·고유 탐지·조사 대기는 미확인입니다. 기존 조사/AI 검토/보고서 흐름을 별도로 재사용합니다.",
        "panelsJSON": base._json(panels), "optionsJSON": base._json({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-15m", "timeTo": "now",
        "refreshInterval": {"pause": True, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": base._json({"query": {"language": "kuery", "query": ""},
            "filter": base._filters(provenance, view)})}}, "references": references}
    return {"schema_version": 1, "scope": base.SCOPE, "view_kind": KIND, "space_id": space_id,
            "kibana_version": base.VERSION, "stream": base.STREAM, "source_id": base.SOURCE_ID,
            "provenance": provenance, "time_field": base.TIME_FIELD, "fields": original["fields"],
            "field_basis": original["field_basis"], "query_ready": original["query_ready"],
            "objects": [count, guide, dashboard], "existing_objects": reused,
            "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}


def validate_overview_draft(value):
    _need(type(value) is dict and base._json(value) == base._json(build_overview_draft(
        value.get("provenance"), fields=value.get("fields"), space_id=value.get("space_id"))))
    return value


def build_operations_draft(provenance, *, fields=None, space_id):
    """Add observed-address views without changing the accepted V1 objects.

    Addresses are source observations, never identities, attackers or geolocation.
    Field declarations still require a separate native field-capability check.
    """
    fields = {} if fields is None else fields
    _need(type(fields) is dict and len(fields) <= len(OPERATIONS_FIELDS) and
          all(type(key) is str and key in OPERATIONS_FIELDS and type(value) is str
              for key, value in fields.items()))
    original = build_overview_draft(provenance, fields={
        key: value for key, value in fields.items() if key in base.FIELD_TYPES}, space_id=space_id)
    reused = copy.deepcopy(original["existing_objects"])
    view = reused[0]["id"]
    old_prefix = "soc-wazuh-received-" + provenance.lower().replace("_", "-")
    prefix = "soc-wazuh-operations-" + provenance.lower().replace("_", "-") + "-v2"
    by_suffix = {row["id"].removeprefix(old_prefix + "-"): row for row in reused[1:]}
    count, guide = copy.deepcopy(original["objects"][:2])
    count["id"], guide["id"] = prefix + "-count", prefix + "-guide"
    guidance = (
        "### 조회 범위와 조사\n"
        "공통 기간·KQL·필터는 모든 데이터 패널에 적용됩니다. Agent는 원천 Agent ID이며 "
        "현재 자산 신원을 증명하지 않습니다. 주소는 관측값이며 공격자·국가·침해 판정이 아닙니다.\n\n"
        "주소를 제공하지 않은 문서는 Missing으로 구분합니다. 주소 패널의 수신 문서 수를 "
        "고유 주소·고유 탐지·사건 수로 해석하지 마세요. 마지막 문서는 현재 수집 건강 증명이 아닙니다.\n\n"
        "**고유 탐지·조사 대기·현재 수집 건강: 미확인.** "
        "[수집기·조사 화면](" + CONSOLE_URL + ")에서 같은 기간·출처·Agent ID·규칙 ID를 선택해 "
        "명시 조회한 뒤 문서 ID·원천 hash로 접수합니다. 이 고정 링크는 현재 필터를 자동 전달하지 않습니다. "
        "데이터 패널의 Discover 기능으로 선택 기간·필터의 상세 자료를 확인할 수 있습니다. "
        "AI 검토·침해 판정·조치 승인은 각각 별도입니다."
    )
    state = _decode(guide["attributes"]["visState"])
    state["params"]["markdown"] = guidance
    guide["attributes"]["visState"] = base._json(state)
    address_panels = []
    for side, label in (("source", "관측 출발 주소별 수신 문서"), ("destination", "관측 목적 주소별 수신 문서")):
        field, identity = side + ".ip", prefix + "-" + side
        obj = (base._lens(identity, label, field, view, provenance)
               if original["query_ready"] and fields.get(field) == "ip"
               else base._unavailable(identity, label + " · 미확인"))
        address_panels.append(obj)
    recent = copy.deepcopy(by_suffix["recent"])
    recent["id"] = prefix + "-recent"
    if recent["type"] == "search":
        recent["attributes"]["title"] = "최근 수신 · 관측 주소 · 최대100행"
        recent["attributes"]["columns"] += [
            field for field in ("source.ip", "destination.ip") if fields.get(field) == "ip"]
    layout = [(count, 0, 0, 12, 9), (by_suffix["last"], 12, 0, 36, 9),
              (by_suffix["timeline"], 0, 9, 48, 14),
              (by_suffix["sources"], 0, 23, 24, 13), (by_suffix["levels"], 24, 23, 24, 13),
              (by_suffix["rules"], 0, 36, 24, 13), (address_panels[0], 24, 36, 24, 13),
              (address_panels[1], 0, 49, 24, 13), (guide, 24, 49, 24, 13),
              (recent, 0, 62, 48, 22)]
    dashboard = copy.deepcopy(original["objects"][-1])
    dashboard["id"] = prefix
    dashboard["attributes"]["title"] = "SOC 관제 상황 · 수신·규칙·관측 주소 · " + provenance
    dashboard["attributes"]["description"] = (
        "동일 기간·출처·필터의 Wazuh 수신 metadata입니다. Agent·관측 주소를 자산 신원이나 침해로 "
        "승격하지 않습니다. 고유 탐지·조사 대기·현재 수집 건강은 미확인이며 별도 조사 화면과 연결합니다.")
    panels, references = [], []
    for index, (obj, x, y, w, h) in enumerate(layout):
        name = "operations-panel-" + str(index)
        panels.append({"version": base.VERSION, "type": obj["type"], "panelIndex": name,
                       "panelRefName": name, "embeddableConfig": {},
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": name}})
        references.append({"name": name, "type": obj["type"], "id": obj["id"]})
    dashboard["attributes"]["panelsJSON"] = base._json(panels)
    dashboard["references"] = references
    return {**original, "view_kind": OPERATIONS_KIND, "fields": dict(fields),
            "objects": [count, guide, *address_panels, recent, dashboard], "existing_objects": reused}


def validate_operations_draft(value):
    _need(type(value) is dict and base._json(value) == base._json(build_operations_draft(
        value.get("provenance"), fields=value.get("fields"), space_id=value.get("space_id"))))
    return value


def _normalized_attributes(obj, view):
    refs = obj.get("references")
    _need(type(refs) is list and len(refs) <= 16)
    mapped = {}
    for ref in refs:
        _need(type(ref) is dict and set(ref) == {"name", "id", "type"} and
              type(ref["name"]) is str and ref["name"] not in mapped and
              ref["type"] == "index-pattern" and ref["id"] == view)
        mapped[ref["name"]] = view

    def normalize(value):
        if type(value) is list:
            return [normalize(row) for row in value]
        if type(value) is not dict:
            return value
        result = {key: normalize(_decode(part) if key == "searchSourceJSON" and type(part) is str else part)
                  for key, part in value.items()}
        if "indexRefName" in result:
            name = result.pop("indexRefName")
            _need(type(name) is str and name in mapped and "index" not in result)
            result["index"] = mapped[name]
        return result

    _need(type(obj.get("attributes")) is dict)
    return normalize(obj["attributes"])


class OverviewImporter(base.KibanaImporter):
    """Same TLS/key/space controls plus exact seven-object dependency readback."""
    def __init__(self, config):
        super().__init__(config)
        self._space_id = config["space_id"]

    def _existing(self, expected):
        # This is a fixed read-only saved-object endpoint, not an arbitrary
        # transport expansion. IDs/types come only from a validated builder.
        query = [{"id": row["id"], "type": row["type"]} for row in expected]
        request = urllib.request.Request(self._base + "/api/saved_objects/_bulk_get",
            data=base._json(query).encode(), method="POST", headers={
                "Authorization": "ApiKey " + self._key, "Content-Type": "application/json",
                "kbn-xsrf": "soc-reviewed-overview"})
        with self._opener.open(request, timeout=15) as response:
            raw = response.read(base.MAX_BYTES + 1)
            _need(response.status == 200 and len(raw) <= base.MAX_BYTES)
        rows = _decode(raw).get("saved_objects")
        _need(type(rows) is list and len(rows) == len(expected))
        actual = {(row.get("type"), row.get("id")): row for row in rows if type(row) is dict}
        _need(len(actual) == len(expected))
        view = expected[0]["id"]
        for obj in expected:
            row = actual.get((obj["type"], obj["id"]))
            _need(type(row) is dict and not row.get("error") and
                  base._json(_normalized_attributes(row, view)) == base._json(_normalized_attributes(obj, view)))

    def apply(self, draft, *, expected_sha256):
        if draft.get("view_kind") == OPERATIONS_KIND:
            validate_operations_draft(draft)
        else:
            validate_overview_draft(draft)
        _need(draft["query_ready"] and draft["space_id"] == self._space_id and
              type(expected_sha256) is str and re.fullmatch(r"[a-f0-9]{64}", expected_sha256) and
              hashlib.sha256(base.serialize_draft(draft)).hexdigest() == expected_sha256)
        status = self._request("/api/status")
        _need(type(status) is dict and status.get("version", {}).get("number") == base.VERSION)
        self._existing(draft["existing_objects"])
        boundary = "soc_overview_draft_" + expected_sha256[:24]
        lines = ("\n".join(base._json(row) for row in draft["objects"]) + "\n").encode()
        body = ("--" + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="soc-overview.ndjson"\r\nContent-Type: application/ndjson\r\n\r\n').encode() + lines + ("\r\n--" + boundary + "--\r\n").encode()
        result = self._request("/api/saved_objects/_import?overwrite=false", body, "multipart/form-data; boundary=" + boundary)
        _need(type(result) is dict and result.get("success") is True and not result.get("errors") and
              type(result.get("successCount")) is int and result["successCount"] == len(draft["objects"]))
        rows = result.get("successResults")
        _need(type(rows) is list and len(rows) == len(draft["objects"]) and
              all(type(row) is dict and type(row.get("id")) is str and type(row.get("type")) is str and
                  row.get("destinationId", row["id"]) == row["id"] for row in rows) and
              {(row["type"], row["id"]) for row in rows} == {(row["type"], row["id"]) for row in draft["objects"]})
        return {"scope": base.SCOPE, "status": "OVERVIEW_OBJECTS_IMPORTED_ONLY", "objects": len(draft["objects"]),
                "reused_objects": 7, "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    draft = sub.add_parser("draft")
    draft.add_argument("--provenance", choices=base.ORIGINS, required=True)
    draft.add_argument("--space-id", required=True)
    draft.add_argument("--view-kind", choices=(KIND, OPERATIONS_KIND), default=KIND)
    draft.add_argument("--fields", type=Path)
    draft.add_argument("--output", type=Path, required=True)
    apply = sub.add_parser("apply")
    apply.add_argument("--draft", type=Path, required=True)
    apply.add_argument("--expected-sha256", required=True)
    apply.add_argument("--config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "draft":
            fields = None if args.fields is None else _decode(base._read(args.fields))
            builder = build_operations_draft if args.view_kind == OPERATIONS_KIND else build_overview_draft
            value = builder(args.provenance, fields=fields, space_id=args.space_id)
            raw = base.serialize_draft(value)
            with args.output.open("xb") as out:
                out.write(raw)
            print(base._json({"scope": base.SCOPE, "status": "OVERVIEW_DRAFT_ONLY",
                              "sha256": hashlib.sha256(raw).hexdigest(), "native_data_validation": "NOT_VERIFIED"}))
        else:
            raw = base._read(args.draft)
            value = _decode(raw)
            validator = validate_operations_draft if value.get("view_kind") == OPERATIONS_KIND else validate_overview_draft
            value = validator(value)
            _need(raw == base.serialize_draft(value))
            result = OverviewImporter(_decode(base._read(args.config))).apply(value, expected_sha256=args.expected_sha256)
            print(base._json(result))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        # Partial creation may have occurred. No automatic retry/delete or raw
        # error response/credential reflection is supported.
        print("KIBANA_PROVISIONING_UNAVAILABLE", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
