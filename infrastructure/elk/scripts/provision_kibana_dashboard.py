#!/usr/bin/env python3
"""Offline Kibana 8.19.20 drafts and explicit create-only saved-object import.

No Elasticsearch request, enrichment, raw-record update, default credential or
global setting is supported. Declared fields are not native field-capability
proof. Import success is object creation only, never SOC/data/Release PASS.
The native panel-menu Discover action must be checked after deployment.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import stat
import sys
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard.case_ai_review import _plain, _same_named_fd

VERSION = "8.19.20"
SCOPE = "RECEIVED_WAZUH_ALERT_METADATA"
STREAM = "logs-wazuh.alert-default"
SOURCE_ID = "wazuh-manager-alerts"
TIME_FIELD = "event.ingested"
ORIGINS = ("LIVE_MEASURED", "HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED")
MAX_BYTES = 1024 * 1024
FIELD_TYPES = {
    TIME_FIELD: "date", "@timestamp": "date", "aegis.source_id": "keyword",
    "aegis.provenance": "keyword", "aegis.source_record_sha256": "keyword",
    "event.id": "keyword", "wazuh.agent.id": "keyword", "wazuh.agent.name": "keyword",
    "wazuh.manager.name": "keyword", "wazuh.rule.level": "integer", "rule.id": "keyword",
}
CANARY_FIELD_TYPES = {
    **{"aegis.gateway." + key: "keyword" for key in ("event_type", "request_id", "record_id",
        "audit_record_sha256", "canary_sha256", "match_variant", "input_provenance", "decision", "reason_code")},
    "aegis.gateway.model_executed": "boolean",
}
REQUIRED_FIELDS = {TIME_FIELD, "aegis.source_id", "aegis.provenance"}
PROFILE = "CLIENT_CREATE_ONLY_IMPORT"


class ProvisioningError(ValueError):
    def __init__(self):
        super().__init__("KIBANA_PROVISIONING_UNAVAILABLE")


def _need(value):
    if not value:
        raise ProvisioningError()


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def serialize_draft(draft):
    return (json.dumps(draft, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def _filters(origin, view):
    return [{"meta": {"index": view, "key": field, "type": "phrase", "negate": False,
                      "disabled": False, "params": {"query": value}},
             "query": {"match_phrase": {field: value}}}
            for field, value in (("aegis.source_id", SOURCE_ID), ("aegis.provenance", origin))]


def _reference(view):
    return [{"name": "indexpattern-datasource-layer-layer1", "type": "index-pattern", "id": view}]


def _lens(identity, title, field, view, origin, *, timeline=False):
    count = {"label": "수신 문서 수", "dataType": "number", "operationType": "count",
             "scale": "ratio", "sourceField": "___records___", "isBucketed": False}
    bucket = {"label": title, "sourceField": field, "isBucketed": True}
    if timeline:
        bucket.update(dataType="date", operationType="date_histogram", scale="interval", params={"interval": "auto"})
    else:
        bucket.update(dataType="number" if field == "wazuh.rule.level" else "string",
                      operationType="terms", scale="ordinal", params={"size": 10,
                      "orderBy": {"type": "column", "columnId": "count"}, "orderDirection": "desc",
                      "otherBucket": True, "missingBucket": True})
    state = {"query": {"language": "kuery", "query": ""}, "filters": _filters(origin, view),
             "datasourceStates": {"formBased": {"layers": {"layer1": {
                 "columns": {"bucket": bucket, "count": count}, "columnOrder": ["bucket", "count"],
                 "incompleteColumns": {}}}}},
             "visualization": {"preferredSeriesType": "bar_stacked" if timeline else "bar_horizontal",
                 "layers": [{"layerId": "layer1", "layerType": "data",
                     "seriesType": "bar_stacked" if timeline else "bar_horizontal",
                     "xAccessor": "bucket", "accessors": ["count"], "position": "top"}],
                 "legend": {"isVisible": False}, "valueLabels": "hide", "fittingFunction": "None"}}
    # Native 8.19.20 commonMigrateIndexPatternDatasource introduces formBased
    # at 8.6.0. Declare that input format, not a fictitious completed 8.19
    # migration: without it import treats this as pre-7.x indexpattern data.
    return {"type": "lens", "id": identity, "migrationVersion": {"lens": "8.6.0"}, "attributes": {"title": title,
            "description": "기간·추가 필터는 대시보드와 공유합니다. 미제공 값은 Missing, 상위10개 외는 Other입니다. 문서 수는 고유 탐지/사건 수가 아닙니다.",
            "visualizationType": "lnsXY", "state": state}, "references": _reference(view)}


def _search(identity, title, view, origin, fields, limit):
    columns = [field for field in (TIME_FIELD, "@timestamp", "aegis.provenance", "wazuh.manager.name",
               "wazuh.agent.id", "wazuh.agent.name", "rule.id", "wazuh.rule.level", "event.id",
               "aegis.source_record_sha256", "aegis.gateway.event_type", "aegis.gateway.request_id",
               "aegis.gateway.canary_sha256", "aegis.gateway.model_executed") if field in fields]
    return {"type": "search", "id": identity, "attributes": {"title": title,
            "description": "수신 시각 기준입니다. @timestamp는 Manager 경보 기록 시각이며 네트워크 발생시각이 아닙니다. native Discover에서 문서 ID/hash를 확인합니다. 원문/본문은 제공하지 않습니다.",
            "columns": columns, "sort": [[TIME_FIELD, "desc"]], "rowsPerPage": limit, "sampleSize": limit,
            "kibanaSavedObjectMeta": {"searchSourceJSON": _json({"query": {"language": "kuery", "query": ""},
                "filter": _filters(origin, view), "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": view}]}


def _unavailable(identity, title):
    return {"type": "visualization", "id": identity, "attributes": {"title": title,
            "visState": _json({"title": title, "type": "markdown", "params": {
                "markdown": "**미확인**\n\n필요한 원천 필드를 확인하지 못했습니다. 0건·안전·가동 상태로 표시하지 않습니다.",
                "fontSize": 14, "openLinksInNewTab": False}, "aggs": []}),
            "uiStateJSON": "{}", "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"}}, "references": []}


def build_draft(provenance, *, fields=None):
    """Build six panels; unknown required fields disable every query and apply.

    Supplied field declarations do not attest native mapping or runtime health.
    No fields are silently inferred from examples or Elasticsearch defaults.
    """
    _need(type(provenance) is str and provenance in ORIGINS)
    fields = {} if fields is None else fields
    allowed_types = FIELD_TYPES | CANARY_FIELD_TYPES
    _need(type(fields) is dict and len(fields) <= len(allowed_types) and
          all(type(key) is str and key in allowed_types and type(value) is str and
              value in {"date", "keyword", "long", "text", "integer", "ip", "boolean", "float"}
              for key, value in fields.items()))
    known = {key for key, value in fields.items() if value == allowed_types[key]}
    query_ready = REQUIRED_FIELDS <= known
    prefix = "soc-wazuh-received-" + provenance.lower().replace("_", "-")
    view = prefix + "-view"
    objects = [{"type": "index-pattern", "id": view, "attributes": {"title": STREAM,
                "name": "Wazuh 선택 수신 metadata · " + provenance, "timeFieldName": TIME_FIELD}, "references": []}]
    definitions = [("timeline", "수신 문서 추이", TIME_FIELD),
                   ("sources", "Agent별 수신 문서 분포", "wazuh.agent.id"),
                   ("levels", "원 Wazuh level 분포", "wazuh.rule.level"),
                   ("rules", "규칙 ID별 수신 문서 상위10", "rule.id"),
                   ("recent", "최근 수신 문서 · 최대100행", TIME_FIELD),
                   ("last", "선택 기간의 마지막 수신 · 1행", TIME_FIELD)]
    panels, references, contracts = [], [], []
    for index, (suffix, title, field) in enumerate(definitions):
        identity = prefix + "-" + suffix
        available = query_ready and field in known
        if not available:
            obj = _unavailable(identity, title)
        elif suffix in {"recent", "last"}:
            obj = _search(identity, title, view, provenance, known, 100 if suffix == "recent" else 1)
        else:
            obj = _lens(identity, title, field, view, provenance, timeline=suffix == "timeline")
        objects.append(obj)
        panel = "panel-" + suffix
        panels.append({"version": VERSION, "type": obj["type"], "panelIndex": panel,
            "panelRefName": panel, "embeddableConfig": {},
            "gridData": {"x": 0 if index % 2 == 0 else 24, "y": index // 2 * 14, "w": 24, "h": 14, "i": panel}})
        references.append({"name": panel, "type": obj["type"], "id": identity})
        contracts.append({"id": identity, "field": field, "status": "DECLARED_FIELD" if available else "FIELD_UNAVAILABLE"})
    objects.append({"type": "dashboard", "id": prefix, "attributes": {
        "title": "Wazuh 수신 로그 관제 · " + provenance,
        "description": "수신 metadata 문서만 표시합니다. 기간은 event.ingested 기준, Manager 경보 기록 시각은 @timestamp입니다. 표시 시간대는 Kibana 설정을 따릅니다. 고유 탐지·조사 대기·활성 센서·침해·조치 KPI가 아닙니다. 동일 탐지의 원천/복제 문서를 합산해 사건 수로 해석하지 않습니다. 다른 provenance와 섞지 않습니다. Discover 패널 메뉴의 필터/기간 전달은 native 확인이 필요합니다.",
        "panelsJSON": _json(panels), "optionsJSON": _json({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-15m", "timeTo": "now",
        "refreshInterval": {"pause": True, "value": 60000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": _json({"query": {"language": "kuery", "query": ""},
            "filter": _filters(provenance, view)})}}, "references": references})
    return {"schema_version": 1, "scope": SCOPE, "kibana_version": VERSION, "stream": STREAM,
            "source_id": SOURCE_ID, "provenance": provenance, "time_field": TIME_FIELD,
            "fields": dict(fields), "field_basis": "EXPLICIT_DECLARATION_NOT_NATIVE_VERIFICATION",
            "query_ready": query_ready, "panels": contracts, "objects": objects,
            "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}


def validate_draft(value):
    _need(type(value) is dict and _json(value) == _json(build_draft(value.get("provenance"), fields=value.get("fields"))))
    return value


def _read(path):
    source = Path(path)
    named = source.lstat()
    _need(stat.S_ISREG(named.st_mode) and _plain(named) and named.st_nlink == 1 and named.st_size <= MAX_BYTES)
    with source.open("rb") as stream:
        before = os.fstat(stream.fileno())
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              _same_named_fd(named, before))
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
    named_after = source.lstat()
    def identity(info):
        return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns
    # Windows named/FD mode and ctime projections differ. Compare each API to
    # itself strictly; use the existing guarded cross-API identity contract.
    _need(len(raw) <= MAX_BYTES and identity(named) == identity(named_after) and
          identity(before) == identity(after) and _plain(named_after) and _plain(after) and
          _same_named_fd(named_after, after) and len(raw) == before.st_size)
    return raw


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProvisioningError()


class KibanaImporter:
    """Explicit loopback HTTPS/CA/key and dedicated space; fixed Kibana paths.

    PROFILE is a client operation declaration, not a backend privilege proof.
    Kibana must enforce the operator's actual space/resource permissions; a
    broadly privileged credential does not become restricted through this flag.
    """
    def __init__(self, config):
        _need(type(config) is dict and set(config) == {"kibana_url", "ca_file", "api_key_env", "permission_profile", "space_id"})
        _need(config["permission_profile"] == PROFILE)
        parsed = urllib.parse.urlsplit(config["kibana_url"])
        _need(parsed.scheme == "https" and parsed.hostname in {"127.0.0.1", "localhost", "::1"} and
              parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment and parsed.path in {"", "/"})
        _need(type(config["space_id"]) is str and config["space_id"] != "default" and
              re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", config["space_id"]))
        _need(type(config["api_key_env"]) is str and re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", config["api_key_env"]))
        key = os.environ.get(config["api_key_env"])
        _need(type(key) is str and re.fullmatch(r"[A-Za-z0-9+/=_-]{16,8192}", key))
        ca = _read(config["ca_file"])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cadata=ca.decode("ascii"))
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=context))
        space = "/s/" + config["space_id"]
        self._base = config["kibana_url"].rstrip("/") + space
        self._key = key

    def _request(self, path, body=None, content_type="application/json"):
        _need(path in {"/api/status", "/api/saved_objects/_import?overwrite=false"})
        request = urllib.request.Request(self._base + path, data=body,
            headers={"Authorization": "ApiKey " + self._key, "kbn-xsrf": "soc-reviewed-draft",
                     "Content-Type": content_type}, method="GET" if body is None else "POST")
        with self._opener.open(request, timeout=15) as response:
            raw = response.read(MAX_BYTES + 1)
            _need(len(raw) <= MAX_BYTES and response.status == 200)
        return json.loads(raw)

    def apply(self, draft, *, expected_sha256):
        validate_draft(draft)
        _need(draft["query_ready"] and type(expected_sha256) is str and re.fullmatch(r"[a-f0-9]{64}", expected_sha256) and
              hashlib.sha256(serialize_draft(draft)).hexdigest() == expected_sha256)
        status = self._request("/api/status")
        _need(type(status) is dict and status.get("version", {}).get("number") == VERSION)
        lines = ("\n".join(_json(obj) for obj in draft["objects"]) + "\n").encode()
        boundary = "soc_kibana_reviewed_draft_" + expected_sha256[:24]
        body = ("--" + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="soc-reviewed.ndjson"\r\nContent-Type: application/ndjson\r\n\r\n').encode() + lines + ("\r\n--" + boundary + "--\r\n").encode()
        result = self._request("/api/saved_objects/_import?overwrite=false", body, "multipart/form-data; boundary=" + boundary)
        _need(type(result) is dict and result.get("success") is True and not result.get("errors") and
              type(result.get("successCount")) is int and result["successCount"] == len(draft["objects"]))
        imported = result.get("successResults")
        expected = {(obj["type"], obj["id"]) for obj in draft["objects"]}
        _need(type(imported) is list and len(imported) == len(expected) and
              all(type(row) is dict and type(row.get("type")) is str and type(row.get("id")) is str for row in imported) and
              {(row["type"], row["id"]) for row in imported} == expected and
              all(row.get("destinationId", row["id"]) == row["id"] for row in imported))
        # Import may have partially created objects on failure. Never auto-retry,
        # overwrite, delete, or claim a multi-object import is atomic.
        return {"scope": SCOPE, "status": "OBJECTS_IMPORTED_ONLY", "objects": result["successCount"],
                "source_records_modified": 0, "native_data_validation": "NOT_VERIFIED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("draft", help="Create an offline, create-only reviewed JSON draft")
    draft.add_argument("--provenance", choices=ORIGINS, required=True)
    draft.add_argument("--fields", type=Path, help="Explicit field-name/type JSON map; missing fields remain unknown")
    draft.add_argument("--output", type=Path, required=True)
    apply = commands.add_parser("apply", help="Explicit TLS saved-object import; no ES mutation")
    apply.add_argument("--draft", type=Path, required=True)
    apply.add_argument("--expected-sha256", required=True)
    apply.add_argument("--config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "draft":
            value = build_draft(args.provenance, fields=None if args.fields is None else json.loads(_read(args.fields)))
            raw = serialize_draft(value)
            with args.output.open("xb") as target:
                target.write(raw)
            print(_json({"scope": SCOPE, "status": "DRAFT_ONLY", "sha256": hashlib.sha256(raw).hexdigest(), "native_data_validation": "NOT_VERIFIED"}))
        else:
            raw = _read(args.draft)
            value = validate_draft(json.loads(raw))
            _need(raw == serialize_draft(value))
            print(_json(KibanaImporter(json.loads(_read(args.config))).apply(value, expected_sha256=args.expected_sha256)))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        # Never reflect server bodies, keys, local paths or source data.
        print("KIBANA_PROVISIONING_UNAVAILABLE", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
