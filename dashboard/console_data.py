"""Read-only console projections of two explicitly reviewed historical captures.

No live collector is configured by this module. Historical evidence admission
requires fixed manifest commitments and exact selected-source joins, never a
caller-provided RUNTIME label. This is not new IDS/SIEM/runtime gate acceptance.
Only the eight reviewed, small PCAPs may be explicitly downloaded. Original EVE,
Manager full_log, payloads and local paths are not returned by the console API.
"""
from __future__ import annotations

from collections import Counter
import base64
from datetime import UTC, datetime
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from analyzer.evidence import decode_json_object
from analyzer.models import DataProvenance, classify_data_provenance
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.raw_archive import _same_named_fd

ROOT = Path(__file__).absolute().parents[1]
HISTORY = "HISTORICAL_MEASURED"
MANIFESTS = {
    "analysis": ("EV-ANALYSIS-003", 1723, "0db6c35a433eed8777b3cf0dc476241abe60afd94bd685ba493830a9ff2f5f85"),
    "web": ("EV-E2E-005", 3277, "a47419fc413c73dfb49fc9c22c8d620fb7a80712877eda6c908aa0bf8a034fd2"),
    "pcap": ("EV-PCAP-003", 3131, "1b87332220d6cad7ab00d51b75f4e33ee314b5e166a7ccaa5cebeb2a059da80d"),
}
MEMBERS = {
    "analysis": ("eve-selected.jsonl", "manager-selected.jsonl", "event-document-links.json",
                 "investigation-summary.json", "timeline.json", "verification.json", "pcap-reference.json"),
    "web": ("sql-eve.ndjson", "sql-manager.ndjson", "correlation-and-representation-selected.json",
            "web-cases-selected.json", "sql-documents-selected.json", "normal-sensor.pcap",
            "normal-victim-ingress.pcap", "sql-sensor.pcap", "sql-victim-ingress.pcap"),
    "pcap": ("syn-positive-sensor.pcap", "syn-positive-victim.pcap",
             "diagnostic-sensor.pcap", "diagnostic-victim.pcap"),
}
ASSETS = {
    "recon-sensor": ("pcap", "syn-positive-sensor.pcap"),
    "recon-victim": ("pcap", "syn-positive-victim.pcap"),
    "diagnostic-sensor": ("pcap", "diagnostic-sensor.pcap"),
    "diagnostic-victim": ("pcap", "diagnostic-victim.pcap"),
    "web-normal-sensor": ("web", "normal-sensor.pcap"),
    "web-normal-victim": ("web", "normal-victim-ingress.pcap"),
    "web-sql-sensor": ("web", "sql-sensor.pcap"),
    "web-sql-victim": ("web", "sql-victim-ingress.pcap"),
}
CASE_IDS = ("recon-20261124", "diagnostic-20261124", "web-sql-20261124")
GATE_SHA = "82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25"
GATE_BYTES = 54325
HISTORICAL_GATE_PATH = "evidence/EV-REPO-031/runtime-gates-before.json"


class ConsoleEvidenceError(ValueError):
    """Fixed public errors: do not expose source content or local paths."""


class ConsoleCaseNotFound(KeyError):
    pass


class ConsoleAssetNotFound(KeyError):
    pass


def _need(value: bool, code: str) -> None:
    if not value:
        raise ConsoleEvidenceError(code) from None


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _metadata(value: os.stat_result) -> tuple:
    return tuple(getattr(value, name, None) for name in (
        "st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns",
        "st_nlink", "st_uid", "st_gid", "st_birthtime_ns", "st_file_attributes"))


def _read_exact(path: Path, size: int, digest: str) -> bytes:
    _need(type(size) is int and 0 < size <= 2 * 1024 * 1024 and
          type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
          "BOUNDED_ARTIFACT_COMMITMENT_REQUIRED")
    _need(path.is_absolute() and path.is_relative_to(ROOT) and ".." not in path.parts,
          "FIXED_REPOSITORY_ARTIFACT_REQUIRED")
    for current in (*reversed(path.parents), path):
        observed = current.lstat()
        _need(not stat.S_ISLNK(observed.st_mode) and
              not (getattr(observed, "st_file_attributes", 0) & 0x400), "ARTIFACT_REPARSE_REFUSED")
        _need((stat.S_ISREG if current == path else stat.S_ISDIR)(observed.st_mode),
              "REGULAR_ARTIFACT_REQUIRED")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        _need(stat.S_ISREG(before.st_mode) and before.st_size == size, "ARTIFACT_SIZE_DIFFERS")
        raw = source.read(size + 1)
        after = os.fstat(source.fileno())
        named = path.lstat()
        _need(_metadata(before) == _metadata(after) and _same_named_fd(after, named) and
              len(raw) == size and _sha(raw) == digest, "ARTIFACT_BYTES_OR_IDENTITY_DIFFER")
    return raw


def _bundle(key: str) -> tuple[dict[str, bytes], dict[str, dict]]:
    folder, size, digest = MANIFESTS[key]
    base = ROOT / "evidence" / folder
    manifest = decode_json_object(_read_exact(base / "artifact-manifest.json", size, digest))
    rows = manifest.get("files")
    _need(type(rows) is list and len(rows) <= 256, "BOUNDED_MANIFEST_REQUIRED")
    selected, descriptors = {}, {}
    for name in MEMBERS[key]:
        allowed = {name, f"evidence/{folder}/{name}"}
        matches = [row for row in rows if type(row) is dict and row.get("path") in allowed]
        _need(len(matches) == 1, "EXACT_MANIFEST_MEMBER_REQUIRED")
        row = matches[0]
        raw = _read_exact(base / name, row["bytes"], row["sha256"])
        selected[name], descriptors[name] = raw, {"bytes": len(raw), "sha256": _sha(raw)}
    return selected, descriptors


def _records(raw: bytes, expected: int) -> list[tuple[dict, bytes]]:
    lines = raw.splitlines(keepends=True)
    _need(len(lines) == expected and all(line.strip() for line in lines), "EXACT_SELECTED_RECORDS_REQUIRED")
    return [(decode_json_object(line), line) for line in lines]


def _full_log(record: dict) -> dict:
    text = record.get("full_log")
    _need(type(text) is str and len(text.encode("utf-8")) <= 65536, "EXACT_MANAGER_LOG_REQUIRED")
    # Decimal preserves the source's exponent token value without float rounding.
    value = json.loads(text, parse_float=Decimal)
    _need(type(value) is dict, "MANAGER_EVENT_OBJECT_REQUIRED")
    return value


def _same_event(eve: dict, manager: dict) -> None:
    nested = _full_log(manager)
    keys = ("timestamp", "src_ip", "dest_ip", "src_port", "dest_port", "proto")
    _need(all(eve.get(key) == nested.get(key) and type(eve.get(key)) is type(nested.get(key)) for key in keys),
          "MANAGER_SOURCE_COORDINATES_DIFFER")
    _need(Decimal(eve["flow_id"]) == Decimal(nested["flow_id"]) and
          eve["alert"]["signature_id"] == nested["alert"]["signature_id"] and
          eve["alert"]["rev"] == nested["alert"]["rev"], "MANAGER_SOURCE_IDENTITY_DIFFERS")


def _alert(eve: dict, raw: bytes, case_id: str) -> dict:
    _need(classify_data_provenance(eve) != DataProvenance.SYNTHETIC and
          eve.get("event_type") == "alert" and eve.get("src_ip") == "10.77.20.20" and
          eve.get("dest_ip") == "10.77.30.20", "NON_MEASURED_OR_UNEXPECTED_SOURCE_REFUSED")
    native = eve["alert"]
    _need(type(native) is dict and type(native.get("signature_id")) is int and
          type(native.get("rev")) is int and type(native.get("signature")) is str and
          len(native["signature"]) <= 512, "BOUNDED_NATIVE_SIGNATURE_REQUIRED")
    severity = {1: "HIGH", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}.get(native.get("severity"), "NOT VERIFIED")
    return {"id": "measured-" + _sha(raw)[:20], "case_id": case_id,
            "timestamp": parse_source_timestamp(eve["timestamp"]).isoformat(), "engine": "Suricata",
            "severity": severity, "signature": native["signature"], "sid": native["signature_id"],
            "rev": native["rev"], "src_ip": eve["src_ip"], "dst_ip": eve["dest_ip"],
            "src_port": eve.get("src_port"), "dst_port": eve.get("dest_port"), "protocol": eve.get("proto"),
            "origin": HISTORY, "raw_event_ref": "sha256:" + _sha(raw),
            "record_bytes": len(raw), "runtime_verified": False}


def _load_material() -> dict:
    bundles, descriptors = {}, {}
    for key in MANIFESTS:
        bundles[key], descriptors[key] = _bundle(key)
    analysis, web = bundles["analysis"], bundles["web"]
    summary = decode_json_object(analysis["investigation-summary.json"])
    verification = decode_json_object(analysis["verification.json"])
    links = decode_json_object(analysis["event-document-links.json"])["links"]
    _need(summary.get("data_provenance") == "RUNTIME" and summary.get("overall_case_verdict") == "BENIGN" and
          summary["diagnostic"].get("siem_classification_verdict") == "FALSE_POSITIVE" and
          summary["diagnostic"].get("false_positive_event_count") == 3 and
          verification.get("scope") == "FOUR_SELECTED_MEASURED_EVENT_CHAINS_AND_LOCAL_INVESTIGATION_ARTIFACT_INTEGRITY_ONLY" and
          verification.get("selected_eve_lines") == 4 and verification.get("selected_manager_lines") == 4 and
          len(links) == 4, "MEASURED_INVESTIGATION_RECEIPT_REQUIRED")
    version_match = re.fullmatch(r"This is Suricata version ([0-9.]+) RELEASE",
                                summary["syn_case"]["engine"]["version_output"])
    _need(version_match is not None and version_match.group(1) == "8.0.6" and
          summary["native_snort"]["version"] == "3.12.2.0", "RECORDED_ENGINE_VERSION_REQUIRED")
    eves = _records(analysis["eve-selected.jsonl"], 4)
    managers = _records(analysis["manager-selected.jsonl"], 4)
    alerts, siem = [], {}
    for eve, raw in eves:
        found = [row for row in links if row.get("eve_line_sha256") == _sha(raw)]
        _need(len(found) == 1, "EXACT_RECORDED_EVE_JOIN_REQUIRED")
        link = found[0]
        matched = [(row, line) for row, line in managers if _sha(line) == link["manager_line_sha256"]]
        _need(len(matched) == 1, "EXACT_RECORDED_MANAGER_JOIN_REQUIRED")
        manager, manager_raw = matched[0]
        _same_event(eve, manager)
        _need(eve["timestamp"] == link["eve_timestamp"] and eve["alert"]["signature_id"] == link["sid"] and
              eve["alert"]["rev"] == link["rev"] and eve["flow_id"] == link["flow_id"] and
              manager["id"] == link["manager_alert_id"] and manager["timestamp"] == link["manager_timestamp"] and
              _sha(manager["full_log"].encode()) == link["eve_without_lf_sha256"] and
              link.get("indexer_dashboard_exact_documents_equal") is True,
              "RECORDED_CHAIN_IDENTITY_DIFFERS")
        _need(_sha(base64.b64decode(eve["packet"], validate=True)) == link["packet_sha256"],
              "RECORDED_PACKET_IDENTITY_DIFFERS")
        case_id = "recon-20261124" if link["case"] == "syn" else "diagnostic-20261124"
        _need(link["case"] in ("syn", "diagnostic"), "UNAPPROVED_RECON_CASE")
        row = _alert(eve, raw, case_id)
        alerts.append(row)
        siem[row["id"]] = {"manager_id": link["manager_alert_id"], "manager_timestamp": manager["timestamp"],
                           "index": link["index"], "document_id": link["document_id"],
                           "wazuh_rule": link["wazuh_rule"], "historical_api_match": True}

    correlation = decode_json_object(web["correlation-and-representation-selected.json"])["selected"]
    (eve, raw), = _records(web["sql-eve.ndjson"], 1)
    (manager, manager_raw), = _records(web["sql-manager.ndjson"], 1)
    _same_event(eve, manager)
    _need(_sha(raw) == correlation["raw_EVE_line_sha256"] and
          _sha(manager_raw) == correlation["raw_Manager_line_sha256"] and
          correlation.get("strict_original_utf8_criterion") == "FAIL" and
          correlation.get("raw_utf8_equal") is False and
          correlation.get("analyst_case_verdict", "").startswith("BENIGN: authorized harmless marker") and
          manager["full_log"].encode() != raw.rstrip(b"\r\n") and
          _sha(manager["full_log"].encode()) == correlation["Manager_full_log_utf8_sha256"] and
          manager["id"] == correlation["Manager_alert_id"], "EXACT_WEB_REPRESENTATION_RECEIPT_REQUIRED")
    stored = decode_json_object(web["sql-documents-selected.json"])["selected"]["document"]
    _need(stored["_id"] == correlation["selected_document_identity"]["_id"] and
          stored["_index"] == correlation["selected_document_identity"]["_index"] and
          stored["_source"]["id"] == manager["id"] and stored["_source"]["full_log"] == manager["full_log"] and
          correlation.get("exact_Manager_full_log_in_both_APIs") is True,
          "EXACT_WEB_SIEM_DOCUMENT_REQUIRED")
    sql_alert = _alert(eve, raw, "web-sql-20261124")
    alerts.append(sql_alert)
    siem[sql_alert["id"]] = {"manager_id": manager["id"], "manager_timestamp": manager["timestamp"],
                            "index": stored["_index"], "document_id": stored["_id"],
                            "wazuh_rule": correlation["stored_rule"]["id"], "historical_api_match": True}
    _need(len(alerts) == 5 and len({row["id"] for row in alerts}) == 5, "UNIQUE_SELECTED_HISTORY_REQUIRED")
    assets = {}
    for asset_id, (bundle, name) in ASSETS.items():
        assets[asset_id] = {**descriptors[bundle][name], "filename": name, "body": bundles[bundle][name]}
    references = decode_json_object(analysis["pcap-reference.json"])["pcaps"]
    for row in references:
        stem = "recon" if row["case"] == "syn" else "diagnostic"
        actual = assets[f"{stem}-{row['role']}"]
        _need(row["source"] == "RUNTIME" and row["sha256"] == actual["sha256"] and row["bytes"] == actual["bytes"],
              "ACTUAL_RECON_CAPTURE_REFERENCE_DIFFERS")
    web_cases = decode_json_object(web["web-cases-selected.json"])["selected"]
    _need(len(web_cases) == 2, "EXACT_WEB_CONTROL_PAIR_REQUIRED")
    for row in web_cases:
        _need(row["case"] in ("normal", "sql") and row["operation_count"] == 1,
              "MEASURED_WEB_CASE_REQUIRED")
        for role in ("sensor", "victim"):
            capture = row["captures"][role]
            actual = assets[f"web-{row['case']}-{role}"]
            _need(capture["sha256"] == actual["sha256"] and capture["bytes"] == actual["bytes"] and
                  capture.get("full_EOF_and_all_IP_TCP_checksums_verified") is True,
                  "ACTUAL_WEB_CAPTURE_REFERENCE_DIFFERS")
    _need({row["case"]: row["target_EVE_count"] for row in web_cases} == {"normal": 0, "sql": 1} and
          all(row["target_sid"] == 9010001 and row["target_revision"] == 3 for row in web_cases),
          "EXACT_SELECTED_WEB_CONTROL_REQUIRED")
    gates_path = ROOT / HISTORICAL_GATE_PATH
    # Pin the original historical bytes, not the mutable canonical ledger.
    # A later gate publication must not invalidate retained cases/AI inputs.
    gate_raw = _read_exact(gates_path, GATE_BYTES, GATE_SHA)
    ledger = decode_json_object(gate_raw)
    gates = [{"id": name, "result": value["status"], "observed_at": value.get("observed_at"),
              "scope": value.get("acceptance_scope", value.get("reason"))} for name, value in ledger["gates"].items()]
    _need(len(gates) == 14 and all(row["result"] in ("PASS", "FAIL", "BLOCKED") for row in gates),
          "HISTORICAL_GATE_SCOPE_REQUIRED")
    return {"alerts": sorted(alerts, key=lambda row: row["timestamp"], reverse=True), "siem": siem,
            "summary": summary, "timeline": decode_json_object(analysis["timeline.json"])["events"],
            "web_cases": web_cases, "correlation": correlation, "assets": assets, "gates": gates,
            "suricata_version": version_match.group(1)}


def _case_summaries(material: dict) -> list[dict]:
    descriptions = {
        "recon-20261124": ("승인된 SYN 서비스 탐색", "BENIGN", None, "EV-ANALYSIS-003",
            "승인된 세 포트 SYN 통제 시험의 유효한 패턴 매치. 악성 의도나 침해 성공은 확인되지 않았습니다."),
        "diagnostic-20261124": ("정상 ICMP 진단의 분류 오류", "BENIGN", "FALSE_POSITIVE", "EV-ANALYSIS-003",
            "정상 진단 EVE 세 건을 당시 Wazuh 정찰 규칙이 분류한 오류입니다. 패킷 자체는 승인된 정상 진단입니다."),
        "web-sql-20261124": ("정적 HTTP 서버의 무해한 SQL 표식", "BENIGN", None, "EV-E2E-005",
            "승인된 HEAD 요청의 무해 표식 탐지입니다. SQL 실행·침해 성공을 의미하지 않으며 원 EVE와 Manager의 UTF-8 표현 차이는 FAIL로 남아 있습니다."),
    }
    cases = []
    for case_id in CASE_IDS:
        rows = [row for row in material["alerts"] if row["case_id"] == case_id]
        _need(bool(rows), "NONEMPTY_RECORDED_CASE_REQUIRED")
        title, verdict, classification, evidence_id, reasoning = descriptions[case_id]
        cases.append({"id": case_id, "title": title, "observed_at": max(row["timestamp"] for row in rows),
                      "alert_count": len(rows), "verdict": verdict, "classification_verdict": classification,
                      "reasoning": reasoning, "summary": reasoning, "evidence_id": evidence_id,
                      "origin": HISTORY, "scope": "과거 승인 Lab 실측", "runtime_verified": False})
    return sorted(cases, key=lambda row: row["observed_at"], reverse=True)


def get_console_snapshot() -> dict[str, Any]:
    """Project admitted historical evidence; never promote it into live metrics."""
    try:
        material = _load_material()
        alerts = material["alerts"]
        cases = _case_summaries(material)
        timestamps = [row["timestamp"] for row in alerts]
        buckets = Counter(parse_source_timestamp(row["timestamp"]).replace(second=0, microsecond=0).isoformat()
                          for row in alerts)
        return {
            "meta": {"scope": "HISTORICAL_MEASURED_EVIDENCE_ONLY", "schema_version": 1,
                     "runtime_verified": False, "live_connected": False,
                     "response_generated_at": datetime.now(UTC).isoformat(),
                     "response_time_semantics": "HTTP view generation only, not a collection observation"},
            "collection": {"status": "NOT VERIFIED", "label": "실시간 수집 미확인", "last_observed_at": None,
                           "metrics": {"alerts": None, "eps": None, "active_sensors": None, "blocked": None}},
            "historical": {"label": "보존·선별된 과거 실측", "alert_count": len(alerts), "case_count": len(cases),
                           "count_scope": "공개 보존된 선택 경보만 집계; 관측창 전체 경보 수가 아님",
                           "window_start": min(timestamps), "window_end": max(timestamps)},
            "sources": [
                {"id": "suricata", "name": "Suricata", "role": "주 탐지 엔진 · passive AF_PACKET",
                 "version": material["suricata_version"], "baseline_version": "8.0.6",
                 "version_basis": "HISTORICAL_OBSERVATION", "version_evidence_id": "EV-ANALYSIS-003",
                 "status": "NOT VERIFIED", "last_historical_observed_at": max(timestamps)},
                {"id": "snort", "name": "Snort", "role": "동일 PCAP의 오프라인 보조 검증",
                 "version": material["summary"]["native_snort"]["version"], "status": "NOT VERIFIED",
                 "baseline_version": "3.12.2.0", "version_basis": "HISTORICAL_OBSERVATION",
                 "version_evidence_id": "EV-ANALYSIS-003",
                 "last_historical_observed_at": None},
                {"id": "wazuh", "name": "Wazuh", "role": "Manager · Indexer · 검색 API의 역사 문서 추적",
                 "version": "4.14.7", "baseline_version": "4.14.7",
                 "version_basis": "APPROVED_BASELINE_NOT_CURRENT_RUNTIME", "version_evidence_id": None,
                 "status": "NOT VERIFIED",
                 "last_historical_observed_at": parse_source_timestamp(material["correlation"]["Manager_received_timestamp"]).isoformat()},
            ],
            "alerts": alerts, "cases": cases,
            "trend": [{"timestamp": timestamp, "count": count} for timestamp, count in sorted(buckets.items())],
            "zones": [{"id": name.lower(), "name": name, "cidr": cidr, "role": role,
                       "status": "DESIGN_INVENTORY_ONLY"} for name, cidr, role in (
                           ("MGMT", "10.77.10.0/24", "관리"), ("ATTACK", "10.77.20.0/24", "승인 Lab 송출"),
                           ("VICTIM", "10.77.30.0/24", "격리 대상 · 무L3 센서 관측"))],
            "gates": material["gates"],
            "limitations": ["이 화면의 실측 기록은 과거 승인 Lab의 선택 경보입니다. 현재 가동 상태·실시간 집계가 아닙니다.",
                            "수집·EPS·센서 가동·차단 건수는 새 실시간 수집 근거가 없어 미측정입니다.",
                            "전체 SIEM·조사·튜닝·E2E·Release는 미인수이며, SQL 원문 UTF-8 동일성 FAIL은 유지합니다."],
        }
    except ConsoleEvidenceError:
        raise
    except Exception:
        raise ConsoleEvidenceError("HISTORICAL_CONSOLE_EVIDENCE_UNAVAILABLE") from None


def _case_assets(case_id: str) -> tuple[str, ...]:
    return {"recon-20261124": ("recon-sensor", "recon-victim"),
            "diagnostic-20261124": ("diagnostic-sensor", "diagnostic-victim"),
            "web-sql-20261124": ("web-sql-sensor", "web-sql-victim", "web-normal-sensor", "web-normal-victim")}[case_id]


def get_console_case(case_id: str) -> dict[str, Any]:
    if type(case_id) is not str or case_id not in CASE_IDS:
        raise ConsoleCaseNotFound("CONSOLE_CASE_NOT_FOUND") from None
    try:
        material = _load_material()
        case = next(row for row in _case_summaries(material) if row["id"] == case_id)
        alerts = [dict(row, siem=material["siem"][row["id"]]) for row in material["alerts"] if row["case_id"] == case_id]
        evidence = [{"id": asset_id, "label": material["assets"][asset_id]["filename"], "kind": "PCAP",
                     "bytes": material["assets"][asset_id]["bytes"], "sha256": material["assets"][asset_id]["sha256"],
                     "download_url": "/api/console/assets/" + asset_id} for asset_id in _case_assets(case_id)]
        timeline = []
        if case_id == "web-sql-20261124":
            probe = next(row for row in material["web_cases"] if row["case"] == "sql")
            timeline.append({"timestamp": probe["started_at_utc"], "label": "HEAD 표식 요청 송출 관측", "kind": "REQUEST"})
        else:
            selected_kind = "syn" if case_id == "recon-20261124" else "diagnostic"
            for record in material["timeline"]:
                if record["case"] == selected_kind:
                    label = (f"SYN → {record['destination_port']}/TCP" if selected_kind == "syn" else "정상 ICMP echo 요청")
                    timeline.append({"timestamp": record["utc"], "label": label, "kind": "PACKET"})
        for alert in alerts:
            timeline.extend([{"timestamp": alert["timestamp"], "label": f"Suricata SID {alert['sid']} / rev {alert['rev']}", "kind": "ALERT"},
                             {"timestamp": alert["siem"]["manager_timestamp"], "label": "같은 사건의 Wazuh Manager 경보", "kind": "MANAGER"}])
        timeline.sort(key=lambda row: parse_source_timestamp(row["timestamp"]))
        raw_status = "FAIL" if case_id == "web-sql-20261124" else "과거 선택 원문 일치 기록"
        names = ("발생 시각", "출발지", "목적지", "프로토콜·포트", "탐지 서명", "SID·규칙 revision",
                 "원문 참조", "PCAP", "탐지 규칙", "관련 사건", "ATT&CK", "분석가 판정", "대응", "탐지 튜닝")
        details = (
            "원천 이벤트의 UTC 시각을 보존합니다. 수집 서버·VM 사이의 시계 동기화나 지연 성능을 주장하지 않습니다.",
            "10.77.20.20 — 승인된 Lab 송출 VM. 악성 행위자 attribution이 아닙니다.",
            "10.77.30.20 — 승인된 격리 대상. 서비스 피해·침해 성공은 확인되지 않았습니다.",
            "선택 경보에 기록된 실제 프로토콜·포트를 표시합니다. 포트로 제품·버전을 추정하지 않습니다.",
            "선택 원문에 기록된 탐지 서명입니다. 탐지 적중과 침해 성공을 구분합니다.",
            "선택 원문의 SID/rev를 보존합니다. 현재 배포된 모든 규칙의 실측 인수가 아닙니다.",
            f"원문 digest와 길이를 표시합니다. 원 EVE→Manager UTF-8: {raw_status}. 원문·payload는 기본 공개하지 않습니다.",
            "사건에 결속된 원본 Sensor/Victim PCAP의 bytes/SHA와 방향을 보존합니다. 아래 다운로드는 해당 작은 원본만 허용합니다.",
            "규칙 identity와 원문·패킷의 연결 근거를 보존합니다. 현재 규칙 파일·서비스 상태는 새로 관측하지 않았습니다.",
            "같은 Manager 경보 ID와 역사 Indexer/Dashboard API 문서 ID를 표시합니다. 새 브라우저 렌더링은 미검증입니다.",
            ("T1046 / Discovery — 기존 분석가가 세 포트 SYN 관측에 한정해 매핑했습니다." if case_id == "recon-20261124" else
             "정상 ICMP에는 매핑하지 않습니다. 당시 Wazuh의 T1046 분류는 FALSE_POSITIVE입니다." if case_id == "diagnostic-20261124" else
             "저장된 T1190은 탐지 분류입니다. 무해한 표식을 실제 exploit 성공이나 공식 행위 매핑으로 승격하지 않습니다."),
            case["reasoning"], "이 조사 기록에서는 IP 차단·격리·정책 완화가 실행되지 않았습니다.",
            "정상·양성의 before/after 재시험과 목적별 commit·전체 튜닝 인수는 별도 기록에서 확인해야 합니다.",
        )
        steps = [{"number": index + 1, "name": name,
                  "status": "FAIL" if index == 6 and case_id == "web-sql-20261124" else "HISTORICAL_SCOPE_ONLY",
                  "details": details[index]} for index, name in enumerate(names)]
        limitations = ["과거 승인 Lab의 실제 선택 사건이며 현재 실시간 사고나 악성 침해 성공이 아닙니다.",
                       "서로 다른 VM의 시각을 처리 지연 수치로 사용하지 않습니다.",
                       "현재 서비스·방화벽·수집 상태, 새 GUI, 전체 E2E·Release는 미검증입니다."]
        if case_id == "web-sql-20261124":
            limitations.insert(0, "원 EVE와 Manager full_log의 숫자 표현이 달라 원문 UTF-8 동일성은 FAIL입니다.")
        report = ["# " + case["title"], "", "범위: 과거 승인 Lab 실측. 현재 운영 인수 아님.",
                  "", "판정: " + case["verdict"], "", case["reasoning"], ""]
        for step in steps:
            report.extend([f"## {step['number']}. {step['name']}", "", step["details"], ""])
        return {"case": dict(case, raw_original_utf8_identity=raw_status), "alerts": alerts,
                "timeline": timeline, "evidence": evidence, "steps": steps,
                "limitations": limitations, "report_markdown": "\n".join(report)}
    except ConsoleEvidenceError:
        raise
    except Exception:
        raise ConsoleEvidenceError("CONSOLE_CASE_EVIDENCE_UNAVAILABLE") from None


def get_console_asset(asset_id: str) -> dict[str, Any]:
    """One bounded stable-FD read, rehashed on every call; no second path open."""
    if type(asset_id) is not str or asset_id not in ASSETS:
        raise ConsoleAssetNotFound("CONSOLE_ASSET_NOT_FOUND") from None
    try:
        material = _load_material()
        selected = material["assets"][asset_id]
        return {"body": selected["body"], "filename": selected["filename"], "bytes": selected["bytes"],
                "sha256": selected["sha256"], "media_type": "application/vnd.tcpdump.pcap"}
    except ConsoleEvidenceError:
        raise
    except Exception:
        raise ConsoleEvidenceError("CONSOLE_ASSET_EVIDENCE_UNAVAILABLE") from None
