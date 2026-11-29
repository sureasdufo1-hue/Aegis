"""Explicit retained-case presentation over reverified, caller-reviewed sources.

Only a trusted Python launcher may construct this registry. Artifact pins and
actual-source review are external trust inputs, not upstream authentication.
Each read rebuilds SourceAdmission from pinned originals and paired PCAPs. No
HTTP configuration, live collector, credentials, downloads, verdict promotion,
ATT&CK verification, runtime gate or current-event admission is provided here.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

from analyzer.evidence import decode_json_object
from analyzer.parsers.coordinates import parse_source_timestamp
from dashboard.console_live import EventCommitment, event_metadata_sha256
from dashboard.source_admission import ArtifactPin, build_source_admission
from dashboard.source_admission import _read as _read_pinned

CASE_ID = "web-sql-20261125"
HISTORY = "HISTORICAL_MEASURED"
CASE_REVIEW_BASIS = "EXPLICIT_CALLER_REVIEWED_RETAINED_CASE_NARRATIVE"
STEP_NAMES = ("발생 시각", "출발지", "목적지", "프로토콜·포트", "탐지 서명", "SID·규칙 revision",
              "원문 참조", "PCAP", "탐지 규칙", "관련 사건", "ATT&CK", "분석가 판정", "대응", "탐지 튜닝")
_HASH = re.compile(r"[0-9a-f]{64}")
_CASE_ID = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_PRIVATE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|/(?:var|etc|home|tmp|root|Users|usr|opt|mnt)/|"
                      r"\bruntime[/\\]|(?:https?|file)://|\"(?:full_log|packet|line_base64|password)\"\s*:)", re.IGNORECASE)


class RetainedCaseError(ValueError):
    """Fixed content-free errors; no source, narrative or filesystem reflection."""


class RetainedCaseNotFound(KeyError):
    pass


def _need(value: bool, code: str) -> None:
    if not value:
        raise RetainedCaseError(code) from None


def _text(value: Any, limit: int) -> str:
    _need(type(value) is str and 0 < len(value) <= limit and value.strip() == value and
          not any(ord(char) < 32 or ord(char) == 127 for char in value) and
          _PRIVATE.search(value) is None, "RETAINED_CASE_SAFE_TEXT_REQUIRED")
    return value


def _case_id(value: Any) -> str:
    _need(type(value) is str and 3 <= len(value) <= 96 and _CASE_ID.fullmatch(value) is not None,
          "RETAINED_CASE_EXPLICIT_SAFE_ID_REQUIRED")
    return value


class _FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True,
                              revalidate_instances="always")


class RetainedInvestigationStep(_FrozenModel):
    number: StrictInt = Field(ge=1, le=14)
    name: StrictStr = Field(min_length=1, max_length=128)
    status: Literal["HISTORICAL_SCOPE_ONLY", "NOT VERIFIED", "FAIL", "BLOCKED"]
    details: StrictStr = Field(min_length=1, max_length=8192)


class RetainedCaseFacts(_FrozenModel):
    """Pinned, explicitly reviewed narrative; never independent source proof."""
    schema_version: StrictInt
    review_basis: Literal["EXPLICIT_CALLER_REVIEWED_RETAINED_CASE_NARRATIVE"]
    case_id: StrictStr = Field(min_length=3, max_length=96,
                               pattern=r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
    evidence_id: StrictStr = Field(pattern=r"^EV-(?:E2E|ANALYSIS)-[0-9]{3}$")
    source_manifest_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    metadata_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    raw_event_ref: StrictStr = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    title: StrictStr = Field(min_length=1, max_length=256)
    summary: StrictStr = Field(min_length=1, max_length=8192)
    reasoning: StrictStr = Field(min_length=1, max_length=8192)
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"] = "UNRESOLVED"
    analyst: StrictStr | None = Field(default=None, min_length=1, max_length=128)
    decision_basis: Literal["EXPLICIT_PINNED_REVIEWED_ANALYST_DECISION"] | None = None
    steps: tuple[RetainedInvestigationStep, ...] = Field(min_length=14, max_length=14)
    limitations: tuple[StrictStr, ...] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def exact_case_contract(self) -> RetainedCaseFacts:
        _need(self.schema_version == 1 and
              tuple(row.number for row in self.steps) == tuple(range(1, 15)) and
              tuple(row.name for row in self.steps) == STEP_NAMES,
              "RETAINED_CASE_EXACT_FOURTEEN_STEPS_REQUIRED")
        for value, limit in ((self.title, 256), (self.summary, 8192), (self.reasoning, 8192)):
            _text(value, limit)
        for step in self.steps:
            _text(step.name, 128)
            _text(step.details, 8192)
        for value in self.limitations:
            _text(value, 8192)
        _need(all(self.steps[index].status in {"NOT VERIFIED", "BLOCKED"} for index in (10, 12, 13)),
              "RETAINED_CASE_NO_AUTOMATIC_MAPPING_VERDICT_RESPONSE_OR_TUNING")
        if self.verdict != "UNRESOLVED":
            _need(self.analyst is not None and self.decision_basis == "EXPLICIT_PINNED_REVIEWED_ANALYST_DECISION",
                  "RETAINED_CASE_EXPLICIT_ATTRIBUTED_DECISION_REQUIRED")
            _text(self.analyst, 128)
            _need(self.steps[11].status in {"HISTORICAL_SCOPE_ONLY", "NOT VERIFIED", "BLOCKED"},
                  "RETAINED_CASE_REVIEWED_VERDICT_SCOPE_REQUIRED")
        else:
            _need(self.steps[11].status in {"NOT VERIFIED", "BLOCKED"},
                  "RETAINED_CASE_UNRESOLVED_NOT_ACCEPTED_VERDICT")
            if self.analyst is not None:
                _text(self.analyst, 128)
        return self


def _pin(value: ArtifactPin) -> ArtifactPin:
    _need(type(value) is ArtifactPin, "RETAINED_CASE_TYPED_ARTIFACT_PIN_REQUIRED")
    return ArtifactPin(value.relative_path, value.byte_length, value.sha256)


@dataclass(frozen=True)
class RetainedCaseSource:
    """Explicit local source configuration. Construction performs no I/O."""
    root: Path
    manifest_pin: ArtifactPin
    metadata_pin: ArtifactPin
    expected_metadata_sha256: str
    evidence_id: str

    def __post_init__(self) -> None:
        _need(isinstance(self.root, Path) and self.root.is_absolute() and ".." not in self.root.parts,
              "RETAINED_CASE_EXPLICIT_LOCAL_ROOT_REQUIRED")
        _pin(self.manifest_pin)
        _pin(self.metadata_pin)
        _need(self.manifest_pin.relative_path != self.metadata_pin.relative_path and
              type(self.expected_metadata_sha256) is str and
              _HASH.fullmatch(self.expected_metadata_sha256) is not None and
              type(self.evidence_id) is str and re.fullmatch(r"EV-(?:E2E|ANALYSIS)-[0-9]{3}", self.evidence_id),
              "RETAINED_CASE_EXPLICIT_SOURCE_COMMITMENT_REQUIRED")


def _md(value: str) -> str:
    result = escape(value, quote=False).replace("\\", "\\\\")
    for char in "`*_{}[]()#+.!|~-":
        result = result.replace(char, "\\" + char)
    return result


@dataclass(frozen=True, init=False, repr=False)
class ReviewedRetainedCases:
    """One explicit case allowlist, with no cached or publicly supplied dicts.

    snapshot() returns only cases/alerts/trend/historical for the app to merge
    into its existing historical snapshot. get_case() uses the existing console
    detail shape. Neither method reads a network nor modifies current metrics.
    """

    _source: RetainedCaseSource
    _facts_pin: ArtifactPin
    _clock: Callable[[], datetime]
    _case_id: str

    def __init__(self, source: RetainedCaseSource, facts_pin: ArtifactPin, *,
                 expected_case_id: str = CASE_ID,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)):
        try:
            _need(type(source) is RetainedCaseSource and callable(clock), "RETAINED_CASE_EXPLICIT_CONFIG_REQUIRED")
            retained_source = RetainedCaseSource(source.root, _pin(source.manifest_pin), _pin(source.metadata_pin),
                                                 source.expected_metadata_sha256, source.evidence_id)
            retained_facts_pin = _pin(facts_pin)
            _need(retained_facts_pin.relative_path not in {source.manifest_pin.relative_path, source.metadata_pin.relative_path},
                  "RETAINED_CASE_DISTINCT_FACTS_ARTIFACT_REQUIRED")
            object.__setattr__(self, "_source", retained_source)
            object.__setattr__(self, "_facts_pin", retained_facts_pin)
            object.__setattr__(self, "_clock", clock)
            object.__setattr__(self, "_case_id", _case_id(expected_case_id))
        except Exception:  # noqa: BLE001 - Keep filesystem/configuration details out of public errors.
            raise RetainedCaseError("RETAINED_CASE_CONFIGURATION_REJECTED") from None

    @property
    def case_ids(self) -> tuple[str, ...]:
        return (_case_id(self._case_id),)

    def _build(self) -> dict[str, Any]:
        try:
            config = self._source
            case_id = _case_id(self._case_id)
            # Revalidate even trusted-update/object mutation shortcuts each read.
            config = RetainedCaseSource(config.root, _pin(config.manifest_pin), _pin(config.metadata_pin),
                                        config.expected_metadata_sha256, config.evidence_id)
            facts_pin = _pin(self._facts_pin)
            now = self._clock()
            _need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None and
                  now.utcoffset().total_seconds() == 0, "RETAINED_CASE_EXPLICIT_UTC_REQUIRED")
            row = decode_json_object(_read_pinned(config.root, config.metadata_pin))
            _need(event_metadata_sha256(row) == config.expected_metadata_sha256,
                  "RETAINED_CASE_REVIEWED_METADATA_DIFFERS")
            admitted = build_source_admission(root=config.root, manifest_pin=config.manifest_pin,
                projected_row=row, expected_metadata_sha256=config.expected_metadata_sha256,
                evidence_id=config.evidence_id, observed_at=now)
            source = admitted.detail()
            facts = RetainedCaseFacts.model_validate(decode_json_object(_read_pinned(config.root, facts_pin)))
            _need(facts.case_id == case_id and
                  facts.evidence_id == source["evidence_id"] == config.evidence_id and
                  facts.source_manifest_sha256 == source["evidence_manifest_sha256"] == config.manifest_pin.sha256 and
                  facts.raw_event_ref == source["raw_event_ref"] == admitted.commitment.raw_event_ref and
                  facts.metadata_sha256 == admitted.commitment.metadata_sha256 == config.expected_metadata_sha256 and
                  source["rule"]["sid"] == 9010001 and source["rule"]["rev"] == 3,
                  "RETAINED_CASE_NARRATIVE_SOURCE_BINDING_DIFFERS")
            # Project explicit safe leaves only. No source row/detail passthrough.
            timestamp = source["source_timestamp"]
            coordinates, rule, siem = source["source"], source["rule"], source["siem"]
            signature = _text(rule["signature"], 2048)
            document_id = _text(siem["document_id"], 512)
            alert = {"id": "measured-" + source["raw_event_ref"].removeprefix("sha256:")[:20],
                "case_id": case_id, "timestamp": timestamp, "engine": "Suricata", "severity": "NOT VERIFIED",
                "signature": signature, "sid": rule["sid"], "rev": rule["rev"],
                "src_ip": coordinates["src_ip"], "dst_ip": coordinates["dst_ip"],
                "src_port": coordinates["src_port"], "dst_port": coordinates["dst_port"],
                "protocol": coordinates["protocol"], "origin": HISTORY,
                "raw_event_ref": source["raw_event_ref"], "record_bytes": source["original_record_bytes"],
                "metadata_sha256": admitted.commitment.metadata_sha256,
                "evidence_manifest_sha256": source["evidence_manifest_sha256"],
                "runtime_verified": False, "siem": {"manager_id": siem["manager_alert_id"],
                    "manager_timestamp": siem["manager_timestamp"], "index": siem["index"],
                    "document_id": document_id, "same_event_metadata_join": "PASS"}}
            case = {"id": case_id, "title": facts.title, "observed_at": timestamp, "alert_count": 1,
                "verdict": facts.verdict, "classification_verdict": None, "summary": facts.summary,
                "reasoning": facts.reasoning, "evidence_id": config.evidence_id, "origin": HISTORY,
                "scope": "보존된 승인 Lab 실측 · 현재 사건 판정 아님", "runtime_verified": False,
                "source_ingest_mode": source["ingest_mode"], "source_received_at": source["source_received_at"],
                "raw_original_utf8_identity": "NOT VERIFIED", "global_gates": "BLOCKED"}
            if facts.analyst is not None:
                case.update(analyst=facts.analyst, decision_basis=facts.decision_basis)
            evidence = [{"id": "retained-" + case_id + "-" + role,
                "label": label, "kind": "PCAP", "bytes": source["captures"][key]["bytes"],
                "sha256": source["captures"][key]["sha256"], "download_url": None,
                "records": source["captures"][key]["records"],
                "matched_record_ordinal": source["captures"][key]["matched_record_ordinal"],
                "matched_record_timestamp": source["captures"][key]["matched_record_timestamp"]}
                for role, key, label in (("sensor", "sensor_pcap", "Sensor 보존 PCAP · 비공개 원본"),
                                         ("victim", "victim_pcap", "Victim ingress 보존 PCAP · 비공개 원본"))]
            packet = source["packet"]
            packet_context = {
                "scope": "REVERIFIED_RETAINED_ALERT_PACKET_AND_PAIRED_CAPTURES_ONLY",
                "alert_packet": {"sha256": packet["sha256"], "bytes": packet["bytes"],
                    "tcp_flags": packet["tcp_flags"], "payload_bytes": packet["payload_bytes"],
                    "attachment_kind": "ACK_WITHOUT_PAYLOAD" if packet["tcp_flags"] == 0x10 and
                        packet["payload_bytes"] == 0 else "ALERT_PACKET"},
                "captures": [{"evidence_id": item["id"], "role": role,
                    "records": item["records"], "matched_record_ordinal": item["matched_record_ordinal"],
                    "matched_record_timestamp": item["matched_record_timestamp"]}
                    for role, item in zip(("sensor", "victim"), evidence, strict=True)],
                "visibility": {key: source["visibility"][key] for key in
                    ("victim_request_frame_count", "sensor_request_frame_count",
                     "victim_request_frames_visible", "clock_synchronization")},
                "limitations": [
                    "경보 첨부 프레임은 ACK일 수 있으며 HTTP 요청 전체를 뜻하지 않습니다.",
                    "방향별 프레임 수는 HTTP 요청 횟수나 전체 망 손실률이 아닙니다.",
                    "호스트 간 시각 동기화와 다른 IDS의 packet 번호·시각 일치는 미확인입니다.",
                ],
            }
            timeline = sorted([
                {"timestamp": timestamp, "label": "원천 Suricata 경보 관측", "kind": "ALERT"},
                {"timestamp": siem["manager_timestamp"], "label": "같은 사건의 Wazuh Manager 경보", "kind": "MANAGER"},
                {"timestamp": source["source_received_at"], "label": "원 EVE의 원래 수신 관측", "kind": "SOURCE_RECEIPT"},
            ], key=lambda value: parse_source_timestamp(value["timestamp"]))
            limitations = list(facts.limitations) + [
                "보존한 선택 실측이며 현재 수집·악성 침해 성공·전체 SIEM/E2E 인수가 아닙니다.",
                "원 ONLINE 수신 문맥을 보존하며 조회·보고서 생성 시각으로 원천 수신 시각을 갱신하지 않습니다.",
                "원문·payload·Manager full_log·로컬 경로와 원본 PCAP 다운로드는 공개하지 않습니다.",
                "SourceAdmission의 원문 비교 미검증은 유지하며 별도 측정과 전체 ECS 원문 저장 인수를 구분합니다.",
                "ATT&CK 라벨은 공식 행위 매핑이 아니며 전체 조사·실행된 대응·튜닝 인수와 구분합니다.",
            ]
            steps = [item.model_dump() for item in facts.steps]
            report = ["# " + _md(facts.title), "", "범위: 보존된 승인 Lab 실측. 현재 운영 인수 아님.",
                      "", "판정: " + facts.verdict, "", _md(facts.reasoning), ""]
            report.extend(["## 패킷 근거", "", "매 조회에서 재검증한 경보 첨부 프레임과 두 보존 PCAP의 연결입니다.", "",
                f"- 첨부 프레임: {packet['bytes']}B · TCP flags 0x{packet['tcp_flags']:02x} · payload {packet['payload_bytes']}B",
                "- 첨부 프레임 SHA-256: " + packet["sha256"],
                "- 첨부 유형: " + ("payload 없는 ACK" if packet_context["alert_packet"]["attachment_kind"] ==
                    "ACK_WITHOUT_PAYLOAD" else "경보 첨부 프레임"), ""])
            for capture, item in zip(packet_context["captures"], evidence, strict=True):
                label = "Sensor" if capture["role"] == "sensor" else "Victim ingress"
                report.extend([
                    f"- {label}: 전체 {capture['records']} records · 첨부 일치 record {capture['matched_record_ordinal']}",
                    "  - 일치 프레임의 원천 시각: " + capture["matched_record_timestamp"],
                    f"  - PCAP: {item['bytes']}B · SHA-256 {item['sha256']}",
                ])
            visibility = packet_context["visibility"]
            report.extend(["",
                f"출발지→목적지 방향 프레임: Victim {visibility['victim_request_frame_count']}개 / Sensor {visibility['sensor_request_frame_count']}개.",
                "동일 방향 프레임 가시성: " + visibility["victim_request_frames_visible"] + " (이 두 PCAP 범위).",
                ""])
            report.extend(_md(value) for value in packet_context["limitations"])
            report.append("")
            for step in steps:
                report.extend([f"## {step['number']}. {_md(step['name'])}", "", _md(step["details"]), ""])
            return {"case": case, "alerts": [alert], "timeline": timeline, "evidence": evidence,
                    "packet_context": packet_context, "steps": steps, "limitations": limitations,
                    "report_markdown": "\n".join(report)}
        except Exception:  # noqa: BLE001 - A failed evidence read never returns partial or private case data.
            raise RetainedCaseError("RETAINED_CASE_EVIDENCE_UNAVAILABLE") from None

    def snapshot(self) -> dict[str, Any]:
        detail = self._build()
        case, alert = detail["case"], detail["alerts"][0]
        minute = parse_source_timestamp(alert["timestamp"]).replace(second=0, microsecond=0).isoformat()
        return {"cases": [case], "alerts": [alert], "trend": [{"timestamp": minute, "count": 1}],
                "historical": {"alert_count": 1, "case_count": 1,
                               "window_start": alert["timestamp"], "window_end": alert["timestamp"]}}

    def get_case(self, case_id: str) -> dict[str, Any]:
        if type(case_id) is not str or case_id not in self.case_ids:
            raise RetainedCaseNotFound("RETAINED_CASE_NOT_FOUND") from None
        return self._build()

    def current_link(self, alert: dict[str, Any], commitment: EventCommitment) -> dict[str, str] | None:
        """Link only the same currently admitted source to its preserved case.

        A safe case ID never authorizes a source. This read revalidates the exact
        source/facts pins and independently compares the adapter's typed source
        commitment. Neither receipt age nor reader review expiry is extended.
        """
        if type(alert) is not dict or type(commitment) is not EventCommitment:
            return None
        detail = self._build()
        case, retained = detail["case"], detail["alerts"][0]
        siem = retained["siem"]
        expected = EventCommitment(siem["index"], siem["document_id"], retained["metadata_sha256"],
            parse_source_timestamp(retained["timestamp"]), retained["raw_event_ref"], case["evidence_id"],
            retained["evidence_manifest_sha256"], case["source_ingest_mode"])
        try:
            current_siem = alert["siem"]
            matches = (
                commitment == expected and expected.ingest_mode == "ONLINE"
                and alert["origin"] == "CURRENT_REVIEWED_SOURCE_COMMITMENT"
                and alert["source_ingest_mode"] == "ONLINE"
                and alert["case_id"] is None and alert["investigation_available"] is False
                and alert["runtime_verified"] is False
                and alert["id"] == expected.index + ":" + expected.document_id
                and current_siem["index"] == expected.index
                and current_siem["document_id"] == expected.document_id
                and current_siem["manager_alert_id"] == siem["manager_id"]
                and parse_source_timestamp(alert["timestamp"]) == expected.source_timestamp
                and parse_source_timestamp(alert["manager_timestamp"]) ==
                    parse_source_timestamp(siem["manager_timestamp"])
                and alert["raw_event_ref"] == expected.raw_event_ref
                and alert["evidence_id"] == expected.evidence_id
                and alert["evidence_manifest_sha256"] == expected.evidence_manifest_sha256
                and all(str(alert[key]) == str(retained[key]) for key in (
                    "engine", "signature", "sid", "rev", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"))
            )
        except (KeyError, TypeError, ValueError):
            return None
        if not matches:
            return None
        return {"basis": "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE", "case_id": case["id"],
                "index": expected.index, "document_id": expected.document_id,
                "metadata_sha256": expected.metadata_sha256, "raw_event_ref": expected.raw_event_ref,
                "evidence_manifest_sha256": expected.evidence_manifest_sha256,
                "source_timestamp": retained["timestamp"]}
