"""Selected-alert investigation reports without invented forensic conclusions.

This is an in-memory presentation adapter, not an ECS writer, evidence resolver,
access-control boundary, ATT&CK verifier or runtime acceptance gate. It never
opens a supplied reference or includes raw payloads/source paths by default.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from copy import deepcopy
from datetime import UTC, datetime
from enum import StrEnum
from html import escape
from ipaddress import ip_address
from typing import Literal

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, StrictStr,
    computed_field, model_validator,
)

from analyzer.models import (
    DataProvenance, EngineType, NormalizedAlert, Severity,
    classify_data_provenance,
)


class InvestigationError(ValueError):
    """Fixed error codes; input content must not appear in failure messages."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise InvestigationError(code)


class _FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True,
                              revalidate_instances="always")

    def model_copy(self, *, update: dict | None = None, deep: bool = False):
        # Keep literal acceptance fields and evidence constraints validated.
        values = {name: getattr(self, name) for name in type(self).model_fields}
        values.update(update or {})
        return type(self).model_validate(deepcopy(values) if deep else values)


class EvidenceKind(StrEnum):
    PCAP = "PCAP"
    RULE = "RULE"
    RAW_EVENT = "RAW_EVENT"
    SIEM = "SIEM"
    EVIDENCE = "EVIDENCE"


class EvidenceLink(_FrozenModel):
    """Explicit caller metadata, never a command, fetch instruction or proof."""
    evidence_id: StrictStr = Field(min_length=1, max_length=128)
    kind: EvidenceKind
    reference: StrictStr = Field(min_length=1, max_length=1024)
    sha256: StrictStr | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    alert_ids: tuple[StrictStr, ...] = Field(default=(), max_length=128)
    verification_status: Literal["NOT VERIFIED"] = "NOT VERIFIED"


class Verdict(StrEnum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BENIGN = "BENIGN"
    UNRESOLVED = "UNRESOLVED"


_UNRESOLVED_REASONING = "No analyst verdict supplied. A rule match does not establish malicious intent or compromise."


class AnalystDecision(_FrozenModel):
    verdict: Verdict = Verdict.UNRESOLVED
    reasoning: StrictStr = Field(
        default=_UNRESOLVED_REASONING,
        min_length=1, max_length=4096,
    )
    analyst: StrictStr | None = Field(default=None, min_length=1, max_length=128)
    alert_ids: tuple[StrictStr, ...] = Field(default=(), max_length=128)
    evidence_ids: tuple[StrictStr, ...] = Field(default=(), max_length=128)
    response: StrictStr | None = Field(default=None, min_length=1, max_length=2048)
    basis: Literal["ANALYST_SUPPLIED_NOT_INDEPENDENTLY_VERIFIED"] = "ANALYST_SUPPLIED_NOT_INDEPENDENTLY_VERIFIED"

    @model_validator(mode="after")
    def reasoned_decision(self) -> AnalystDecision:
        if self.verdict != Verdict.UNRESOLVED:
            if not self.analyst or not self.analyst.strip() or not (self.alert_ids or self.evidence_ids):
                raise ValueError("ATTRIBUTED_EVIDENCE_BOUND_DECISION_REQUIRED")
            if "reasoning" not in self.model_fields_set or self.reasoning.strip() == _UNRESOLVED_REASONING:
                raise ValueError("EXPLICIT_ANALYST_REASONING_REQUIRED")
        if not self.reasoning.strip():
            raise ValueError("NONEMPTY_REASONING_REQUIRED")
        return self


class RuleIdentity(_FrozenModel):
    gid: StrictInt | None = Field(default=None, ge=0, le=4294967295)
    sid: StrictInt | None = Field(default=None, ge=0, le=4294967295)
    rev: StrictInt | None = Field(default=None, ge=0, le=4294967295)


class InvestigationAlert(_FrozenModel):
    id: StrictStr = Field(min_length=1, max_length=128)
    source_timestamp: AwareDatetime
    engine: EngineType
    data_provenance: DataProvenance
    normalized_data_provenance: DataProvenance
    signature: StrictStr = Field(max_length=2048)
    category: StrictStr = Field(max_length=1024)
    severity: Severity
    rule: RuleIdentity
    src_ip: StrictStr
    dst_ip: StrictStr
    src_port: StrictInt | None = Field(default=None, ge=0, le=65535)
    dst_port: StrictInt | None = Field(default=None, ge=0, le=65535)
    protocol: StrictStr | None = Field(default=None, min_length=1, max_length=32)
    source_attack_labels: StrictStr | None = Field(default=None, max_length=1024)
    raw_event_ref: StrictStr | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    raw_record_bytes: StrictInt | None = Field(default=None, ge=1, le=1024 * 1024)
    raw_reference_status: Literal["READER_BYTES_COMMITMENT_ONLY", "NOT VERIFIED"] = "NOT VERIFIED"


class InvestigationStep(_FrozenModel):
    number: StrictInt = Field(ge=1, le=14)
    name: StrictStr
    status: Literal["INPUT_FIELDS_ONLY", "READER_BYTES_COMMITMENT_ONLY", "CALLER_SUPPLIED_NOT_VERIFIED", "NOT VERIFIED"]
    details: StrictStr = Field(max_length=4096)
    alert_ids: tuple[StrictStr, ...] = Field(default=(), max_length=128)


def _md(value: object) -> str:
    """Display supplied text without adding links, HTML or Markdown structure."""
    text = escape(str(value), quote=False).replace("\\", "\\\\")
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    for char in "`*_{}[]()#+.!|~-":
        text = text.replace(char, "\\" + char)
    return text


class InvestigationReport(_FrozenModel):
    incident_id: StrictStr = Field(min_length=1, max_length=128)
    title: StrictStr = Field(min_length=1, max_length=256)
    scope: Literal["evidence_based_case_report"] = "evidence_based_case_report"
    runtime_verified: Literal[False] = False
    validation_status: Literal["NOT VERIFIED"] = "NOT VERIFIED"
    alerts: tuple[InvestigationAlert, ...] = Field(min_length=1, max_length=128)
    evidence_links: tuple[EvidenceLink, ...] = Field(default=(), max_length=128)
    decision: AnalystDecision = Field(default_factory=AnalystDecision)
    steps: tuple[InvestigationStep, ...] = Field(min_length=14, max_length=14)
    limitations: tuple[StrictStr, ...]

    @computed_field
    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @computed_field
    @property
    def provenance_counts(self) -> dict[str, int]:
        return dict(sorted(Counter(a.data_provenance.value for a in self.alerts).items()))

    @computed_field
    @property
    def data_provenance(self) -> str:
        kinds = self.provenance_counts
        return next(iter(kinds)) if len(kinds) == 1 else "MIXED"

    def to_markdown(self) -> str:
        lines = [f"# {_md(self.title)}", "",
                 f"Incident: {_md(self.incident_id)}", "",
                 "Runtime acceptance: NOT VERIFIED. Analyst conclusions and supplied links are not independently verified.",
                 f"Declared input provenance: {_md(self.data_provenance)}", "",
                 "## Selected alerts", "",
                 "| ID | Source time (UTC) | Engine | Provenance | Rule GID:SID:rev | Source | Destination | Protocol | Signature |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for row in self.alerts:
            values = (row.id, row.source_timestamp.isoformat(), row.engine.value,
                      row.data_provenance.value, ":".join(str(v) if v is not None else "NOT VERIFIED" for v in
                                                        (row.rule.gid, row.rule.sid, row.rule.rev)),
                      f"{row.src_ip}:{row.src_port if row.src_port is not None else 'NOT VERIFIED'}",
                      f"{row.dst_ip}:{row.dst_port if row.dst_port is not None else 'NOT VERIFIED'}",
                      row.protocol or "NOT VERIFIED", row.signature)
            lines.append("| " + " | ".join(_md(v) for v in values) + " |")
        lines.extend(["", "## Investigation steps", ""])
        for step in self.steps:
            lines.extend([f"### {step.number}. {_md(step.name)}", "",
                          f"Status: {_md(step.status)}", "", _md(step.details), ""])
        lines.extend(["## Raw record references", ""])
        for row in self.alerts:
            lines.append(f"- {_md(row.id)}: {_md(row.raw_event_ref or 'NOT VERIFIED')} / {_md(row.raw_reference_status)}")
        lines.extend(["", "## Source ATT&CK labels — NOT VERIFIED", "",
                      "Source labels are not independently verified behavior mappings."])
        for row in self.alerts:
            lines.append(f"- {_md(row.id)}: {_md(row.source_attack_labels or 'NOT VERIFIED')}")
        lines.extend(["", "## Explicit evidence references", ""])
        if not self.evidence_links:
            lines.append("NOT VERIFIED — no PCAP, rule-file or SIEM evidence link was supplied.")
        for link in self.evidence_links:
            lines.append(f"- {_md(link.evidence_id)} / {_md(link.kind.value)}: {_md(link.reference)}; SHA-256: {_md(link.sha256 or 'NOT VERIFIED')}; NOT VERIFIED; Bound alert IDs: {_md(', '.join(link.alert_ids) or 'NOT VERIFIED')}")
        lines.extend(["", "## Analyst decision", "",
                      f"Analyst: {_md(self.decision.analyst or 'NOT VERIFIED')}", "",
                      f"Decision basis: {_md(self.decision.basis)}", "",
                      f"Bound alert IDs: {_md(', '.join(self.decision.alert_ids) or 'NOT VERIFIED')}", "",
                      f"Bound evidence IDs: {_md(', '.join(self.decision.evidence_ids) or 'NOT VERIFIED')}", "",
                      f"Verdict: {_md(self.decision.verdict.value)}", "",
                      _md(self.decision.reasoning), "", "## Limitations", ""])
        lines.extend("- " + _md(item) for item in self.limitations)
        return "\n".join(lines) + "\n"

    def to_html_printable(self) -> str:
        """Safe standalone text presentation; no untrusted HTML/Markdown parsing."""
        return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<title>Selected-alert investigation</title></head><body><pre style=\"white-space:pre-wrap\">"
                + escape(self.to_markdown()) + "</pre></body></html>")


def _source_summary(alert: NormalizedAlert) -> InvestigationAlert:
    _need(isinstance(alert, NormalizedAlert), "NORMALIZED_ALERT_REQUIRED")
    _need("timestamp" in alert.model_fields_set and isinstance(alert.timestamp, datetime)
          and alert.timestamp.tzinfo is not None and alert.timestamp.utcoffset() is not None,
          "EXPLICIT_AWARE_SOURCE_TIMESTAMP_REQUIRED")
    _need(type(alert.src_ip) is str and type(alert.dst_ip) is str, "STRING_IP_COORDINATES_REQUIRED")
    ip_address(alert.src_ip)
    ip_address(alert.dst_ip)
    _need("engine" in alert.model_fields_set and isinstance(alert.engine, EngineType)
          and isinstance(alert.data_provenance, DataProvenance),
          "EXPLICIT_ENGINE_AND_PROVENANCE_REQUIRED")
    original = alert.raw_evidence
    parsed = None
    if original is not None:
        _need(0 < original.byte_length <= 1024 * 1024, "BOUNDED_RAW_RECORD_REQUIRED")
        original.assert_record(alert.raw_data)
        # Reuse existing source parsers; a mutable normalized object must not
        # silently relabel the coordinates/rule of its attached source bytes.
        if alert.engine == EngineType.SURICATA:
            from analyzer.parsers.eve_parser import parse_eve_record
            parsed = parse_eve_record(alert.raw_data, raw_evidence=original)
        elif alert.engine == EngineType.SNORT:
            from analyzer.parsers.snort_parser import parse_snort_record
            parsed = parse_snort_record(alert.raw_data, raw_evidence=original)
        if alert.engine in (EngineType.SURICATA, EngineType.SNORT):
            _need(parsed is not None and all(getattr(parsed, key) == getattr(alert, key) for key in
                  ("timestamp", "engine", "sid", "gid", "rev", "signature", "src_ip", "dst_ip",
                   "src_port", "dst_port", "protocol")), "SOURCE_FACT_BINDING_DIFFERS")
    record_provenance = classify_data_provenance(alert.raw_data)
    provenance = alert.data_provenance
    if record_provenance == DataProvenance.SYNTHETIC or provenance == DataProvenance.SYNTHETIC:
        provenance = DataProvenance.SYNTHETIC
    elif original is not None and record_provenance != provenance:
        # A mutable normalized declaration must not promote an unknown record.
        provenance = DataProvenance.UNKNOWN
    rule = {key: getattr(alert, key) if key in alert.model_fields_set else None for key in ("gid", "sid", "rev")}
    protocol = alert.protocol if "protocol" in alert.model_fields_set else None
    if original is not None and alert.engine == EngineType.SURICATA:
        native_rule = alert.raw_data.get("alert", {})
        rule = {key: getattr(alert, key) if native_key in native_rule else None for key, native_key in
                (("gid", "gid"), ("sid", "signature_id"), ("rev", "rev"))}
    elif original is not None and alert.engine == EngineType.SNORT and "rule" not in alert.raw_data:
        rule = {key: getattr(alert, key) if key in alert.raw_data else None for key in ("gid", "sid", "rev")}
    if original is not None and alert.engine in (EngineType.SURICATA, EngineType.SNORT) and not alert.raw_data.get("proto"):
        protocol = None
    return InvestigationAlert(
        id=alert.id, source_timestamp=alert.timestamp.astimezone(UTC), engine=alert.engine,
        data_provenance=provenance, normalized_data_provenance=alert.data_provenance,
        signature=alert.signature, category=parsed.category if parsed is not None else alert.category,
        severity=parsed.severity if parsed is not None else alert.severity, rule=RuleIdentity(**rule),
        src_ip=alert.src_ip, dst_ip=alert.dst_ip, src_port=alert.src_port, dst_port=alert.dst_port,
        protocol=protocol,
        source_attack_labels=parsed.mitre_technique if parsed is not None else alert.mitre_technique,
        raw_event_ref="sha256:" + original.sha256 if original else None,
        raw_record_bytes=original.byte_length if original else None,
        raw_reference_status="READER_BYTES_COMMITMENT_ONLY" if original else "NOT VERIFIED",
    )


def build_investigation_report(
    incident_id: str, alerts: Sequence[NormalizedAlert], *, title: str | None = None,
    evidence_links: Sequence[EvidenceLink] = (), decision: AnalystDecision | None = None,
) -> InvestigationReport:
    """Build only from selected alerts and explicit, unverified analyst metadata.

    No correlation-engine verdict, automatic PCAP sample, current timestamp,
    inferred ATT&CK technique, service product, performance metric or containment
    claim is imported. This builder does not load files or persist decisions.
    """
    try:
        _need(isinstance(alerts, Sequence) and not isinstance(alerts, (str, bytes))
              and 0 < len(alerts) <= 128, "BOUNDED_NONEMPTY_ALERTS_REQUIRED")
        _need(isinstance(evidence_links, Sequence) and not isinstance(evidence_links, (str, bytes))
              and len(evidence_links) <= 128, "BOUNDED_EVIDENCE_LINKS_REQUIRED")
        _need(all(isinstance(link, EvidenceLink) for link in evidence_links), "TYPED_EVIDENCE_LINKS_REQUIRED")
        # Revalidate trusted-update/model_construct shortcuts before publishing.
        selected_links = tuple(EvidenceLink.model_validate(link.model_dump()) for link in evidence_links)
        rows = tuple(sorted((_source_summary(a) for a in alerts), key=lambda a: (a.source_timestamp, a.id)))
        ids = tuple(a.id for a in rows)
        _need(len(set(ids)) == len(ids), "UNIQUE_ALERT_IDS_REQUIRED")
        link_ids = tuple(link.evidence_id for link in selected_links)
        _need(len(set(link_ids)) == len(link_ids), "UNIQUE_EVIDENCE_IDS_REQUIRED")
        _need(all(set(link.alert_ids) <= set(ids) for link in selected_links), "UNKNOWN_LINK_ALERT_ID")
        selected_decision = decision if decision is not None else AnalystDecision()
        _need(isinstance(selected_decision, AnalystDecision), "TYPED_ANALYST_DECISION_REQUIRED")
        selected_decision = AnalystDecision.model_validate(selected_decision.model_dump())
        _need(set(selected_decision.alert_ids) <= set(ids) and
              set(selected_decision.evidence_ids) <= set(link_ids), "UNKNOWN_DECISION_EVIDENCE")
        supplied = {link.kind for link in selected_links}
        raw_count = sum(row.raw_event_ref is not None for row in rows)
        names = ("Timestamp", "Source IP", "Destination IP", "Protocol / Port", "Signature", "SID / Revision",
                 "Raw Event", "PCAP", "Detection Rule", "Related Events", "MITRE ATT&CK", "Verdict", "Response", "Detection Tuning")
        details = (
            "Source timestamps are presented in UTC. Ingestion/index time and cross-host latency are NOT VERIFIED.",
            "Source IPs are copied from selected normalized alerts. IPs do not identify a malicious actor.",
            "Destination IPs are copied from selected normalized alerts. Asset ownership and affected services are NOT VERIFIED.",
            "Ports and explicit protocol values are input fields. A port number does not establish a service product/version.",
            "Signatures are source labels; a match does not establish exploit success or malicious intent.",
            "Explicit GID/SID/revision are input identities; missing source components remain unknown. Rule-file bytes and engine execution remain separate evidence.",
            f"{raw_count}/{len(rows)} selected alerts carry reader-byte commitments. Raw content and source paths are not exported; upstream identity is NOT VERIFIED.",
            "Explicit caller PCAP references are listed below and are NOT VERIFIED." if EvidenceKind.PCAP in supplied else "NOT VERIFIED — no PCAP reference was supplied. No sample was attached by SID, scenario or shared digest.",
            "Explicit rule references are caller metadata, NOT VERIFIED." if EvidenceKind.RULE in supplied else "Rule identities above do not establish rule-file bytes. Rule-file reference is NOT VERIFIED.",
            "Alerts were selected together by the caller. Ordering/grouping does not independently prove causal linkage.",
            "Source ATT&CK labels, if present, are unverified labels. No official technique/behavior mapping was established by this builder.",
            selected_decision.reasoning,
            selected_decision.response or "NOT VERIFIED — no response execution evidence was supplied. No containment action is executed by this report.",
            "NOT VERIFIED — before/after normal and positive re-tests, rule revision and tuning evidence are not supplied by this builder.",
        )
        statuses = ["INPUT_FIELDS_ONLY"] * 6 + [
            "READER_BYTES_COMMITMENT_ONLY" if raw_count == len(rows) else "NOT VERIFIED",
            "CALLER_SUPPLIED_NOT_VERIFIED" if EvidenceKind.PCAP in supplied else "NOT VERIFIED",
            "CALLER_SUPPLIED_NOT_VERIFIED" if EvidenceKind.RULE in supplied else "INPUT_FIELDS_ONLY",
            "INPUT_FIELDS_ONLY", "NOT VERIFIED",
            "CALLER_SUPPLIED_NOT_VERIFIED" if decision is not None else "NOT VERIFIED",
            "CALLER_SUPPLIED_NOT_VERIFIED" if selected_decision.response else "NOT VERIFIED", "NOT VERIFIED",
        ]
        steps = tuple(InvestigationStep(number=i + 1, name=name, status=statuses[i],
                                       details=details[i], alert_ids=ids) for i, name in enumerate(names))
        return InvestigationReport(
            incident_id=incident_id, title=title if title is not None else f"Investigation case {incident_id}",
            alerts=rows, evidence_links=selected_links, decision=selected_decision, steps=steps,
            limitations=(
                "Selected alert inputs and caller-supplied references are not end-to-end runtime acceptance.",
                "Declared RUNTIME provenance is not proof of measured runtime or a PASS gate.",
                "Raw record hashes describe exact reader inputs, not automatic archive/PCAP/upstream identity verification.",
                "No PCAP, raw payload, source path, service inventory, compromise, CTI result or containment was invented.",
                "Source ATT&CK labels are not official mappings; analyst conclusions are not independently validated here.",
                "ECS timestamp authority, storage/query, full SIEM/E2E and release acceptance remain separate gates.",
            ),
        )
    except InvestigationError:
        raise
    except Exception:  # noqa: BLE001 - Never return input/validation content in errors.
        raise InvestigationError("INVESTIGATION_INPUT_REJECTED") from None
