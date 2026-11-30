"""Bound retained observation context to explicit registered SOC candidates.

Pure presentation over caller-selected work/registry/case snapshots. No source,
model, registry, clock, file, service, evidence or operational action is invoked.
Address matching is a registration candidate, never current identity proof.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from ipaddress import IPv4Address

from dashboard.asset_kev import _InvalidInput, _LimitExceeded, _source_links
from dashboard.auth_observations import CORRELATION_RULES, RULE_OUTCOMES
from dashboard.collection_logs import _safe
from dashboard.elk_observations import SCOPE as ELK_SCOPE
from dashboard.elk_observations import validate_elk_native
from dashboard.integrated_assets import IntegratedAssetError, canonical_sha256
from dashboard.investigation_handoff import elk_observation_guidance
from dashboard.investigation_timeline import retained_observation_references
from dashboard.investigation_work import WorkUnavailable, _context, _work_id

SCOPE = "OBSERVATION_INVESTIGATION_INTELLIGENCE_ONLY"
MATCH_BASIS = "REGISTERED_SOC_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY_PROOF"
_ORIGINS = {"HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED", "MIXED"}
_ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"}
CANARY_SCOPE = "RETAINED_GATEWAY_CANARY_METADATA_ONLY"


class ObservationIntelligenceUnavailable(ValueError):
    """Fixed error without private source content."""


def _need(condition):
    if not condition:
        raise ObservationIntelligenceUnavailable("OBSERVATION_INTELLIGENCE_UNAVAILABLE")


def _utc(value):
    _need(type(value) is str and len(value) <= 64)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() is not None)
    return parsed.astimezone(UTC)


def _stamp(value):
    return _utc(value).isoformat().replace("+00:00", "Z") if value is not None else None


def _address(value):
    if value is None:
        return None
    _need(type(value) is str)
    return str(IPv4Address(value))


def _identifier(value, maximum=128):
    _need(type(value) is str and 0 < len(value) <= maximum and _safe(value, maximum) == value and
          re.fullmatch(r"[A-Za-z0-9_.:-]+", value))
    return value


def _port(value):
    if value is None:
        return None
    _need(type(value) is int or type(value) is str and re.fullmatch(r"[0-9]{1,5}", value))
    port = int(value)
    _need(0 <= port <= 65535)
    return port


def _rule_number(value):
    if value is None:
        return None
    _need(type(value) is int or type(value) is str and re.fullmatch(r"[0-9]{1,10}", value))
    number = int(value)
    _need(0 < number <= 2**32 - 1)
    return str(number)


def _source(source, asset_id, status, reason):
    return {"source": source, "asset_id": asset_id, "status": status, "reason": reason}


def _observation(context):
    facts, native = context["native_facts"], context["native_facts"].get("observation")
    _need(type(native) is dict)
    service = native.get("source_scope") == "MANAGER_WEB_ACCESS_METADATA_ONLY"
    if service:
        _need(native.get("index") is None and native.get("document_id") is None and
              native.get("identity_basis") == "MANAGER_EVENT_AND_SOURCE_IDENTITY" and
              native.get("agent_id") == "002" and native.get("agent_name") == "soc-victim" and
              native.get("rule_id") == "100130" and native.get("location") == "journald" and
              native.get("decoder") == "soc-lab-python-http" and
              native.get("http_method") in ("GET", "HEAD") and
              type(native.get("http_status")) is int and 100 <= native["http_status"] <= 599 and
              native.get("timestamp") is None)
        projected = {"index": None, "document_id": None,
                     "manager_alert_id": _identifier(native.get("manager_alert_id")),
                     "manager_name": _identifier(native.get("manager_name")),
                     "source_scope": native["source_scope"], "identity_basis": native["identity_basis"],
                     "location": "journald", "decoder": "soc-lab-python-http",
                     "http_method": native["http_method"], "http_status": native["http_status"],
                     "agent_ip": _address(native.get("agent_ip"))}
    elif native.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY":
        outcomes = RULE_OUTCOMES
        _need(native.get("index") is None and native.get("document_id") is None and
              native.get("timestamp") is None and native.get("agent_id") == "002" and
              native.get("agent_name") == "soc-victim" and native.get("location") == "/var/log/auth.log" and
              native.get("decoder") == "sshd" and native.get("rule_id") in outcomes and
              native.get("identity_basis") == "MANAGER_EVENT_AND_SOURCE_IDENTITY" and
              native.get("outcome_authority") == "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT")
        level, outcome = outcomes[native["rule_id"]]
        _need(type(native.get("native_level")) is int and native["native_level"] == level and
              native.get("auth_outcome") == outcome and
              (native.get("user_ref") is None or type(native["user_ref"]) is str and
               re.fullmatch(r"user-sha256:[a-f0-9]{64}", native["user_ref"])))
        projected = {"index": None, "document_id": None,
                     "manager_alert_id": _identifier(native.get("manager_alert_id")),
                     "manager_name": _identifier(native.get("manager_name")),
                     "source_scope": native["source_scope"], "identity_basis": native["identity_basis"],
                     "location": "/var/log/auth.log", "decoder": "sshd", "auth_outcome": outcome,
                     "outcome_authority": native["outcome_authority"], "user_ref": native.get("user_ref"),
                     "agent_ip": _address(native.get("agent_ip"))}
    elif native.get("signature") in {"AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"}:
        checked = native["signature"] == "AI_DECEPTION_CANARY_CHECKED"
        _need(set(native) == {"manager_alert_id", "manager_timestamp", "rule_id", "native_level", "signature",
            "timestamp", "synthetic_marker_present", "unknown_marker_present", "source_review", "counts_as_accepted_alert"} and
            native["timestamp"] is None and native["source_review"] == "NOT_VERIFIED" and
            native["counts_as_accepted_alert"] is False and native["rule_id"] == ("100135" if checked else "100136") and
            type(native["native_level"]) is int and native["native_level"] == (3 if checked else 10) and
            type(facts.get("canary_sha256")) is str and _HASH.fullmatch(facts["canary_sha256"]) and
            (facts.get("model_executed") is None or type(facts.get("model_executed")) is bool))
        projected = {"source_scope": CANARY_SCOPE, "index": None, "document_id": None,
                     "manager_alert_id": _identifier(native["manager_alert_id"]),
                     "canary_sha256": facts["canary_sha256"], "model_executed": facts.get("model_executed")}
    elif native.get("source_scope") == ELK_SCOPE:
        checked = validate_elk_native(native)
        projected = {key: checked[key] for key in ("source_scope", "identity_basis", "index", "document_id",
            "manager_alert_id", "event_id", "source_binding_id", "profile_sha256", "source_record_sha256",
            "source_declared_provenance", "ingest_mode", "elk_ingested_at", "manager_name")}
    else:
        # Preserve the original receipt projection and all existing cache hashes.
        _need(native.get("source_scope") is None)
        projected = {key: _identifier(native.get(key)) for key in ("index", "document_id", "manager_alert_id")}
    projected.update({key: _safe(native.get(key), 128) for key in
                      ("agent_id", "agent_name", "rule_id", "protocol")})
    projected.update({key: _rule_number(native.get(key)) for key in ("sid", "rev")})
    for key in ("synthetic_marker_present", "unknown_marker_present"):
        marker = native.get(key)
        _need(marker is None or type(marker) is bool)
        projected[key] = marker
    _need((projected.get("source_scope") == CANARY_SCOPE or projected["agent_id"] is not None) and projected["rule_id"] is not None)
    signature = _safe(native.get("signature"), 2048)
    _need(type(native.get("signature_withheld", False)) is bool)
    level = native.get("native_level")
    _need(level is None or type(level) is int and 0 <= level <= 16)
    projected.update(subject_id=context["subject_id"], timestamp=_stamp(native.get("timestamp")),
                     manager_timestamp=_stamp(native.get("manager_timestamp")),
                     received_at_utc=_stamp(facts["observed_at_utc"]), native_level=level,
                     signature=signature, signature_withheld=native.get("signature_withheld", False) or
                     native.get("signature") is not None and signature is None,
                     src_ip=_address(native.get("src_ip")), dst_ip=_address(native.get("dst_ip")),
                     src_port=_port(native.get("src_port")), dst_port=_port(native.get("dst_port")),
                     source_review="NOT_VERIFIED", counts_as_accepted_alert=False,
                     incident_verdict="UNRESOLVED", reference_ids=["O1"])
    if native.get("source_scope") == ELK_SCOPE and "detection_coordinates_contract" in native:
        projected.update({key: native[key] for key in ("timestamp", "sid", "rev", "detection_coordinates_contract")})
    return projected


def _kev(detail, cves, reference):
    empty = {"status": "SOURCE_NOT_PROVIDED", "rows": [], "reference_ids": []}
    external = detail.get("external_intelligence", {})
    if type(external) is not dict:
        return {**empty, "status": "UNAVAILABLE"}
    annotation = external.get("kev")
    if annotation is None:
        return empty
    if (type(annotation) is not dict or annotation.get("status") != "AVAILABLE" or
            annotation.get("asset_id") != detail["asset"]["id"] or
            annotation.get("source_context_sha256") != detail["context_sha256"] or
            type(annotation.get("reference_sha256")) is not str or
            not _HASH.fullmatch(annotation["reference_sha256"])):
        return {**empty, "status": "UNAVAILABLE"}
    rows = annotation.get("rows")
    if type(rows) is not list or len(rows) > 512:
        return {**empty, "status": "UNAVAILABLE"}
    selected = []
    for row in rows:
        if (type(row) is not dict or row.get("catalog_membership") not in
                {"IN_CATALOG", "NOT_LISTED_IN_THIS_SNAPSHOT"}):
            return {**empty, "status": "UNAVAILABLE"}
        if row.get("cve_id") in cves:
            selected.append({"cve_id": row["cve_id"], "catalog_membership": row["catalog_membership"]})
    if not selected:
        return empty
    ref = reference("EXTERNAL_KEV_REFERENCE", "기존 고정 KEV 참고 주석", annotation["reference_sha256"],
                    "EXISTING_ASSET_KEV_REFERENCE", "공개 목록 참고자료이며 현재 자산 영향·침해 판정이 아닙니다.")
    return {"status": "AVAILABLE", "rows": selected[:32], "reference_ids": [ref]}


def _asset(detail, matches, reference):
    asset = detail.get("asset")
    _need(type(asset) is dict and type(asset.get("id")) is str and _ID.fullmatch(asset["id"]) and
          type(detail.get("context_sha256")) is str and _HASH.fullmatch(detail["context_sha256"]) and
          detail.get("origin_filter") == "all" and detail.get("origin") in _ORIGINS)
    identity = asset["id"]
    ref = reference("REGISTERED_ASSET_CONTEXT", _safe(asset.get("label"), 256) or "등록 자산",
                    detail["context_sha256"], "EXISTING_ASSET_REGISTRY_CONTEXT",
                    "등록 SOC 주소 후보 " + identity + ": " + ", ".join(row["address"] for row in matches) +
                    "; 현재 자산 신원·노출·영향을 증명하지 않습니다.")
    findings = detail.get("vulnerability_findings", [])
    _need(type(findings) is list and len(findings) <= 512)
    projected = []
    for row in findings[:16]:
        _need(type(row) is dict and row.get("origin") in _ORIGINS - {"MIXED"})
        projected.append({**{key: _safe(row.get(key), 160) for key in
                              ("finding_id", "vulnerability_id", "severity", "vulnerability_verdict", "manual_verdict")},
                          "origin": row["origin"], "reference_ids": [ref]})
    try:
        links, _ = _source_links(detail)
        cves, vulnerability_status = sorted(links)[:32], "AVAILABLE" if links or findings else "SOURCE_NOT_PROVIDED"
    except (_InvalidInput, _LimitExceeded, IntegratedAssetError, KeyError, TypeError, ValueError):
        cves, vulnerability_status = [], "UNAVAILABLE"
    kev = _kev(detail, cves, reference)
    statuses = [_source("VULNERABILITY", identity, vulnerability_status,
                        "RETAINED_SOURCE_ROWS_ONLY" if vulnerability_status == "AVAILABLE" else
                        "SOURCE_NOT_PROVIDED" if vulnerability_status == "SOURCE_NOT_PROVIDED" else "SOURCE_INVALID"),
                _source("KEV", identity, kev["status"],
                        "EXISTING_PUBLIC_REFERENCE_ONLY" if kev["status"] == "AVAILABLE" else
                        "SOURCE_NOT_PROVIDED" if kev["status"] == "SOURCE_NOT_PROVIDED" else "REFERENCE_UNAVAILABLE")]
    return {"asset_id": identity, "label": _safe(asset.get("label"), 256) or "등록 자산",
            "origin": detail["origin"], "source_context_sha256": detail["context_sha256"],
            "match_basis": MATCH_BASIS, "matched_addresses": matches, "reference_ids": [ref],
            "status": "REGISTERED_CONTEXT_ONLY", "vulnerability_findings": projected,
            "cves": cves, "kev": kev}, statuses


def build_observation_intelligence(work: dict, *, asset_details: list[dict],
                                   related_cases: list[dict], now: datetime) -> dict:
    """Project bounded source context, keeping unreviewed and historical scopes."""
    try:
        _need(type(work) is dict and type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None)
        context = _context(work.get("context"))
        _need(context["subject_type"] == "observation" and type(work.get("revision")) is int and
              work["revision"] > 0 and type(work.get("actions_created")) is int and work["actions_created"] == 0 and
              work.get("approval_requests") == [] and work.get("verdict_changed") is False and
              work.get("case_verdict_changed") is False and work.get("knowledge_promoted") is False)
        _work_id(work.get("work_id"))
        _need(type(asset_details) is list and len(asset_details) <= 256 and
              type(related_cases) is list and len(related_cases) <= 512)
        observation = _observation(context)
        references, counts = [], {}

        def reference(kind, label, digest, hash_scope, text):
            prefix = {"SELECTED_OBSERVATION": "O", "REGISTERED_ASSET_CONTEXT": "A",
                      "RELATED_HISTORICAL_CASE": "R", "EXTERNAL_KEV_REFERENCE": "K"}[kind]
            counts[prefix] = counts.get(prefix, 0) + 1
            _need(len(references) < 32)
            identity = prefix + str(counts[prefix])
            references.append({"id": identity, "kind": kind, "label": _safe(label, 256) or "선택 자료",
                               "sha256": digest, "hash_scope": hash_scope,
                               "text": _safe(text, 2048) or "선택 자료의 설명은 길이·민감정보 제한으로 표시하지 않습니다."})
            return identity

        reference("SELECTED_OBSERVATION", "접수 당시 미검토 관측", context["source_context_sha256"],
                  "WORK_RETAINED_OBSERVATION_CONTEXT",
                  "수신 규칙 " + (observation["rule_id"] or "미확인") + "; Agent " +
                  (observation["agent_name"] or observation["agent_id"] or "미제공") + "; 원 시각 " +
                  (observation["timestamp"] or observation["manager_timestamp"] or "미확인") + "; " +
                  (_safe(observation["signature"], 512) or "설명 미제공") + ". 원천 미검토이며 침해는 미확인입니다.")
        service = observation.get("source_scope") == "MANAGER_WEB_ACCESS_METADATA_ONLY"
        authentication = observation.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY"
        elk_source = observation.get("source_scope") == ELK_SCOPE
        canary = observation.get("source_scope") == CANARY_SCOPE
        if canary:
            references[0]["label"] = "Canary 출력 경계 · 보존 감사 메타데이터"
            references[0]["text"] = ("보존 이벤트 " + observation["signature"] + "; Wazuh 규칙 " + observation["rule_id"] +
                "; Manager 경보 " + observation["manager_alert_id"] + "; Manager 기록 시각 " +
                (observation["manager_timestamp"] or "미제공") + "; 요청별 합성 경계 표식 SHA256 " + observation["canary_sha256"] +
                "; 모델 실행 감사 기록 " + ("true" if observation["model_executed"] is True else "false" if observation["model_executed"] is False else "미제공") +
                ". Agent·주소·자산·HTTP 상태·현재 모델 실행은 이 보존 맥락에서 입증하지 않습니다. 실제 비밀 유출·침해·조치 승인이 아닙니다.")
        if elk_source:
            references[0]["label"] = "ELK metadata 사본 · 접수 당시 미검토 관측"
            coordinates = context["native_facts"]["observation"].get("detection_coordinates_contract")
            coordinate_text = ("; EVE 원천 기록 시각 " + (observation["timestamp"] or "미제공") +
                "; 원천 SID/rev " + (str(observation["sid"]) if observation["sid"] is not None else "미제공") + "/" +
                (str(observation["rev"]) if observation["rev"] is not None else "미제공") +
                ". 좌표는 원천 기록 metadata이며 패킷·신원·실측 승인을 인증하지 않습니다. 원문·원 Manager ID·서명·PCAP는 미제공입니다. "
                if coordinates else ". 실제 네트워크 발생시각·Manager alert ID·원문·SID/rev·서명·PCAP는 미제공입니다. ")
            references[0]["text"] = ("Elasticsearch 선택 사본의 Wazuh 규칙 " + observation["rule_id"] +
                "; Manager 경보 기록 시각 " + observation["manager_timestamp"] +
                "; ELK 수신 시각 " + observation["elk_ingested_at"] +
                "; 선언 출처 " + observation["source_declared_provenance"] +
                coordinate_text +
                "Wazuh Indexer 문서·원천 실측 승인·현재 신원·침해 판정으로 승격하지 않습니다.")
        if authentication:
            references[0]["text"] = ("Wazuh 인증 분류 규칙 " + observation["rule_id"] +
                "; Agent " + (observation["agent_name"] or observation["agent_id"]) +
                "; Manager 기록 시각 " + (observation["manager_timestamp"] or "미제공") +
                "; 발생 시각·목적 IP·탐지 서명은 미제공입니다. Agent 등록 주소와 decoder는 각각 별도 필드이며 "
                "침해·계정 신원 판정이 아닙니다.")
        if service:
            references[0]["text"] += (
                " Manager 수신 " + observation["manager_timestamp"] + "; HTTP metadata " +
                observation["http_method"] + "/" + str(observation["http_status"]) +
                ". 발생 시각·URL·원문·Indexer 문서는 제공하지 않습니다. 서비스 침해나 SQL 실행 근거가 아닙니다.")
        if authentication:
            references[0]["text"] += (
                " SSH 인증의 Wazuh 분류 " + observation["auth_outcome"] +
                ". 호스트 인증 기록의 분류이며 TCP 연결·무차별 대입·현재 침해 판정과 별도입니다."
                " 계정은 원천 범위 SHA 가명이고 원문·발생 시각·Indexer 문서는 제공하지 않습니다.")
            if observation["rule_id"] in CORRELATION_RULES:
                references[0]["text"] += (
                    " 이 규칙은 Manager의 반복 실패 상관 분류입니다. 로그 사본·상관 시간창·같은 소스 조건과 실제 SSH 요청 수는 별도 대조해야 합니다.")
        assets, statuses, bound_cases, seen_assets, seen_addresses = [], [], {}, set(), set()
        for detail in asset_details:
            _need(type(detail) is dict and type(detail.get("bindings")) is list and len(detail["bindings"]) <= 512)
            matches = []
            for binding in detail["bindings"]:
                _need(type(binding) is dict)
                if binding.get("producer") != "soc":
                    continue
                try:
                    address = _address(binding.get("source_asset_id"))
                except (ValueError, TypeError):
                    continue
                for field in (("src_ip", "dst_ip", "agent_ip") if service or authentication else ("src_ip", "dst_ip")):
                    if address is not None and observation[field] == address:
                        matches.append({"address": address, "observation_field": field})
            if not matches:
                continue
            matched, asset_statuses = _asset(detail, matches, reference)
            _need(matched["asset_id"] not in seen_assets and len(assets) < 8)
            addresses = {row["address"] for row in matches}
            _need(not addresses & seen_addresses)
            seen_assets.add(matched["asset_id"])
            seen_addresses.update(addresses)
            assets.append(matched)
            statuses.extend([_source("ASSET_BINDING", matched["asset_id"], "AVAILABLE", "REGISTERED_SOC_ADDRESS_CANDIDATE"),
                             *asset_statuses])
            _need(type(detail.get("soc_cases")) is list and len(detail["soc_cases"]) <= 512)
            for case in detail["soc_cases"]:
                _need(type(case) is dict)
                if case.get("origin") == "HISTORICAL_MEASURED" and type(case.get("case_id")) is str:
                    bound_cases.setdefault(case["case_id"], []).append(matched["asset_id"])
        historical = []
        seen_cases = set()
        for case in related_cases:
            _need(type(case) is dict)
            identity = case.get("id")
            if (type(identity) is not str or identity not in bound_cases or
                    not _ID.fullmatch(identity) or case.get("origin") != "HISTORICAL_MEASURED"):
                continue
            _need(identity not in seen_cases and case.get("verdict") in _VERDICTS and
                  case.get("classification_verdict") in _VERDICTS | {None})
            seen_cases.add(identity)
            stamp = _stamp(case.get("observed_at"))
            if stamp is None or _utc(stamp) > now.astimezone(UTC):
                continue
            historical.append({"case_id": identity, "title": _safe(case.get("title"), 256) or "보존 사례",
                               "observed_at": stamp, "origin": "HISTORICAL_MEASURED", "verdict": case["verdict"],
                               "classification_verdict": case.get("classification_verdict"),
                               "evidence_id": _safe(case.get("evidence_id"), 128),
                               "asset_ids": sorted(set(bound_cases[identity])),
                               "scope": "HISTORICAL_REFERENCE_NOT_CURRENT_ATTRIBUTION"})
        historical.sort(key=lambda row: (_utc(row["observed_at"]), row["case_id"]), reverse=True)
        for case in historical[:3]:
            case["reference_ids"] = [reference("RELATED_HISTORICAL_CASE", case["title"], canonical_sha256(case),
                                               "SELECTED_HISTORICAL_CASE_PROJECTION",
                                               "과거 사례 " + case["case_id"] + "; 시각 " + case["observed_at"] +
                                               "; 당시 판정 " + case["verdict"] + ". 같은 공격·현재 영향의 근거가 아닙니다.")]
        statuses.insert(0, _source("OBSERVATION", None, "AVAILABLE", "RETAINED_UNREVIEWED_WORK_SNAPSHOT"))
        if not assets:
            statuses.append(_source("ASSET_BINDING", None, "SOURCE_NOT_PROVIDED", "NO_EXPLICIT_SOC_ADDRESS_MATCH"))
        statuses.append(_source("RELATED_CASES", None, "AVAILABLE" if historical else "SOURCE_NOT_PROVIDED",
                                "EXACT_REGISTERED_CASE_IDS_ONLY" if historical else "NO_BOUND_HISTORICAL_CASE"))
        unknowns = [
            {"id": "source-review", "text": "접수 관측의 원천 검토·실제 침해 여부는 미확인입니다.", "reference_ids": ["O1"]},
            {"id": "current-identity", "text": "등록 SOC 주소 일치는 후보 연결입니다. 현재 자산 신원·관측 시각의 일치는 별도 근거가 필요합니다.",
             "reference_ids": [row["reference_ids"][0] for row in assets] or ["O1"]},
            {"id": "asset-impact", "text": "현재 제품·버전·노출·자산 영향은 미확인입니다. 취약점/CVE/KEV 미제공은 안전 판정이 아닙니다.",
             "reference_ids": [row["reference_ids"][0] for row in assets] or ["O1"]},
            {"id": "historical-scope", "text": "연결된 과거 사건의 행위·판정은 현재 관측에 전이하지 않습니다.", "reference_ids": ["O1"]},
            {"id": "bounded-source-scope", "text": "선택 자료만 표시합니다. 자산별 취약점 상세는 최대16개, CVE·KEV는32개, 과거 사례는 전체에서 최대3개이며 전체 안전 평가가 아닙니다.",
             "reference_ids": [row["reference_ids"][0] for row in assets] or ["O1"]},
        ]
        questions = [
            {"id": "identify-observation", "text": "이 규칙과 통신 방향은 어떤 동작을 관측했으며 원천 미검토 항목은 무엇인가요?", "reference_ids": ["O1"]},
            {"id": "confirm-asset", "text": "등록 주소 후보가 관측 시각의 같은 자산인지 어떤 명시적 신원 근거로 확인할 수 있나요?",
             "reference_ids": ["O1", *[row["reference_ids"][0] for row in assets]]},
            {"id": "check-impact", "text": "이 자산의 실제 제품·버전·서비스 노출과 관측된 영향 근거가 있나요? 없다면 미확인으로 남깁니다.",
             "reference_ids": [row["reference_ids"][0] for row in assets] or ["O1"]},
        ]
        if canary:
            unknowns = [{"id": "canary-scope", "text": "보존된 출력 경계 metadata입니다. 원천 승인·실제 비밀 유출·서비스 침해·현재 모델 상태는 미확인입니다.", "reference_ids": ["O1"]},
                        {"id": "canary-transport", "text": "HTTP 차단·클라이언트 미노출·실제 모델 실행·Elasticsearch 저장은 요청별 별도 근거로 확인해야 합니다. 이 metadata만으로 확정하지 않습니다.", "reference_ids": ["O1"]},
                        {"id": "canary-identity", "text": "Agent·통신 주소가 제공되지 않아 자산·CVE·KEV를 연결하지 않았습니다. 미제공은 안전 판정이 아닙니다.", "reference_ids": ["O1"]}]
            questions = [{"id": "canary-boundary", "text": "이 요청의 Canary 검사 통과 또는 탐지가 어떤 출력 경계를 관측했나요? 실제 비밀 유출과 분리해 판단합니다.", "reference_ids": ["O1"]},
                         {"id": "canary-evidence", "text": "같은 요청 ID·Canary 해시의 HTTP 상태·클라이언트 미노출·FINAL 감사·모델 실행 영수증·Manager·ELK 기록을 대조할 수 있나요?", "reference_ids": ["O1"]},
                         {"id": "canary-response", "text": "정상 질문 오차단 여부와 대응 권고를 검토했나요? 운영 조치·AI 초안 채택·분석가 결론은 각각 별도로 기록합니다.", "reference_ids": ["O1"]}]
        if service:
            unknowns.append({"id": "service-source-scope",
                             "text": "Manager 웹 로그 metadata만 보존했습니다. 발생 시각·URL·원문·Indexer 문서·서비스/DB 처리 결과는 미확인입니다.",
                             "reference_ids": ["O1"]})
            questions[0]["text"] = "이 Agent의 웹 로그 메서드·응답 코드와 요청자 주소는 어떤 서비스 동작을 기록했나요? 원문·처리 결과가 없는 한계도 구분합니다."
        if authentication:
            unknowns.append({"id": "authentication-source-scope",
                             "text": "SUCCESS/FAILURE는 Wazuh sshd 규칙의 분류입니다. 실제 계정 신원·행위 의도·무차별 대입·침해는 미확인이며 TCP 관측으로 대체하지 않습니다.",
                             "reference_ids": ["O1"]})
            if observation["rule_id"] in CORRELATION_RULES:
                unknowns.append({"id": "authentication-correlation-scope",
                    "text": "5712/5720/5763의 빈도는 실제 인증 요청 횟수가 아닙니다. 중복 제거 후에도 한 요청이 서로 다른 SSH 로그를 남길 수 있습니다. auth.log와 journald 중복·상관 시간창·같은 소스·별도 실행 기록을 대조해야 합니다.",
                    "reference_ids": ["O1"]})
            questions[0]["text"] = "같은 호스트·요청자·계정 가명의 정상/실패 기록과 해당 Wazuh 분류가 일치하나요? 허가된 시험과 실제 침해를 구분할 근거가 있나요?"
        if elk_source:
            unknowns.append({"id": "elk-source-scope", "reference_ids": ["O1"],
                "text": ("ELK 수신 metadata 사본의 EVE 좌표는 원천 기록값입니다. Manager 기록·ELK 수신·조회 시각과 구분하며 원문·원 Manager ID·서명·PCAP·원천 승인·침해는 미확인입니다."
                         if context["native_facts"]["observation"].get("detection_coordinates_contract") else
                         "ELK 수신 metadata 사본입니다. Manager 기록·ELK 수신·조회 시각은 별개이며 네트워크 발생시각은 미제공입니다. 원문·원 Manager ID·SID·PCAP·원천 승인·침해는 미확인입니다.")})
            questions[0]["text"] = "이 source binding·원 레코드 해시·Agent·Wazuh 규칙은 어떤 자료를 가리키나요? Manager 기록 시각과 ELK 수신 시각 및 미제공 근거를 구분해 확인합니다."
            guidance = elk_observation_guidance(context, context["native_facts"]["observation"])
            if guidance is not None:
                questions = [{"id": "elk-" + guidance["kind"] + "-" + str(number),
                    "text": text, "reference_ids": ["O1"]} for number, text in enumerate(guidance["questions"], 1)]
                unknowns.append({"id": "elk-rule-guidance-scope", "reference_ids": ["O1"],
                    "text": "다음 질문은 로컬 규칙 ID·Agent·level에 맞춘 조사 안내입니다. 수집 사본이 제공하지 않는 동작·서명·인증 결과·실제 영향을 확정한 분류가 아닙니다."})
        retained = retained_observation_references(work) if elk_source else None
        if retained is not None:
            _need(len(references) < 17)
            text = "별도 등록 관측의 보존 선택입니다. 현재 원천·같은 사건·인과·침해는 미확인이고 분석가 결론은 포함하지 않습니다. " + "; ".join(
                "업무 " + row["work_id"] + " 개정 " + str(row["work_revision"]) + ", 출처 " + row["source_origin"] +
                ", 원천 시각 " + (row["source_timestamp"] or "미제공") + ", SID/rev " +
                str(row["metadata"].get("sid", "미제공")) + "/" + str(row["metadata"].get("rev", "미제공"))
                for row in retained["members"])
            _need(len(text) <= 2048)
            references.append({"id": "T1", "kind": "RELATED_REGISTERED_OBSERVATIONS",
                "label": "명시 저장한 관련 관측 · 현재 원천 미재조회", "sha256": canonical_sha256(retained),
                "hash_scope": "WORK_RETAINED_OBSERVATION_COMPARISON", "text": text})
            unknowns.append({"id": "retained-comparison-scope", "reference_ids": ["O1", "T1"],
                "text": "T1은 저장된 선택 개정의 별도 관측입니다. 현재 원천·같은 사건·인과·침해·분석가 결론을 입증하지 않습니다."})
        binding = {"scope": SCOPE, "observation_id": context["subject_id"],
                   "observation_context_sha256": context["source_context_sha256"],
                   "observation": observation, "assets": assets, "related_cases": historical[:3],
                   "source_status": statuses, "unknowns": unknowns, "next_questions": questions, "references": references}
        if retained is not None:
            binding["retained_observation_comparison"] = retained
        return {"schema_version": 1, **binding, "status": "AVAILABLE" if assets else "PARTIAL",
                "generated_at_utc": now.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                "work_id": work["work_id"], "work_revision": work["revision"],
                "context_sha256": canonical_sha256(binding), "source_review": "NOT_VERIFIED",
                "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED",
                "model_calls": 0, "actions_created": 0, "approval_requests": []}
    except (WorkUnavailable, IntegratedAssetError, ValueError, TypeError, KeyError, OverflowError):
        raise ObservationIntelligenceUnavailable("OBSERVATION_INTELLIGENCE_UNAVAILABLE") from None
