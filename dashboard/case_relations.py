"""Pure relations over the console's already admitted retained-case snapshot.

This module does not discover or admit evidence, read a feed, call a model, or
query current telemetry. Shared addresses/rules describe relationships to inspect;
they are not an attribution, attack campaign, risk score, or new verdict.
"""
from __future__ import annotations

import re
from ipaddress import ip_address
from typing import Any

from analyzer.parsers.coordinates import parse_source_timestamp

SCOPE = "RETAINED_CASE_RELATIONSHIPS_ONLY"
HISTORY = "HISTORICAL_MEASURED"
_CASE_ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_BEHAVIOR_ID = re.compile(r"(Suricata|Snort|Wazuh):([1-9][0-9]{0,9})\Z")
_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"}


class CaseRelationError(ValueError):
    """The caller's historical projection is unavailable or inconsistent."""


class CaseRelationQueryError(CaseRelationError):
    """A requested local filter is malformed."""


class CaseRelationNotFound(CaseRelationError):
    """A well-formed filter has no registered source identity."""


def _need(value: bool) -> None:
    if not value:
        raise CaseRelationError("CASE_RELATIONS_UNAVAILABLE") from None


def _text(value: Any, maximum: int = 1024) -> str:
    _need(type(value) is str and 0 < len(value) <= maximum)
    return value


def _ip(value: Any) -> str:
    _need(type(value) is str and 0 < len(value) <= 64)
    try:
        return str(ip_address(value))
    except ValueError:
        raise CaseRelationError("CASE_RELATIONS_UNAVAILABLE") from None


def _timestamp(value: Any) -> str:
    _need(type(value) is str and 0 < len(value) <= 64)
    try:
        parse_source_timestamp(value)
    except (ValueError, TypeError):
        raise CaseRelationError("CASE_RELATIONS_UNAVAILABLE") from None
    return value


def _filters(asset: Any, behavior: Any, case_id: Any) -> dict:
    try:
        if asset is not None:
            if type(asset) is not str or not 0 < len(asset) <= 64:
                raise ValueError
            asset = str(ip_address(asset))
        if behavior is not None:
            if type(behavior) is not str or not _BEHAVIOR_ID.fullmatch(behavior):
                raise ValueError
            if int(behavior.split(":", 1)[1]) > 4294967295:
                raise ValueError
        if case_id is not None and (type(case_id) is not str or not _CASE_ID.fullmatch(case_id)):
            raise ValueError
    except (ValueError, TypeError):
        raise CaseRelationQueryError("CASE_RELATION_QUERY_INVALID") from None
    return {"asset": asset, "behavior": behavior, "case_id": case_id}


def _range(values: list[str]) -> tuple[str | None, str | None]:
    if not values:
        return None, None
    return (min(values, key=parse_source_timestamp), max(values, key=parse_source_timestamp))


def build_case_relations(snapshot: dict, *, asset: str | None = None,
                         behavior: str | None = None, case_id: str | None = None) -> dict:
    """Project only explicit safe leaves from one caller-revalidated snapshot.

    The full registered asset/behavior options remain stable during filtering.
    An anchor case selects *other* cases with an exact shared source, target, or
    engine/SID. Asset and behavior filters then intersect that related selection.
    """
    filters = _filters(asset, behavior, case_id)
    _need(type(snapshot) is dict and type(snapshot.get("cases")) is list and
          type(snapshot.get("alerts")) is list and len(snapshot["cases"]) <= 256 and
          len(snapshot["alerts"]) <= 4096)
    cases: dict[str, dict] = {}
    for source in snapshot["cases"]:
        _need(type(source) is dict and source.get("origin") == HISTORY and
              source.get("runtime_verified", False) is False)
        identity = _text(source.get("id"), 80)
        _need(bool(_CASE_ID.fullmatch(identity)) and identity not in cases and
              type(source.get("verdict")) is str and source["verdict"] in _VERDICTS and
              (source.get("classification_verdict") is None or
               (type(source["classification_verdict"]) is str and source["classification_verdict"] in _VERDICTS)))
        _need(source.get("analyst") is None or
              (type(source["analyst"]) is str and len(source["analyst"]) <= 4096))
        reasons = []
        if source.get("classification_verdict") == "FALSE_POSITIVE":
            reasons.append("CLASSIFICATION_REVIEW")
        if source["verdict"] == "UNRESOLVED":
            reasons.append("UNRESOLVED_VERDICT")
        if not source.get("analyst"):
            reasons.append("NO_ANALYST_RECORD")
        cases[identity] = {
            "id": identity, "title": _text(source.get("title"), 1024),
            "observed_at": _timestamp(source.get("observed_at")),
            "verdict": source["verdict"], "classification_verdict": source.get("classification_verdict"),
            "evidence_id": _text(source.get("evidence_id")), "alert_count": 0,
            "source_ips": set(), "destination_ips": set(), "behavior_ids": set(),
            "evidence_refs": [], "review_reasons": reasons, "relation_reasons": [],
        }
        _need(type(source.get("alert_count")) is int and 0 < source["alert_count"] <= 4096)

    alerts = []
    seen_alerts = set()
    assets: dict[str, dict] = {}
    behaviors: dict[str, dict] = {}
    for source in snapshot["alerts"]:
        _need(type(source) is dict and source.get("origin") == HISTORY and
              source.get("runtime_verified", False) is False)
        identity = _text(source.get("id"))
        bound = source.get("case_id")
        _need(identity not in seen_alerts and type(bound) is str and bound in cases)
        seen_alerts.add(identity)
        engine, sid, revision = source.get("engine"), source.get("sid"), source.get("rev")
        _need(type(engine) is str and engine in {"Suricata", "Snort", "Wazuh"} and type(sid) is int and
              0 < sid <= 4294967295 and type(revision) is int and 0 < revision <= 4294967295)
        signature = _text(source.get("signature"), 4096)
        timestamp = _timestamp(source.get("timestamp"))
        src, dst = _ip(source.get("src_ip")), _ip(source.get("dst_ip"))
        behavior_id = f"{engine}:{sid}"
        row = {"id": identity, "case_id": bound, "timestamp": timestamp,
               "src": src, "dst": dst, "behavior": behavior_id}
        alerts.append(row)
        target = cases[bound]
        target["alert_count"] += 1
        target["source_ips"].add(src)
        target["destination_ips"].add(dst)
        target["behavior_ids"].add(behavior_id)
        target["evidence_refs"].append(identity)
        for address in {src, dst}:
            value = assets.setdefault(address, {"ip": address, "source_cases": set(),
                "target_cases": set(), "cases": set(), "alerts": set(), "timestamps": []})
            value["cases"].add(bound)
            value["alerts"].add(identity)
            value["timestamps"].append(timestamp)
            if address == src:
                value["source_cases"].add(bound)
            if address == dst:
                value["target_cases"].add(bound)
        value = behaviors.setdefault(behavior_id, {"id": behavior_id, "engine": engine,
            "sid": sid, "label": signature, "label_at": timestamp, "revisions": set(),
            "cases": set(), "alerts": set(), "timestamps": []})
        if (parse_source_timestamp(timestamp), signature) > (parse_source_timestamp(value["label_at"]), value["label"]):
            value.update(label=signature, label_at=timestamp)
        value["revisions"].add(revision)
        value["cases"].add(bound)
        value["alerts"].add(identity)
        value["timestamps"].append(timestamp)

    for source in snapshot["cases"]:
        target = cases[source["id"]]
        _need(target["alert_count"] == source["alert_count"])
        for key in ("source_ips", "destination_ips", "behavior_ids"):
            target[key] = sorted(target[key])
        target["evidence_refs"] = [target["evidence_id"], *sorted(target["evidence_refs"])]
        target["evidence_refs"] = list(dict.fromkeys(target["evidence_refs"]))

    if ((filters["asset"] is not None and filters["asset"] not in assets) or
            (filters["behavior"] is not None and filters["behavior"] not in behaviors) or
            (filters["case_id"] is not None and filters["case_id"] not in cases)):
        raise CaseRelationNotFound("CASE_RELATION_NOT_FOUND") from None

    selected = []
    anchor = cases[filters["case_id"]] if filters["case_id"] is not None else None
    for target in cases.values():
        if filters["asset"] is not None and filters["asset"] not in [*target["source_ips"], *target["destination_ips"]]:
            continue
        if filters["behavior"] is not None and filters["behavior"] not in target["behavior_ids"]:
            continue
        if anchor is not None:
            if target["id"] == anchor["id"]:
                continue
            for key, code in (("source_ips", "SAME_SOURCE"), ("destination_ips", "SAME_DESTINATION"),
                              ("behavior_ids", "SAME_BEHAVIOR")):
                if set(target[key]) & set(anchor[key]):
                    target["relation_reasons"].append(code)
            if not target["relation_reasons"]:
                continue
        selected.append(target)
    selected.sort(key=lambda row: row["id"])
    selected.sort(key=lambda row: parse_source_timestamp(row["observed_at"]), reverse=True)
    selected_ids = {row["id"] for row in selected}
    matched_alerts = [row for row in alerts if row["case_id"] in selected_ids]
    first, last = _range([row["timestamp"] for row in matched_alerts])

    asset_options = []
    for address, value in sorted(assets.items()):
        start, end = _range(value["timestamps"])
        asset_options.append({"ip": address, "source_case_count": len(value["source_cases"]),
            "target_case_count": len(value["target_cases"]), "case_count": len(value["cases"]),
            "alert_count": len(value["alerts"]), "first_seen": start, "last_seen": end})
    behavior_options = []
    for identity, value in sorted(behaviors.items()):
        start, end = _range(value["timestamps"])
        behavior_options.append({"id": identity, "engine": value["engine"], "sid": value["sid"],
            "label": value["label"], "revisions": sorted(value["revisions"]),
            "case_count": len(value["cases"]), "alert_count": len(value["alerts"]),
            "first_seen": start, "last_seen": end})
    return {
        "scope": SCOPE, "origin": HISTORY, "model_executed": False, "runtime_verified": False,
        "filters": filters,
        "coverage": {"registered_case_count": len(cases), "registered_alert_count": len(alerts),
            "matched_case_count": len(selected), "matched_alert_count": len(matched_alerts),
            "window_start": first, "window_end": last, "basis": "REGISTERED_RETAINED_CASES_ONLY"},
        "assets": asset_options, "behaviors": behavior_options, "cases": selected,
        "limitations": [
            "명시 등록된 보존 실측 사건과 선택 경보만 연결합니다. 현재 수집이나 전체 관측창의 집계가 아닙니다.",
            "필터는 사건 단위이며 일치한 사건에 결속된 선택 경보 수를 함께 셉니다.",
            "같은 출발지·대상 자산·탐지 규칙은 조사할 관계이며 동일 공격·공격 주체를 뜻하지 않습니다.",
            "검토 이유는 기존 판정·분류·분석가 기록의 상태이며 위험 점수나 새 판정이 아닙니다.",
        ],
    }
