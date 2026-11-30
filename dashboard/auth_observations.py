"""Cache-only SSH authentication classifications, separate from compromise.

Input comes from the fixed Manager scalar projection. Native usernames never
leave that projection: user_ref is a source-bound pseudonym, not identity proof
or dictionary-resistant anonymization. No source, service or model is called.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from dashboard.service_observations import _address, _digest, _iso, _utc

SCOPE = "MANAGER_SSH_AUTH_METADATA_ONLY"
IDENTITY_BASIS = "MANAGER_EVENT_AND_SOURCE_IDENTITY"
OUTCOME_AUTHORITY = "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT"
RULES_SOURCE_SHA256 = "4c360a2693ded4dc272ff91d83e411a674bb185b52b7b6b480f81afe71b3b430"
RULE_OUTCOMES = {"5710": (5, "FAILURE"), "5712": (10, "FAILURE"), "5715": (3, "SUCCESS"),
                 "5716": (5, "FAILURE"), "5720": (10, "FAILURE"), "5760": (5, "FAILURE"), "5763": (10, "FAILURE")}
CORRELATION_RULES = frozenset({"5712", "5720", "5763"})
RAW_KEYS = frozenset({"manager_name", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "location",
                      "decoder", "rule_id", "native_level", "auth_outcome", "user_ref", "src_ip", "src_port", "manager_timestamp"})
PUBLIC_KEYS = RAW_KEYS | {"id", "source_scope", "identity_basis", "outcome_authority", "timestamp", "index", "document_id",
                          "source_review", "counts_as_accepted_alert", "incident_verdict"}
_LIMITATIONS = [
    "Manager alerts.json 마지막64KiB의 최대20행에서 고정 Victim auth.log/sshd 자료만 선택합니다. 최근 반복 실패 상관 최대3행을 우선 보존하고 나머지는 최근 행입니다.",
    "조회 전15분의 Manager 수신 시각이며 원 인증 발생 시각·PCAP·Indexer 문서 연결은 제공되지 않았습니다.",
    "SUCCESS/FAILURE는 고정 Wazuh sshd 규칙과 메시지 형식의 분류입니다. 단일 실패가 brute force·침해라는 판정은 아닙니다.",
    "5710은 존재하지 않는 사용자 로그인 시도의 분류입니다. 반복 실패 상관 규칙5712/5720이나 실제 시도 횟수와 구분합니다.",
    "5712/5720/5763은 Manager의 반복 실패 상관 분류입니다. 중복 제거 후에도 한 요청이 서로 다른 SSH 로그를 남길 수 있습니다. 중복 수집·시간창·같은 소스 조건을 확인하며 로그 빈도로 실제 SSH 요청 수·침해를 확정하지 않습니다.",
    "계정 원문은 제공하지 않습니다. user_ref는 원천별 SHA 가명이며 인증된 신원·계정 안전·완전 익명성을 증명하지 않습니다.",
]


class AuthenticationObservationUnavailable(ValueError):
    """Fixed error without source, account or credential values."""


def _need(value):
    if not value:
        raise AuthenticationObservationUnavailable("AUTHENTICATION_OBSERVATION_UNAVAILABLE")


def _port(value):
    if value is None:
        return None
    _need(type(value) is int or type(value) is str and re.fullmatch(r"[0-9]{1,5}", value))
    result = int(value)
    _need(0 <= result <= 65535)
    return result


def _project(raw, observed):
    _need(type(raw) is dict and set(raw) == RAW_KEYS)
    _need(raw["manager_name"] == "soc-wazuh-manager" and raw["agent_id"] == "002" and
          raw["agent_name"] == "soc-victim" and raw["location"] == "/var/log/auth.log" and raw["decoder"] == "sshd")
    _need(type(raw["manager_alert_id"]) is str and re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", raw["manager_alert_id"]))
    _need(type(raw["rule_id"]) is str and raw["rule_id"] in RULE_OUTCOMES)
    level, outcome = RULE_OUTCOMES[raw["rule_id"]]
    _need(type(raw["native_level"]) is int and raw["native_level"] == level and raw["auth_outcome"] == outcome)
    user_ref = raw["user_ref"]
    _need(user_ref is None or type(user_ref) is str and re.fullmatch(r"user-sha256:[a-f0-9]{64}", user_ref))
    stamp = _utc(raw["manager_timestamp"])
    row = {**raw, "agent_ip": _address(raw["agent_ip"], optional=True), "src_ip": _address(raw["src_ip"], optional=True),
           "src_port": _port(raw["src_port"]), "manager_timestamp": _iso(stamp)}
    if not timedelta(0) <= observed - stamp <= timedelta(minutes=15):
        return None
    identity = {key: row[key] for key in ("manager_name", "manager_alert_id", "agent_id", "agent_name", "location", "decoder")}
    return {"id": "obs-" + _digest({"scope": SCOPE, **identity}), **row,
            "source_scope": SCOPE, "identity_basis": IDENTITY_BASIS, "outcome_authority": OUTCOME_AUTHORITY,
            "timestamp": None, "index": None, "document_id": None, "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}


def build_authentication_observations(raw_rows, *, observed_at: datetime, source_available: bool) -> dict:
    """Keep failures distinct from a complete empty fixed-source selection."""
    _need(type(observed_at) is datetime and observed_at.tzinfo is not None and observed_at.utcoffset() is not None)
    observed = observed_at.astimezone(UTC)
    rows, available = [], source_available is True
    if available:
        try:
            _need(type(raw_rows) is list and len(raw_rows) <= 20)
            seen = {}
            for raw in raw_rows:
                row = _project(raw, observed)
                if row is None:
                    continue
                _need(row["id"] not in seen or seen[row["id"]] == row)
                if row["id"] not in seen:
                    rows.append(row)
                    seen[row["id"]] = row
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
            rows, available = [], False
    return {"schema_version": 1, "scope": SCOPE, "status": "CONNECTED" if available else "UNAVAILABLE",
            "observed_at": _iso(observed), "expires_at": _iso(observed + timedelta(seconds=60)) if available else None,
            "rows": rows, "limitations": list(_LIMITATIONS), "model_calls": 0, "actions_created": 0}


def authentication_observation_context(snapshot, subject_id, *, now=None):
    """Resolve a current server cache only; retain source NOT_VERIFIED always."""
    try:
        _need(type(snapshot) is dict and type(snapshot.get("schema_version")) is int and snapshot["schema_version"] == 1 and
              snapshot.get("scope") == SCOPE and snapshot.get("status") == "CONNECTED" and
              type(snapshot.get("model_calls")) is int and snapshot["model_calls"] == 0 and
              type(snapshot.get("actions_created")) is int and snapshot["actions_created"] == 0 and
              type(subject_id) is str and re.fullmatch(r"obs-[a-f0-9]{64}", subject_id))
        current = datetime.now(UTC) if now is None else now
        _need(type(current) is datetime and current.tzinfo is not None and current.utcoffset() is not None)
        observed, expires = _utc(snapshot["observed_at"]), _utc(snapshot["expires_at"])
        _need(expires - observed == timedelta(seconds=60) and observed <= current.astimezone(UTC) < expires)
        supplied = snapshot["rows"]
        _need(type(supplied) is list and len(supplied) <= 20)
        selected = []
        for row in supplied:
            _need(type(row) is dict and set(row) == PUBLIC_KEYS and row["source_review"] == "NOT_VERIFIED" and
                  row["counts_as_accepted_alert"] is False and row["incident_verdict"] == "UNRESOLVED")
            projected = _project({key: row[key] for key in RAW_KEYS}, observed)
            _need(projected is not None and projected == row)
            if row["id"] == subject_id:
                selected.append(row)
        _need(len(selected) == 1)
        row = selected[0]
        return {"subject_type": "observation", "subject_id": subject_id, "origin": "unverified",
                "source_origin": "NOT_VERIFIED", "title": ("SSH 반복 실패 상관 관측 · Wazuh " + row["rule_id"]
                    if row["rule_id"] in CORRELATION_RULES else "SSH 인증 분류 관측 · " + row["auth_outcome"]),
                "source_context_sha256": _digest({"scope": SCOPE, "row": row}), "evidence_refs": [subject_id],
                "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                                 "observed_at_utc": snapshot["observed_at"], "incident_verdict": "UNRESOLVED",
                                 "observation": {key: value for key, value in row.items() if key != "id"}},
                "signals": [], "observed_at": None}
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
        raise AuthenticationObservationUnavailable("AUTHENTICATION_OBSERVATION_UNAVAILABLE") from None
