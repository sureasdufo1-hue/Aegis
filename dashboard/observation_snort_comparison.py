"""Finite pinned offline Snort references outside observation/AI source hashes.

Only the two already registered authentication-port volume observations are
eligible. Rule/revision agreement is not evidence that a retained Manager
alert was produced by the same PCAP packet. No collection, packet replay,
source admission, verdict, model, review, or response operation occurs here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.investigation import _md
from dashboard.case_ai_review import _identity, _plain, _same_named_fd

ROOT = Path(__file__).resolve().parents[1]
SUMMARY_PATH = "evidence/EV-SNORT-011/summary.json"
SUMMARY_SHA256 = "b454ce93ea90895e3c3a499392ceee0f579b3f15a4fe8f53c9a33fae015864d8"
MAX_SUMMARY_BYTES = 128 * 1024
SCOPE = "RETAINED_OBSERVATION_SNORT_OFFLINE_REFERENCE_ONLY"
BINDING_SCOPE = "SAME_RULE_REVISION_OFFLINE_REFERENCE"
MODEL_COVERAGE = "NOT_INCLUDED_IN_EXISTING_AI_INPUT_OR_OUTPUT"
WORK_BINDINGS = {
    "cca10089-ae1e-4bf5-952e-7e2be0123455": {
        "observation_id": "obs-938d94f2f5acabf6fac97677dca0abea8c6d15f87dd72a71c7600329741b6e54",
        "source_context_sha256": "23577468a54a8845353e5f82dea3b9afac918cabf1144585496ad58b4d5b6644",
        "suricata_sid": 9020001, "suricata_rev": 3, "snort_sid": 9100040, "snort_rev": 1,
        "family": "SSH_SYN_VOLUME", "case_ids": ("ssh4", "ssh5"),
    },
    "c984b89b-184b-4603-942c-02fe5b14586f": {
        "observation_id": "obs-d02112122f2226f7a1f33d2d54e3c55f4bd55117a375d758558aee87bb1e1e0e",
        "source_context_sha256": "75c1db6fcf67a451ba4221a0d3ac8adadeece8ae23983e11f0a9fac2634dece9",
        "suricata_sid": 9020010, "suricata_rev": 3, "snort_sid": 9100041, "snort_rev": 1,
        "family": "HTTP_POST_LOGIN_VOLUME", "case_ids": ("post9", "post10"),
    },
}
_SHA = re.compile(r"[a-f0-9]{64}")
_LIMITATIONS = [
    "SAME_EVENT_OR_PACKET_BINDING_NOT_VERIFIED",
    "REQUEST_VOLUME_NOT_AUTHENTICATION_FAILURE_OR_COMPROMISE",
    "SECONDARY_OFFLINE_VALIDATION_NOT_PRIMARY_LIVE_IDS",
    "EXISTING_SOURCE_REVIEW_AI_REVIEW_AND_ACTION_AUTHORITY_UNCHANGED",
]


def _need(value):
    if not value:
        raise ValueError("OBSERVATION_SNORT_REFERENCE_UNAVAILABLE")


def _sha(value):
    _need(type(value) is str and _SHA.fullmatch(value))
    return value


def _integer(value, maximum=2**31 - 1):
    _need(type(value) is int and 0 <= value <= maximum)
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result)
        result[key] = value
    return result


def _read_summary():
    _sha(SUMMARY_SHA256)
    path = ROOT / SUMMARY_PATH
    before = path.lstat()
    _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
          0 < before.st_size <= MAX_SUMMARY_BYTES)
    with path.open("rb") as source:
        opened = os.fstat(source.fileno())
        _need(_same_named_fd(before, opened))
        raw = source.read(MAX_SUMMARY_BYTES + 1)
        after = os.fstat(source.fileno())
    named = path.lstat()
    _need(_plain(named) and _identity(before) == _identity(named) and
          _identity(opened) == _identity(after) and _same_named_fd(named, after) and
          len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == SUMMARY_SHA256)
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_unique,
                      parse_constant=lambda _value: _need(False))


def _base(work, binding):
    context = work.get("context") if type(work.get("context")) is dict else {}
    digest = context.get("source_context_sha256")
    return {
        "schema_version": 1, "scope": SCOPE, "status": "UNAVAILABLE",
        "work_id": work["work_id"], "observation_id": binding["observation_id"],
        "source_context_sha256": digest if type(digest) is str and _SHA.fullmatch(digest) else None,
        "binding_scope": BINDING_SCOPE, "source_review": "NOT_VERIFIED",
        "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED",
        "model_coverage": MODEL_COVERAGE,
        "engine": {"name": "Snort", "version": "3.12.2.0", "daq_version": "3.0.27",
                   "role": "SECONDARY_OFFLINE_VALIDATION"},
        "rules": {"suricata_sid": binding["suricata_sid"], "suricata_rev": binding["suricata_rev"],
                  "snort_sid": binding["snort_sid"], "snort_rev": binding["snort_rev"]},
        "evidence": {"id": "EV-SNORT-011", "summary_path": SUMMARY_PATH,
                     "summary_sha256": SUMMARY_SHA256 if type(SUMMARY_SHA256) is str and _SHA.fullmatch(SUMMARY_SHA256) else None},
        "cases": [], "reason_codes": [], "limitations": list(_LIMITATIONS),
        "actions_created": 0, "approval_requests": [], "case_verdict_changed": False,
        "model_calls": 0,
    }


def _bound_work(work, binding):
    context = work["context"]
    facts = context["native_facts"]
    native = facts["observation"]
    _need(context.get("subject_type") == "observation" and
          context.get("subject_id") == binding["observation_id"] and
          context.get("origin") == "unverified" and context.get("source_origin") == "NOT_VERIFIED" and
          context.get("source_context_sha256") == binding["source_context_sha256"] and
          facts.get("source_review") == "NOT_VERIFIED" and facts.get("counts_as_accepted_alert") is False and
          str(native.get("sid")) == str(binding["suricata_sid"]) and
          str(native.get("rev")) == str(binding["suricata_rev"]))


def _selected_cases(summary, binding):
    """Select the published fixed cases; no input controls a path or flow join."""
    _need(type(summary) is dict and type(summary.get("schema_version")) is int and summary["schema_version"] == 1 and
          summary.get("result") == "PASS" and summary.get("evidence_id") == "EV-SNORT-011" and
          summary.get("scope") == "SNORT_AUTH_VOLUME_OFFLINE_COMPARISON_ONLY" and
          summary.get("comparison_binding") == BINDING_SCOPE and
          summary.get("provenance") == "ACTUAL_PINNED_ENGINE_PROCESSING_RETAINED_RUNTIME_CAPTURE_PREFIXES_NOT_NEW_TRAFFIC")
    engine, capture = summary.get("engine"), summary.get("original_capture")
    _need(type(engine) is dict and engine.get("name") == "Snort" and engine.get("version") == "3.12.2.0" and
          engine.get("libdaq") == "3.0.27" and engine.get("mode") == "OFFLINE_PCAP" and
          type(capture) is dict and capture.get("origin") == "HISTORICAL_MEASURED" and
          capture.get("source_modified") is False)
    capture_sha = _sha(capture.get("sha256"))
    rows = summary.get("cases")
    _need(type(rows) is list and len(rows) == 4)
    by_id = {row["id"]: row for row in rows if type(row) is dict and type(row.get("id")) is str}
    _need(len(by_id) == 4)
    selected = []
    for expected, identity in enumerate(binding["case_ids"]):
        row = by_id[identity]
        _need(all(type(row.get(field)) is int for field in
                  ("suricata_sid", "suricata_rev", "snort_gid", "snort_sid", "snort_rev")) and
              row.get("suricata_sid") == binding["suricata_sid"] and row.get("suricata_rev") == binding["suricata_rev"] and
              row.get("snort_sid") == binding["snort_sid"] and row.get("snort_rev") == binding["snort_rev"] and
              row.get("snort_gid") == 1 and row.get("result") == "PASS" and
              row.get("boundary") == ("BELOW" if expected == 0 else "AT") and
              row.get("native_exit_code") == 0 and type(row.get("native_exit_code")) is int and
              row.get("expected_selected_alerts") == expected and type(row.get("expected_selected_alerts")) is int and
              row.get("actual_selected_alerts") == expected and type(row.get("actual_selected_alerts")) is int and
              row.get("other_alerts") == 0 and type(row.get("other_alerts")) is int and
              row.get("other_alerts_scope") == "OUTSIDE_9100040_AND_9100041")
        pcap, counts = row.get("pcap"), row.get("selected_counts_by_sid")
        _need(type(pcap) is dict and pcap.get("origin") == "RETAINED_RUNTIME_PCAP_PREFIX" and
              pcap.get("original_capture_sha256") == capture_sha and type(counts) is dict and
              set(counts) == {"9100040", "9100041"})
        total = _integer(row.get("total_alerts"))
        _need(all(type(value) is int and value >= 0 for value in counts.values()) and
              counts[str(binding["snort_sid"])] == expected and sum(counts.values()) == total)
        records = _integer(pcap.get("record_count"))
        pcap_bytes = _integer(pcap.get("bytes"))
        _need(records > 0 and pcap_bytes >= 24 and type(pcap.get("prefix_first_record")) is int and
              type(pcap.get("prefix_last_record")) is int and pcap.get("prefix_first_record") == 1 and
              pcap.get("prefix_last_record") == records)
        executed, finished = row.get("executed_at_utc"), row.get("finished_at_utc")
        _need(type(executed) is str and type(finished) is str and len(executed) <= 64 and len(finished) <= 64)
        start, end = datetime.fromisoformat(executed), datetime.fromisoformat(finished)
        _need(start.utcoffset() == end.utcoffset() == timedelta(0) and start <= end)
        selected.append({
            "id": identity, "threshold_position": "BELOW_THRESHOLD" if expected == 0 else "AT_THRESHOLD",
            "pcap_origin": "RETAINED_RUNTIME_PCAP_PREFIX", "processing": "OFFLINE_REPLAY",
            "pcap_sha256": _sha(pcap.get("sha256")), "pcap_bytes": pcap_bytes,
            "pcap_record_count": records,
            "expected_alert_count": expected, "observed_alert_count": expected,
            "total_alert_count": total, "other_compared_rule_alert_count": total - expected,
            "other_alert_count": 0, "other_alert_scope": "OUTSIDE_9100040_AND_9100041", "native_exit_code": 0,
            "executed_at_utc": executed, "finished_at_utc": finished,
        })
    return selected


def load_observation_snort_comparison(work):
    """Return None outside the finite allowlist; isolate unavailable evidence."""
    if type(work) is not dict or work.get("work_id") not in WORK_BINDINGS:
        return None
    binding = WORK_BINDINGS[work["work_id"]]
    result = _base(work, binding)
    try:
        _bound_work(work, binding)
    except (KeyError, TypeError, ValueError):
        result["reason_codes"] = ["WORK_SOURCE_BINDING_MISMATCH"]
        return result
    try:
        result["cases"] = _selected_cases(_read_summary(), binding)
        result["status"] = "AVAILABLE"
    except (OSError, UnicodeError, KeyError, TypeError, ValueError):
        result["cases"] = []
        result["reason_codes"] = ["PINNED_OFFLINE_REFERENCE_UNAVAILABLE"]
    return result


def append_observation_snort_markdown(markdown, comparison):
    """Preserve the complete prior report as an exact prefix; never infer verdicts."""
    if comparison is None:
        return markdown
    lines = ["", "## Snort 오프라인 규칙 비교 참고", "",
             "동일 규칙 개정의 오프라인 참고입니다. 이 업무 경보와 같은 패킷·사건이라는 결속은 확인하지 않았습니다.",
             "SSH 포트 SYN 패킷량·로그인 URI POST 요청량의 임계값 결과이며 실제 인증 실패·브루트포스·침해 판정이 아닙니다.",
             "Snort는 보조 오프라인 검증 엔진입니다. 원천 NOT_VERIFIED·승인 경보 제외·침해 UNRESOLVED를 유지합니다.",
             "이 주석은 기존 AI 입력·출력·검토에 포함되지 않으며 새 모델·판정·조치 승인을 생성하지 않습니다.", ""]
    if comparison.get("status") != "AVAILABLE":
        lines.append("현재 고정 오프라인 근거 또는 업무 결속을 확인하지 못했습니다. 결과를 0건이나 탐지 성공으로 표시하지 않습니다.")
        return markdown + "\n" + "\n".join(lines) + "\n"
    rules = comparison["rules"]
    lines.extend([
        f"- Suricata SID {_md(str(rules['suricata_sid']))} rev {_md(str(rules['suricata_rev']))}",
        f"- Snort SID {_md(str(rules['snort_sid']))} rev {_md(str(rules['snort_rev']))}",
        f"- 공개 근거: EV-SNORT-011 / summary SHA-256 {_md(comparison['evidence']['summary_sha256'])}", "",
        "| 입력 범위 | PCAP record | 선택 규칙 기대/실제 | 전체 경보 | PCAP SHA-256 |",
        "|---|---:|---:|---:|---|",
    ])
    for row in comparison["cases"]:
        label = "임계값 미만" if row["threshold_position"] == "BELOW_THRESHOLD" else "임계값 도달"
        lines.append(f"| {label} | {row['pcap_record_count']} | {row['expected_alert_count']}/{row['observed_alert_count']} | {row['total_alert_count']} | {_md(row['pcap_sha256'])} |")
    lines.extend(["", "PCAP record 수는 파일의 전체 record 수이며 인증 시도·실패 횟수로 해석하지 않습니다.",
                  "HTTP prefix에는 앞선 SSH 흐름이 포함됩니다. 선택 HTTP 0건이어도 전체 경보 0건을 뜻하지 않으며, 두 비교 규칙 밖의 경보는 별도로 0건입니다."])
    return markdown + "\n" + "\n".join(lines) + "\n"
