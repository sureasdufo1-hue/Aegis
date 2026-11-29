"""CVE-2014-0160 source comparison, outside native AI and producer authority.

Only the selected registered assessment snapshot is admitted. Inventory and
published version scope do not prove the currently loaded library or compromise.
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path

from dashboard.integrated_assets import IntegratedAssetError, canonical_sha256

CVE = "CVE-2014-0160"
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_SOURCES = {
    "OPENSSL-SECADV-20140407": "https://openssl-library.org/news/secadv/20140407.txt",
    "DEBIAN-CVE-2014-0160": "https://security-tracker.debian.org/tracker/CVE-2014-0160",
}


def load_impact_reference(path: Path) -> dict | None:
    """Fixed launcher file only; no HTTP selection, network or refresh."""
    try:
        raw = path.read_bytes()
        if not 0 < len(raw) <= 16384:
            return None
        value = json.loads(raw.decode("utf-8"))
        if (value["schema_version"] != 1 or value["cve_id"] != CVE or
                value["origin"] != "EXTERNAL_PUBLISHED_REFERENCE" or len(value["sources"]) != 2):
            return None
        for row in value["sources"]:
            if row["id"] not in _SOURCES or row["source_url"] != _SOURCES[row["id"]] or not _HASH.fullmatch(row["sha256"]):
                return None
        if len({row["id"] for row in value["sources"]}) != 2:
            return None
        upstream = value["criteria"]["upstream"]
        if upstream["affected_stable_branch"] != "1.0.1" or upstream["affected_beta_release"] != "1.0.2-beta1":
            return None
        return {**value, "manifest_sha256": hashlib.sha256(raw).hexdigest()}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return None


def _check_evidence(row, findings, detail):
    if type(row) is not dict or row.get("finding_id") not in findings:
        raise ValueError("IMPACT_SOURCE_BINDING_INVALID")
    finding = findings[row["finding_id"]]
    refs = {ref["id"]: ref for ref in detail["references"]}
    if (row.get("origin") != finding["origin"] or row.get("source_asset_id") != finding["source_asset_id"] or
            row.get("source_sha256") not in {refs[key]["sha256"] for key in finding["reference_ids"]}):
        raise ValueError("IMPACT_SOURCE_BINDING_INVALID")
    for key in ("source_sha256", "finding_id", "source_asset_id", "run_id", "origin"):
        if type(row.get(key)) is not str or not 0 < len(row[key]) <= 160:
            raise ValueError("IMPACT_SOURCE_BINDING_INVALID")
    fields = {
        "package": {"binary_name", "binary_version", "source_name", "source_version", "architecture", "distribution"},
        "observation": {"observation_id", "record_locator", "observed_at_raw", "observed_at_utc"},
        "ingestion": {"imported_at_utc", "run_started_at_utc", "run_finished_at_utc"},
        "producer_assessment": {"decision", "decided_at_utc", "reason", "rule_version", "comparator"},
        "vendor_advisory": {"snapshot_id", "as_of", "source_url", "source_sha256", "release", "source_package",
                            "cve_id", "fixed_version", "tracker_status"},
    }
    result = {key: row[key] for key in ("source_sha256", "finding_id", "source_asset_id", "run_id", "origin")}
    for group, keys in fields.items():
        values = row.get(group)
        if type(values) is not dict or set(values) != keys:
            raise ValueError("IMPACT_SOURCE_SHAPE_INVALID")
        if any(value is not None and (type(value) is not str or len(value) > 2048 or
               any(ord(char) < 32 and char not in "\t\n" for char in value)) for value in values.values()):
            raise ValueError("IMPACT_SOURCE_SHAPE_INVALID")
        result[group] = deepcopy(values)
    if result["vendor_advisory"]["cve_id"] not in {None, CVE}:
        raise ValueError("IMPACT_SOURCE_CVE_MISMATCH")
    if result["producer_assessment"]["decision"] != finding["vulnerability_verdict"]:
        raise ValueError("IMPACT_PRODUCER_DECISION_CHANGED")
    return result


def build_asset_impact(detail, kev, evidence_loader, public_reference) -> dict | None:
    """Deterministic read-only review, preserving unknown current asset impact."""
    findings = {row["finding_id"]: row for row in detail["vulnerability_findings"]
                if row["vulnerability_id"] == CVE}
    if not findings:
        return None
    result = {"schema_version": 1, "status": "UNAVAILABLE", "asset_id": detail["asset"]["id"],
        "cve_id": CVE, "source_context_sha256": detail["context_sha256"],
        "kev_reference_sha256": kev["reference_sha256"], "origin": "DETERMINISTIC_SOURCE_IMPACT_REVIEW",
        "impact_assessment": "NOT_VERIFIED", "incident_verdict": "NOT_EVALUATED",
        "comparison": "SOURCE_EVIDENCE_UNAVAILABLE", "published_range_comparison": "NOT_COMPARED",
        "summary_ko": "원천의 패키지·버전·관측 시각을 충분히 대조하지 못해 현재 자산 영향은 미확인입니다.",
        "evidence": [], "evidence_gaps": [], "public_references": deepcopy(public_reference),
        "model_executed": False, "actions_created": 0, "approval_requests": []}
    try:
        rows = evidence_loader()
        if type(rows) is not list or not 0 < len(rows) <= 32:
            raise ValueError("IMPACT_SOURCE_ROWS_UNAVAILABLE")
        selected = [_check_evidence(row, findings, detail) for row in rows]
        if {row["finding_id"] for row in selected} != set(findings):
            raise ValueError("IMPACT_SOURCE_ROWS_INCOMPLETE")
        result.update(status="AVAILABLE", comparison="SOURCE_EVIDENCE_AVAILABLE", evidence=selected)
        complete = all(all(row["package"][key] for key in
            ("binary_name", "binary_version", "source_name", "source_version")) and
            row["observation"]["observed_at_utc"] for row in selected)
        if complete and all(row["producer_assessment"]["decision"] == "package_patch_confirmed" for row in selected):
            result.update(comparison="RECORDED_SOURCE_FIX_CRITERION_MET",
                summary_ko="원천의 패키지·버전·관측 시각을 대조했으며 원 생산자는 수정 버전 기준 충족으로 판정했습니다. 현재 자산 영향은 미확인입니다.")
        else:
            result["summary_ko"] = "연결된 원천 기록을 표시합니다. 원 판정은 보존하며 현재 자산 영향은 미확인입니다."
        if public_reference is not None and all(row["package"]["source_name"] == "openssl" and
                type(row["package"]["source_version"]) is str and
                re.fullmatch(r"(?:[0-9]+:)?3\.[0-9]+\.[0-9]+[A-Za-z0-9.+:~\-]*", row["package"]["source_version"])
                for row in selected):
            result["published_range_comparison"] = "RECORDED_OPENSSL_3_OUTSIDE_PUBLISHED_UPSTREAM_BRANCHES"
        if any(row["origin"] != "HISTORICAL_MEASURED" for row in selected):
            result["evidence_gaps"].append("등록 원천의 실측 출처가 확인되지 않았습니다.")
        if not complete:
            result["evidence_gaps"].append("원천 패키지·버전 또는 실제 관측 시각이 누락되어 있습니다. import·회차 시각으로 대체하지 않습니다.")
    except (IntegratedAssetError, OSError, ValueError, TypeError, KeyError, AttributeError):
        result.update(status="UNAVAILABLE", comparison="SOURCE_EVIDENCE_UNAVAILABLE", evidence=[],
                      published_range_comparison="NOT_COMPARED")
        result["evidence_gaps"].append("선택 자산·CVE·원천 해시에 결속된 보충 관측을 확인하지 못했습니다.")
    if public_reference is None:
        result["evidence_gaps"].append("공식 영향 범위 참고자료를 확인하지 못했습니다.")
    result["evidence_gaps"].extend([
        "보존 관측 이후 현재 자산에서 실행 중인 라이브러리·제품의 버전과 연결 근거는 제공되지 않았습니다.",
        "이 대조는 침해 여부·노출·패치 실행 또는 운영 승인을 입증하지 않습니다."])
    result["impact_sha256"] = canonical_sha256(result)
    return result


def attach_asset_impact(envelope, review):
    """Annotate the briefing without changing native draft or review hashes."""
    result = deepcopy(envelope)
    if review is None:
        return result
    if (review["asset_id"] != result["asset_id"] or
            review["source_context_sha256"] != result["context_sha256"]):
        raise ValueError("IMPACT_BRIEFING_CONTEXT_CHANGED")
    result["external_intelligence"] = {**result.get("external_intelligence", {}), "impact_review": deepcopy(review)}
    result["impact_annotation"] = {"origin": "DETERMINISTIC_SOURCE_IMPACT_REVIEW_ANNOTATION",
        "impact_sha256": review["impact_sha256"], "impact_assessment": "NOT_VERIFIED",
        "summary_ko": review["summary_ko"], "evidence_gaps": deepcopy(review["evidence_gaps"]),
        "next_questions_ko": ["등록 원천의 수집 경로와 자산 식별을 확인할 근거가 있나요?",
                              "현재 실행 중인 제품·라이브러리의 버전과 관측 시각을 연결할 기록이 있나요?"],
        "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT", "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY"}
    return result


def append_asset_impact_markdown(original, review):
    if review is None:
        return original
    from dashboard.asset_kev import _md

    lines = ["", "## CVE-2014-0160 원천 대조와 자산 영향 검토", "", review["summary_ko"],
        "현재 자산 영향: NOT_VERIFIED · 침해 판정: NOT_EVALUATED · 새 조치/승인: 0",
        "검토 SHA-256: " + review["impact_sha256"],
        "원 context SHA-256: " + review["source_context_sha256"],
        "KEV 참조 SHA-256: " + review["kev_reference_sha256"]]
    for row in review["evidence"]:
        lines.extend(["", "### 원천 finding " + _md(row["finding_id"]) + " · " + row["origin"],
            "원천 SHA-256: " + row["source_sha256"]])
        for group in ("package", "observation", "ingestion", "producer_assessment", "vendor_advisory"):
            lines.append("- " + group + ": " + "; ".join(key + "=" + _md(value if value is not None else "미확인")
                         for key, value in row[group].items()))
    lines.extend(["", "공식 참고자료의 영향 범위와 원 생산자의 판정은 현재 실행 상태와 별도로 읽습니다.",
        "이 부록/브리핑 주석은 애플리케이션 작성이며 모델 입력·출력이나 기존 AI 검토 대상에 포함되지 않습니다.",
        *["- " + value for value in review["evidence_gaps"]]])
    return original + "\n".join(lines) + "\n"
