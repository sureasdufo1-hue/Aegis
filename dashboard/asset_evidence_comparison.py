"""Bounded source/runtime string comparisons; never a current CVE or patch verdict."""
from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime

from analyzer.investigation import _md
from dashboard.integrated_assets import (
    IntegratedAssetError,
    _text,
    canonical_sha256,
    validate_asset_id,
)

SCOPE = "ASSET_EVIDENCE_STRING_COMPARISON_ONLY"
MAX_FINDINGS = 16
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_ORIGINS = {"HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED"}
_PACKAGE = {"binary_name", "binary_version", "source_name", "source_version", "architecture", "distribution"}
_GROUPS = {
    "package": _PACKAGE,
    "observation": {"observation_id", "record_locator", "observed_at_raw", "observed_at_utc"},
    "ingestion": {"imported_at_utc", "run_started_at_utc", "run_finished_at_utc"},
    "producer_assessment": {"decision", "decided_at_utc", "reason", "rule_version", "comparator"},
    "vendor_advisory": {"snapshot_id", "as_of", "source_url", "source_sha256", "release", "source_package", "cve_id", "fixed_version", "tracker_status"},
}
_RECORD = {"finding_id", "cve_id", "source_asset_id", "run_id", "source_sha256", "origin"} | set(_GROUPS)
LIMITATIONS = [
    "공개 KEV 등재·생산자 판정·수집 시점 정보·현재 자산 영향·침해·패치·승인은 각각 별개입니다.",
    "버전은 SAME_STRING / DIFFERENT_STRING / NOT_COMPARABLE만 표시합니다. 버전 순서·취약/수정 범위·배포판 backport를 추정하지 않습니다.",
    "동일한 등록 자산과 canonical 등록 context에 결속된 수집 주석만 사용하며 IP·비슷한 패키지명으로 다른 자산을 연결하지 않습니다.",
    "원 관측 시각이 없으면 null입니다. import·run·분석·현재 시각으로 대체하지 않습니다.",
    "최대16개 명시 CVE finding을 선택합니다. 생략/미제공은 안전·취약점 부재·전체 평가 완료를 뜻하지 않습니다.",
]


def _need(value):
    if not value:
        raise IntegratedAssetError("ASSET_EVIDENCE_COMPARISON_UNAVAILABLE")


def _safe(value, maximum=1024):
    if value is None:
        return None
    try:
        return _text(value, maximum)
    except IntegratedAssetError:
        return None


def _timestamp(value):
    if type(value) is not str or len(value) > 80:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return value if stamp.tzinfo is not None and stamp.utcoffset() is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def _hash(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _runtime(value, asset_id, registry_sha):
    if value is None:
        return "NOT_PROVIDED", None
    try:
        _need(type(value) is dict and type(value.get("schema_version")) is int and value["schema_version"] == 1 and value.get("scope") ==
              "ASSET_RUNTIME_COLLECTION_ONLY" and value.get("status") == "AVAILABLE")
        _need(_hash(registry_sha) and value.get("asset_id") == asset_id and value.get("registry_context_sha256") == registry_sha)
        _need(_hash(value.get("context_sha256")) and value["context_sha256"] ==
              canonical_sha256({key: item for key, item in value.items() if key != "context_sha256"}))
        _need(value.get("current_identity_verified") is False and value.get("cve_impact") ==
              value.get("patch_status") == "NOT_EVALUATED" and value.get("incident_verdict") == "UNRESOLVED" and
              value.get("counts_as_accepted_alert") is False and type(value.get("actions_created")) is int and
              value["actions_created"] == 0 and type(value.get("model_calls")) is int and value["model_calls"] == 0)
        _need(_timestamp(value.get("collected_at_utc")) and _hash(value.get("source_receipt_sha256")) and
              type(value.get("binding")) is dict and value["binding"].get("verified_at_collection") is True and
              value.get("boot", {}).get("stable") is True and value.get("service", {}).get("stable") is True)
        reference = value.get("reference")
        _need(type(reference) is dict and reference.get("id") == "host-runtime-" + value["source_receipt_sha256"][:24] and
              reference.get("sha256") == value["source_receipt_sha256"] and reference.get("hash_scope") ==
              "PINNED_COLLECTION_RECEIPT" and reference.get("origin") == "measured")
        _need(type(value.get("packages")) is list and len(value["packages"]) <= 128 and
              (value.get("loaded_libraries") is None or type(value["loaded_libraries"]) is list and len(value["loaded_libraries"]) <= 128))
        return "AVAILABLE", value
    except (IntegratedAssetError, KeyError, TypeError, AttributeError):
        return "UNAVAILABLE", None


def _same(left, right, installed):
    if type(left) is not str or type(right) is not str or not left or not right or not installed:
        return "NOT_COMPARABLE"
    return "SAME_STRING" if left == right else "DIFFERENT_STRING"


def _runtime_comparison(status, runtime, package):
    result = {"status": status, "asset_id": None, "registry_context_sha256": None, "context_sha256": None,
              "source_receipt_sha256": None, "collected_at_utc": None, "package_matches": [], "library_matches": [],
              "comparison": "NOT_COMPARABLE"}
    if runtime is None:
        return result
    result.update({key: runtime[key] for key in ("asset_id", "registry_context_sha256", "context_sha256",
                                                "source_receipt_sha256", "collected_at_utc")})
    if package is None or not package.get("binary_name") or not package.get("architecture"):
        return result
    for row in runtime["packages"]:
        if (type(row) is dict and row.get("name") == package["binary_name"] and row.get("architecture") == package["architecture"]):
            result["package_matches"].append({key: _safe(row.get(key), 256) for key in
                ("name", "architecture", "status", "full_version")} | {"comparison": _same(
                    package["binary_version"], _safe(row.get("full_version"), 256), row.get("status") == "install ok installed")})
    for row in runtime["loaded_libraries"] or []:
        if type(row) is not dict or row.get("mapping_verified") is not True:
            continue
        owner = row.get("package_owner")
        if (type(owner) is not dict or owner.get("name") != package["binary_name"] or
                owner.get("architecture") != package["architecture"]):
            continue
        name = row.get("file_name")
        if type(name) is not str or not _safe(name, 128) or "/" in name or "\\" in name or ".." in name:
            continue
        result["library_matches"].append({"file_name": name, "sha256": row.get("sha256") if _hash(row.get("sha256")) else None,
            "mapping_verified": True, "package_owner": {key: _safe(owner.get(key), 256) for key in
                ("name", "status", "full_version", "architecture")}, "comparison": _same(
                    package["binary_version"], _safe(owner.get("full_version"), 256), owner.get("status") == "install ok installed")})
    comparisons = [row["comparison"] for key in ("package_matches", "library_matches") for row in result[key]]
    if comparisons and len(set(comparisons)) == 1:
        result["comparison"] = comparisons[0]
    return result


def _selection(detail, finding):
    refs = {row["id"]: row for row in detail["references"]}
    bindings = [row for row in detail["bindings"] if row.get("producer") == "assessment" and
                row.get("source_asset_id") == finding["source_asset_id"]]
    statuses = [row for row in detail["source_status"] if row.get("producer") == "assessment" and
                row.get("source_asset_id") == finding["source_asset_id"] and row.get("status") == "AVAILABLE"]
    _need(len(bindings) == len(statuses) == 1 and _safe(statuses[0].get("run_id"), 160))
    sha = bindings[0]["evidence_sha256"]
    _need(_hash(sha) and finding.get("producer") == "assessment" and finding.get("origin") in _ORIGINS and
          finding.get("reference_ids") and len(finding["reference_ids"]) <= 6 and
          all(key in refs and refs[key].get("producer") == "assessment" and refs[key].get("sha256") == sha and
              refs[key].get("origin") == finding["origin"] for key in finding["reference_ids"]))
    return {"finding_id": finding["finding_id"], "source_asset_id": finding["source_asset_id"],
            "run_id": statuses[0]["run_id"], "source_sha256": sha, "cve_id": finding["vulnerability_id"]}


def _record(row, expected, finding):
    _need(type(row) is dict and set(row) == _RECORD and all(row.get(key) == value for key, value in expected.items()) and
          row.get("origin") == finding["origin"])
    clean = {key: row[key] for key in _RECORD - set(_GROUPS)}
    for group, keys in _GROUPS.items():
        values = row[group]
        _need(type(values) is dict and set(values) == keys)
        clean[group] = {key: _safe(value, 2048) for key, value in values.items()}
    url = row["vendor_advisory"]["source_url"]
    clean["vendor_advisory"]["source_url"] = url if url == "https://security-tracker.debian.org/tracker/data/json" else None
    for group, keys in {"observation": ["observed_at_utc"], "ingestion": ["imported_at_utc", "run_started_at_utc", "run_finished_at_utc"],
                        "producer_assessment": ["decided_at_utc"], "vendor_advisory": ["as_of"]}.items():
        for key in keys:
            clean[group][key] = _timestamp(row[group][key])
    _need(clean["producer_assessment"]["decision"] == finding["vulnerability_verdict"])
    advisory = clean["vendor_advisory"]
    _need(advisory["cve_id"] in {None, expected["cve_id"]})
    if advisory["cve_id"] is not None:
        _need(advisory["release"] == clean["package"]["distribution"] and
              advisory["source_package"] == clean["package"]["source_name"])
    return clean


def build_asset_evidence_comparison(detail, kev, evidence_loader, runtime_observation=None,
                                    runtime_registry_context_sha256=None):
    """Select registered findings and call the trusted multi-finding loader once."""
    findings = detail["vulnerability_findings"]
    _need(type(findings) is list and len(findings) <= 512)
    eligible = [row for row in findings if type(row.get("vulnerability_id")) is str and _CVE.fullmatch(row["vulnerability_id"])]
    if not eligible:
        return None
    asset_id = validate_asset_id(detail["asset"]["id"])
    _need(_hash(detail["context_sha256"]))
    kev_valid = (type(kev) is dict and kev.get("status") == "AVAILABLE" and kev.get("asset_id") == asset_id and
                 kev.get("source_context_sha256") == detail["context_sha256"] and _hash(kev.get("reference_sha256")))
    kev_rows = {row["cve_id"]: row for row in kev.get("rows", [])} if kev_valid else {}
    eligible.sort(key=lambda row: (kev_rows.get(row["vulnerability_id"], {}).get("catalog_membership") != "IN_CATALOG",
                                   row["source_asset_id"], row["finding_id"], row["vulnerability_id"]))
    selected = eligible[:MAX_FINDINGS]
    runtime_status, runtime = _runtime(runtime_observation, asset_id, runtime_registry_context_sha256)
    identities = []
    for finding in selected:
        try:
            identities.append(_selection(detail, finding))
        except (IntegratedAssetError, KeyError, TypeError):
            identities.append(None)
    requests = [row for row in identities if row is not None]
    try:
        records = evidence_loader(deepcopy(requests)) if requests else []
        _need(type(records) is list and len(records) <= 512)
    except (IntegratedAssetError, OSError, ValueError, TypeError, KeyError, RuntimeError):
        records = []
    rows, available = [], 0
    for finding, expected in zip(selected, identities, strict=True):
        matches, source, gaps = [], None, []
        if expected is None:
            gaps.append("SOURCE_BINDING_UNAVAILABLE")
        else:
            matches = [row for row in records if type(row) is dict and all(row.get(key) == value for key, value in expected.items())]
        state = "AMBIGUOUS" if len(matches) > 1 else "UNAVAILABLE"
        if len(matches) == 1:
            try:
                source = _record(matches[0], expected, finding)
                state = "AVAILABLE"; available += 1
            except (IntegratedAssetError, TypeError, KeyError):
                source = None
        if source is None:
            gaps.append("MULTIPLE_SOURCE_RECORDS" if len(matches) > 1 else "SOURCE_RECORD_UNAVAILABLE")
        else:
            if source["observation"]["observed_at_utc"] is None:
                gaps.append("SOURCE_OBSERVATION_TIME_MISSING")
            if not source["package"]["binary_name"] or not source["package"]["architecture"]:
                gaps.append("PACKAGE_IDENTITY_INCOMPLETE")
            if not source["package"]["binary_version"]:
                gaps.append("PACKAGE_VERSION_MISSING")
            if source["vendor_advisory"]["cve_id"] is None:
                gaps.append("VENDOR_ADVISORY_UNAVAILABLE")
        comparison = _runtime_comparison(runtime_status, runtime, source["package"] if source else None)
        if runtime_status != "AVAILABLE":
            gaps.append("RUNTIME_NOT_PROVIDED" if runtime_status == "NOT_PROVIDED" else "RUNTIME_BINDING_UNAVAILABLE")
        elif (source is not None and source["package"]["binary_name"] and source["package"]["architecture"] and
              not comparison["package_matches"] and not comparison["library_matches"]):
            gaps.append("EXACT_RUNTIME_PACKAGE_NOT_FOUND")
        if runtime_status == "AVAILABLE":
            gaps.append("COLLECTION_TIME_NOT_EVENT_TIME")
        membership = kev_rows.get(finding["vulnerability_id"], {}).get("catalog_membership")
        membership = membership if membership in {"IN_CATALOG", "NOT_LISTED_IN_THIS_SNAPSHOT"} else None
        priority = []
        if membership == "IN_CATALOG": priority.append("KEV_LISTED_REVIEW_PRIORITY")
        if finding["vulnerability_verdict"] == "affected_confirmed": priority.append("PRODUCER_AFFECTED_REVIEW")
        elif finding["vulnerability_verdict"] in {"needs_confirmation", "undetermined"}: priority.append("PRODUCER_REVIEW_REQUIRED")
        if source is None: priority.append("SOURCE_EVIDENCE_GAP")
        if comparison["comparison"] == "NOT_COMPARABLE": priority.append("RUNTIME_COMPARISON_GAP")
        rows.append({"finding_id": finding["finding_id"], "cve_id": finding["vulnerability_id"],
            "source_asset_id": finding["source_asset_id"], "origin": finding["origin"], "source_status": state,
            "source_record_count": len(matches), "source_record": source,
            "producer_assessment": {"decision": finding["vulnerability_verdict"],
                "manual_verdict": _safe(finding.get("manual_verdict"), 80), "severity": _safe(finding.get("severity"), 80),
                "reason": _safe(finding.get("reason"), 1024)},
            "kev": {"status": "AVAILABLE" if membership else "UNAVAILABLE", "catalog_membership": membership,
                    "reference_sha256": kev["reference_sha256"] if kev_valid else None},
            "runtime_comparison": comparison, "gaps": [*gaps, "CURRENT_IMPACT_NOT_EVALUATED"],
            "priority_reasons": priority, "reference_ids": list(finding["reference_ids"])})
    result = {"schema_version": 1, "scope": SCOPE, "status": "UNAVAILABLE" if not available else
              "AVAILABLE" if available == len(rows) else "PARTIAL",
        "asset_id": asset_id, "source_context_sha256": detail["context_sha256"], "origin_filter": detail["origin_filter"],
        "counts": {"total_findings": len(findings), "eligible_cve_findings": len(eligible), "selected_findings": len(rows),
                   "omitted_findings": len(eligible) - len(rows)}, "rows": rows, "runtime_status": runtime_status,
        "runtime_registry_context_sha256": runtime_registry_context_sha256 if _hash(runtime_registry_context_sha256) else None,
        "limitations": list(LIMITATIONS), "asset_impact": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED",
        "actions_created": 0, "model_calls": 0, "approval_requests": []}
    result["comparison_sha256"] = canonical_sha256(result)
    return result


def append_asset_evidence_comparison_markdown(original, comparison):
    if comparison is None:
        return original
    _need(type(comparison) is dict and comparison.get("scope") == SCOPE and comparison.get("comparison_sha256") ==
          canonical_sha256({key: value for key, value in comparison.items() if key != "comparison_sha256"}))
    counts = comparison["counts"]
    lines = ["", "## 자산 취약점 원천·수집 시점 근거 대조", "",
             *["- " + text for text in LIMITATIONS],
             "- 별도 대조 SHA-256: " + comparison["comparison_sha256"],
             "- 전체 finding / 명시 CVE / 표시 / 생략: " + " / ".join(str(counts[key]) for key in
                 ("total_findings", "eligible_cve_findings", "selected_findings", "omitted_findings"))]
    for row in comparison["rows"]:
        lines.extend(["", "### " + _md(row["cve_id"] + " / finding " + row["finding_id"]),
            "- 출처 / 원천기록: " + _md(row["origin"] + " / " + row["source_status"]),
            "- 생산자 판정: " + _md(row["producer_assessment"]["decision"]),
            "- 공개 KEV: " + _md(row["kev"]["catalog_membership"] or "미확인"),
            "- 수집 시점 문자열 대조: " + _md(row["runtime_comparison"]["comparison"]),
            "- 조사 우선 근거: " + _md(", ".join(row["priority_reasons"]) or "추가 상향 기준 없음"),
            "- 부족/제한 근거: " + _md(", ".join(row["gaps"])),
            "- 기존 근거 ID: " + _md(", ".join(row["reference_ids"]))])
        if row["source_record"]:
            source = row["source_record"]
            lines.extend(["- 원천 SHA-256: " + source["source_sha256"],
                          "- 원 관측 시각: " + _md(source["observation"]["observed_at_utc"] or "미제공"),
                          "- 원 패키지 / 버전 / arch: " + _md(" / ".join(source["package"][key] or "미제공" for key in
                              ("binary_name", "binary_version", "architecture")))])
    return original + "\n".join(lines) + "\n"
