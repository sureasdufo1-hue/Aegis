"""Read-only CVE links from selected asset rows to a pinned public KEV snapshot.

The asset source commitment and producer judgments are never changed. A CVE
identifier match is a published reference link, not a finding of applicability,
successful exploitation, compromise, or permission to act on the asset.
"""
from __future__ import annotations

import re
from copy import deepcopy
from html import escape

from analyzer.kev_catalog import CatalogQueryError, CatalogUnavailable
from dashboard.integrated_assets import (
    MAX_ROWS,
    ORIGINS,
    IntegratedAssetError,
    canonical_sha256,
    validate_asset_id,
)

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ROW_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+\-/]{0,159}\Z")
_REFERENCE_ID = re.compile(r"asset-ref-[0-9a-f]{24}\Z")
_GROUPS = ("vulnerability_findings", "response_cases", "product_assessments")
MAX_CVES = 512
MAX_SOURCE_LINKS = 2048
_LIMITATIONS = [
    "공개 KEV 목록 등재와 실제 자산 영향·침해 판정은 별개입니다.",
    "고정 사본의 미등재는 자산 안전이나 취약점 부재의 근거가 아닙니다.",
    "현재 선택한 자료 범위의 명시적 CVE만 연결하며 원 판정·조치 승인은 변경하지 않습니다.",
]


class _InvalidInput(ValueError):
    pass


class _LimitExceeded(ValueError):
    pass


def _require(value):
    if not value:
        raise _InvalidInput("ASSET_CVE_INPUT_INVALID")


def _source_links(detail):
    """Use explicit identifier fields only, never narratives, packages or SIDs."""
    _require(type(detail) is dict and type(detail.get("asset")) is dict)
    validate_asset_id(detail["asset"].get("id"))
    _require(type(detail.get("context_sha256")) is str and _HASH.fullmatch(detail["context_sha256"]))
    selection = detail.get("origin_filter")
    accepted = {"measured": {"HISTORICAL_MEASURED"}, "synthetic": {"SYNTHETIC"},
                "unverified": {"NOT_VERIFIED"}, "all": ORIGINS}.get(selection)
    _require(accepted is not None)
    references = detail.get("references")
    _require(type(references) is list and len(references) <= MAX_ROWS)
    reference_origins = {}
    for row in references:
        _require(type(row) is dict and type(row.get("id")) is str
                 and _REFERENCE_ID.fullmatch(row["id"]) and row.get("origin") in accepted
                 and row["id"] not in reference_origins)
        reference_origins[row["id"]] = row["origin"]
    links, ignored = {}, 0
    for group in _GROUPS:
        rows = detail.get(group)
        _require(type(rows) is list and len(rows) <= MAX_ROWS)
        for row in rows:
            _require(type(row) is dict and row.get("origin") in accepted)
            row_id = row.get("finding_id" if group == "vulnerability_findings" else
                             "case_id" if group == "response_cases" else "product_sha256")
            _require(type(row_id) is str and _ROW_ID.fullmatch(row_id) and ".." not in row_id)
            _require(group != "product_assessments" or _HASH.fullmatch(row_id))
            refs = row.get("reference_ids")
            _require(type(refs) is list and 0 < len(refs) <= 6 and len(set(refs)) == len(refs)
                     and all(type(ref) is str and reference_origins.get(ref) == row["origin"] for ref in refs))
            ids = row.get("vulnerability_ids") if group == "response_cases" else [row.get("vulnerability_id")]
            _require(type(ids) is list and len(ids) <= 64 and all(type(value) is str and len(value) <= 160 for value in ids))
            for value in dict.fromkeys(ids):
                if not _CVE.fullmatch(value):
                    ignored += 1
                    continue
                link = {"group": group, "row_id": row_id, "origin": row["origin"], "reference_ids": sorted(refs)}
                entries = links.setdefault(value, [])
                if link not in entries:
                    entries.append(link)
                if len(links) > MAX_CVES or sum(map(len, links.values())) > MAX_SOURCE_LINKS:
                    raise _LimitExceeded("ASSET_CVE_REFERENCE_LIMIT_EXCEEDED")
    return links, ignored


def _base(detail):
    asset = detail.get("asset") if type(detail) is dict else None
    asset_id = asset.get("id") if type(asset) is dict else None
    context = detail.get("context_sha256") if type(detail) is dict else None
    return {"schema_version": 1, "status": "UNAVAILABLE", "reason": "ASSET_CVE_INPUT_INVALID",
            "asset_id": asset_id if type(asset_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", asset_id) else None,
            "source_context_sha256": context if type(context) is str and _HASH.fullmatch(context) else None,
            "origin": "EXTERNAL_PUBLISHED_REFERENCE", "source": None, "counts": None,
            "source_origin_counts": None, "rows": [], "asset_applicability": "NOT_EVALUATED",
            "incident_verdict": "NOT_EVALUATED", "runtime_verified": False, "actions_created": 0,
            "approval_requests": [], "limitations": list(_LIMITATIONS)}


def build_asset_kev(detail, catalog) -> dict:
    """Build a separate deterministic commitment; failure never means zero risk.

    The caller supplies the already selected asset projection and trusted loaded
    catalog. No network, model request, source read/write, or clock is used here.
    """
    result = _base(detail)
    try:
        links, ignored = _source_links(detail)
        if catalog is None:
            raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE")
        source, rows = catalog.metadata(), []
        origins = dict.fromkeys(sorted(ORIGINS), 0)
        for cve, entries in sorted(links.items()):
            value = catalog.lookup(cve)
            membership = value["catalog_membership"]
            record = value["record"]
            if (value["source"] != source or value["cve_id"] != cve or membership not in
                    {"IN_CATALOG", "NOT_LISTED_IN_THIS_SNAPSHOT"} or
                    (membership == "IN_CATALOG" and (type(record) is not dict or record.get("cveID") != cve)) or
                    (membership == "NOT_LISTED_IN_THIS_SNAPSHOT" and record is not None)):
                raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE")
            for entry in entries:
                origins[entry["origin"]] += 1
            rows.append({"cve_id": cve, "catalog_membership": membership,
                         "record": deepcopy(record), "asset_sources": entries,
                         "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED"})
        included = sum(row["catalog_membership"] == "IN_CATALOG" for row in rows)
        result.update(status="AVAILABLE", reason="KEV_REFERENCE_READY", source=deepcopy(source), rows=rows,
                      counts={"cves": len(rows), "in_catalog": included, "not_listed": len(rows) - included,
                              "source_links": sum(origins.values()), "non_cve_identifiers": ignored},
                      source_origin_counts=origins)
    except _LimitExceeded:
        result["reason"] = "ASSET_CVE_REFERENCE_LIMIT_EXCEEDED"
    except (_InvalidInput, IntegratedAssetError, TypeError, KeyError):
        result["reason"] = "ASSET_CVE_INPUT_INVALID"
    except (CatalogUnavailable, CatalogQueryError, OSError, AttributeError):
        result["reason"] = "KEV_REFERENCE_UNAVAILABLE"
    result["reference_sha256"] = canonical_sha256(result)
    return result


def _md(value):
    text = escape(str(value), quote=False).replace("\\", "\\\\")
    for char in "`*_{}[]()#+.!|~-":
        text = text.replace(char, "\\" + char)
    return text


def append_asset_kev_markdown(original: str, reference: dict) -> str:
    """Append a separately attributed reference annex, preserving the old prefix."""
    lines = ["", "", "## CISA KEV 공개 참고자료", "",
             "공개 목록 등재 · 실제 자산 영향 · 침해 판정 · 조치 승인을 구분합니다.",
             "원 자산 Context SHA-256: " + _md(reference["source_context_sha256"]),
             "공개 참고자료 SHA-256: " + _md(reference["reference_sha256"]),
             "이 KEV 연결의 자산 영향 평가: NOT_EVALUATED · 침해 판정: NOT_EVALUATED · 생성된 조치: 0", ""]
    if reference["status"] != "AVAILABLE":
        lines.append("공개 참고자료 연결: UNAVAILABLE · " + _md(reference["reason"]))
    else:
        source = reference["source"]
        lines.extend(["출처: CISA · 고정 사본 " + _md(source["catalog_version"]) +
                      " · 공개 시각 " + _md(source["date_released"]),
                      "사본 SHA-256: " + _md(source["sha256"]),
                      "수집 시각: " + _md(source["retrieved_at_utc"]) +
                      " · 고정 commit: " + _md(source["commit"]), ""])
        if not reference["rows"]:
            lines.append("선택한 자산 결과에 명시적 CVE 식별자가 없습니다. 안전 판정이 아닙니다.")
        for row in reference["rows"]:
            label = "공개 목록 등재" if row["catalog_membership"] == "IN_CATALOG" else "이 고정 사본에 미등재"
            lines.append("- " + _md(row["cve_id"]) + " · " + label + " · " +
                         "; ".join(_md(link["group"] + "/" + link["row_id"] + " [" + link["origin"] + "]")
                                   for link in row["asset_sources"]))
    lines.extend(["", *reference["limitations"]])
    return original + "\n".join(lines) + "\n"
