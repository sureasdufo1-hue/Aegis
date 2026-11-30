"""Saved proposal inventory; document publication is separate from operation."""
import hashlib
import json
from datetime import UTC, datetime

from analyzer.investigation import _md
from dashboard.investigation_followup import published_saved_candidate


def build_improvement_queue(works, sources, *, publication=published_saved_candidate):
    entries, conflicts = {}, set()
    for source in sources:
        if source["status"] != "AVAILABLE":
            continue
        for record in source["records"]:
            key = record["candidate_id"]
            bound = {k: v for k, v in record.items() if k != "created_at_utc"}
            encoded = json.dumps(bound, sort_keys=True, ensure_ascii=False, allow_nan=False)
            if key in entries:
                if entries[key][0] != encoded:
                    conflicts.add(key)
                else:
                    entries[key][2].append(source["name"])
                continue
            entries[key] = (encoded, record, [source["name"]])
    candidates = []
    for key, (_, record, providers) in entries.items():
        if key in conflicts:
            continue
        if (record["status"] != "PROPOSAL_ONLY" or record["applied"] is not False or
                record["actions_created"] != 0 or record.get("approval_requests", []) != []):
            raise ValueError("SAVED_PROPOSAL_SCOPE_INVALID")
        if "work_id" in record:
            linked = [w for w in works if w["work_id"] == record["work_id"]]
        else:
            linked = [w for w in works if w["context"]["subject_type"] == "case" and
                      w["context"]["subject_id"] == record["case_id"] and w["context"]["origin"] == "measured"]
        proof = publication(record)
        published = (proof["published_playbook"] if proof and
                     proof.get("scope") == "PUBLISHED_OBSERVATION_FOLLOWUP_PROCEDURE_ONLY" else None)
        candidates.append({"candidate_id": key, "providers": sorted(set(providers)),
                           "source_origin": record.get("source_origin", record.get("origin", "NOT_VERIFIED")),
                           "kind": record["kind"], "created_at_utc": record["created_at_utc"],
                           "lesson": record["lesson"], "proposed_change": record["proposed_change"],
                           "expected_result": record["expected_result"],
                           "recorded_status": "PROPOSAL_ONLY", "recorded_applied": False,
                           "review_status": "SAVED_LOCAL_REVIEW_NOT_CURRENT_ATTESTATION",
                           "current_binding": "NOT_CHECKED", "operational_application": "NOT_VERIFIED",
                           "retest": "NOT_VERIFIED", "publication": published,
                           "document_state": "CONFIRMED_PROCEDURE_TEXT" if published else "NOT_VERIFIED",
                           "links": [{"work_id": w["work_id"], "revision": w["revision"],
                                      "status": w["status"], "title": w["context"]["title"],
                                      "proposal_work_revision": record.get("work_revision"),
                                      "revision_binding": ("NOT_RECORDED" if "work_revision" not in record else
                                                           "SAME_SAVED_REVISION" if w["revision"] == record["work_revision"] else "WORK_REVISED")}
                                     for w in linked]})
    candidates.sort(key=lambda r: (r["created_at_utc"], r["candidate_id"]), reverse=True)
    complete = bool(sources) and all(s["status"] == "AVAILABLE" for s in sources) and not conflicts
    payload = {"scope": "STORED_IMPROVEMENT_QUEUE_ONLY", "sources": [
        {"name": s["name"], "status": s["status"],
         "count": len(s["records"]) if s["status"] == "AVAILABLE" else None} for s in sources],
        "status": "AVAILABLE" if complete else "PARTIAL",
        "candidate_count": len(candidates) if complete else None,
        "read_candidate_count": len(candidates), "conflicting_candidate_ids": sorted(conflicts),
        "displayed": min(100, len(candidates)), "truncated": len(candidates) > 100,
        "document_confirmed_count": sum(c["publication"] is not None for c in candidates),
        "candidates": candidates[:100], "writable": False, "model_calls": 0, "actions_created": 0,
        "approval_status": "NOT_ASSESSED", "snapshot_scope": "INDEPENDENT_SAVED_STORES_NOT_ATOMIC"}
    payload["snapshot_sha256"] = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                                          separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    payload["generated_at_utc"] = datetime.now(UTC).isoformat()
    lines = ["# 보존 개선 후보 현황", "", "저장 제안·문서 본문 반영·현재 운영 적용·재시험은 별개입니다.",
             "현재 원천/AI 검토 결속과 운영 승인은 확인하지 않았습니다. 서로 독립된 저장소의 읽기 결과입니다.",
             f"스냅샷 SHA-256: {payload['snapshot_sha256']}",
             f"읽은 후보: {len(candidates)} / 전체 수: {len(candidates) if complete else '미확인'}"]
    for source in payload["sources"]:
        lines.append(f"- 저장소 {_md(source['name'])}: {_md(source['status'])} / {source['count'] if source['count'] is not None else '미확인'}")
    if payload["truncated"]:
        lines.append("앞100건만 표시합니다.")
    for row in payload["candidates"]:
        lines += ["", f"## {_md(row['kind'])} · {row['candidate_id']}",
                  "- 저장 상태: PROPOSAL_ONLY / recorded_applied=false",
                  f"- 교훈: {_md(row['lesson'])}", f"- 제안: {_md(row['proposed_change'])}",
                  f"- 향후 수용 기준: {_md(row['expected_result'])}",
                  f"- 문서 반영: {_md(row['document_state'])}",
                  "- 현재 운영 적용·재시험·승인: 미확인"]
        if row["publication"]:
            lines.append(f"- 확인한 절차 문서: {_md(row['publication']['path'])} / {row['publication']['sha256']}")
        for link in row["links"]:
            lines.append(f"- 연결 업무: {link['work_id']} / 저장 개정 {link['revision']} / {_md(link['status'])} / {_md(link['revision_binding'])}")
        if not row["links"]:
            lines.append("- 등록 업무 연결: 미확인")
    payload["report_markdown"] = "\n".join(lines)
    payload["report_sha256"] = hashlib.sha256(payload["report_markdown"].encode()).hexdigest()
    return payload
