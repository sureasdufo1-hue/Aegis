"""Read-only loader and 3-State report renderer for security-audit runs.

Reads operator-generated `run-<N>` directories outside the target repository
(`~/security-audit-skill/Suricata-Snort-SOC-Lab`) without executing target code
or accepting HTTP-selected filesystem paths.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

MAX_JSON_BYTES = 2 * 1024 * 1024
_RUN_DIR_RE = re.compile(r"^run-([1-9][0-9]{0,4})\Z")


class SecurityAuditUnavailable(ValueError):
    """Raised when no valid security-audit run artifacts can be read."""


def default_audit_root() -> Path:
    external = Path.home() / "security-audit-skill" / "Suricata-Snort-SOC-Lab"
    if external.exists() and not external.is_symlink() and external.is_dir():
        return external
    bundled_demo = Path(__file__).resolve().parents[1] / "data" / "demo" / "security-audit"
    if bundled_demo.exists() and not bundled_demo.is_symlink() and bundled_demo.is_dir():
        return bundled_demo
    return external


def _read_bounded_json(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        raise SecurityAuditUnavailable("AUDIT_ARTIFACT_MISSING")
    stat = path.stat()
    if stat.st_size <= 0 or stat.st_size > MAX_JSON_BYTES:
        raise SecurityAuditUnavailable("AUDIT_ARTIFACT_SIZE_INVALID")
    raw = path.read_bytes()
    if len(raw) > MAX_JSON_BYTES:
        raise SecurityAuditUnavailable("AUDIT_ARTIFACT_SIZE_INVALID")
    return json.loads(raw.decode("utf-8"))


def _list_run_dirs(base_dir: Path) -> list[tuple[int, Path]]:
    if not base_dir.exists() or base_dir.is_symlink() or not base_dir.is_dir():
        return []
    found: list[tuple[int, Path]] = []
    for entry in base_dir.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        m = _RUN_DIR_RE.fullmatch(entry.name)
        if m:
            found.append((int(m.group(1)), entry))
    found.sort(key=lambda item: item[0])
    return found


def _load_single_run(run_dir: Path) -> dict[str, Any]:
    meta = _read_bounded_json(run_dir / "run-metadata.json")
    findings = _read_bounded_json(run_dir / "findings.json")
    ledger = _read_bounded_json(run_dir / "coverage-ledger.json")
    if not isinstance(meta, dict) or not isinstance(findings, list) or not isinstance(ledger, list):
        raise SecurityAuditUnavailable("AUDIT_ARTIFACT_SCHEMA_INVALID")

    confirmed = [f for f in findings if isinstance(f, dict) and f.get("verdict") == "confirmed"]
    needs_val = [f for f in findings if isinstance(f, dict) and f.get("verdict") == "needs_validation"]
    rejected = [f for f in findings if isinstance(f, dict) and f.get("verdict") == "rejected"]

    total_units = len(ledger)
    covered_units = sum(1 for u in ledger if isinstance(u, dict) and u.get("status") == "covered")
    candidate_units = sum(1 for u in ledger if isinstance(u, dict) and u.get("status") == "candidate")
    blocked_units = sum(1 for u in ledger if isinstance(u, dict) and u.get("status") == "blocked")
    deferred_units = sum(1 for u in ledger if isinstance(u, dict) and u.get("status") == "deferred")
    completed_units = covered_units + candidate_units
    coverage_ratio = round((completed_units / total_units) * 100, 1) if total_units else 0.0

    return {
        "run_id": str(meta.get("run_id") or run_dir.name),
        "source_ref": str(meta.get("source_ref") or ""),
        "source_ref_short": str(meta.get("source_ref") or "")[:7],
        "profile": str(meta.get("profile") or "standard"),
        "run_status": str(meta.get("run_status") or "unknown"),
        "execution_policy": str(meta.get("execution_policy") or "sandboxed-source-and-local-only"),
        "started_at": meta.get("started_at"),
        "completed_at": meta.get("completed_at"),
        "prior_runs": list(meta.get("prior_runs") or []),
        "notes": list(meta.get("notes") or []),
        "summary": {
            "confirmed_count": len(confirmed),
            "needs_validation_count": len(needs_val),
            "rejected_count": len(rejected),
            "total_units": total_units,
            "covered_units": covered_units,
            "candidate_units": candidate_units,
            "blocked_units": blocked_units,
            "deferred_units": deferred_units,
            "coverage_ratio_pct": coverage_ratio,
        },
        "findings": findings,
        "coverage_ledger": [
            {
                "coverage_id": str(u.get("coverage_id") or ""),
                "subsystem": str(u.get("subsystem") or ""),
                "surface": str(u.get("surface") or ""),
                "boundary": str(u.get("boundary") or ""),
                "attack_class": str(u.get("attack_class") or ""),
                "status": str(u.get("status") or ""),
                "prior_status": str(u.get("prior_status") or "none"),
                "result_fingerprints": list(u.get("result_fingerprints") or []),
                "reviewed_paths_count": len(u.get("reviewed_paths") or []),
                "checks_count": len(u.get("local_checks") or []),
                "unresolved": list(u.get("unresolved") or []),
            }
            for u in ledger
            if isinstance(u, dict)
        ],
    }


def _active_fingerprints(run_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(f["fingerprint"]): f
        for f in run_data["findings"]
        if isinstance(f, dict) and f.get("verdict") in {"confirmed", "needs_validation"} and f.get("fingerprint")
    }


def load_security_audit_snapshot(base_dir: Path | None = None, *, run_id: str | None = None) -> dict[str, Any]:
    root = default_audit_root() if base_dir is None else Path(base_dir)
    run_dirs = _list_run_dirs(root)
    if not run_dirs:
        return {
            "schema_version": 1,
            "scope": "SECURITY_AUDIT_SELF_ASSESSMENT_ONLY",
            "available": False,
            "latest_run": None,
            "run_history": [],
            "delta": None,
            "findings": [],
            "coverage_ledger": [],
        }

    loaded: list[dict[str, Any]] = []
    for _, rdir in run_dirs:
        try:
            loaded.append(_load_single_run(rdir))
        except (SecurityAuditUnavailable, OSError, ValueError, UnicodeError):
            continue

    if not loaded:
        raise SecurityAuditUnavailable("NO_VALID_AUDIT_RUNS")

    selected_idx = len(loaded) - 1
    if run_id is not None:
        if _RUN_DIR_RE.fullmatch(run_id) is None:
            raise SecurityAuditUnavailable("INVALID_RUN_ID")
        matches = [i for i, item in enumerate(loaded) if item["run_id"] == run_id]
        if not matches:
            raise SecurityAuditUnavailable("RUN_ID_NOT_FOUND")
        selected_idx = matches[0]

    latest = loaded[selected_idx]
    delta = None
    if selected_idx > 0:
        prev = loaded[selected_idx - 1]
        prev_active = _active_fingerprints(prev)
        curr_active = _active_fingerprints(latest)
        resolved = sorted(set(prev_active) - set(curr_active))
        persisting = sorted(set(prev_active) & set(curr_active))
        new_items = sorted(set(curr_active) - set(prev_active))
        delta = {
            "previous_run_id": prev["run_id"],
            "previous_source_ref_short": prev["source_ref_short"],
            "current_run_id": latest["run_id"],
            "current_source_ref_short": latest["source_ref_short"],
            "resolved_count": len(resolved),
            "persisting_count": len(persisting),
            "new_count": len(new_items),
            "resolved_items": [
                {"fingerprint": fp, "title": str(prev_active[fp].get("title") or fp)}
                for fp in resolved
            ],
            "persisting_fingerprints": persisting,
            "new_fingerprints": new_items,
        }

    history = [
        {
            "run_id": item["run_id"],
            "source_ref_short": item["source_ref_short"],
            "profile": item["profile"],
            "run_status": item["run_status"],
            "completed_at": item["completed_at"],
            "summary": item["summary"],
        }
        for item in loaded
    ]

    return {
        "schema_version": 1,
        "scope": "SECURITY_AUDIT_SELF_ASSESSMENT_ONLY",
        "available": True,
        "latest_run": {
            "run_id": latest["run_id"],
            "source_ref": latest["source_ref"],
            "source_ref_short": latest["source_ref_short"],
            "profile": latest["profile"],
            "run_status": latest["run_status"],
            "execution_policy": latest["execution_policy"],
            "started_at": latest["started_at"],
            "completed_at": latest["completed_at"],
            "prior_runs": latest["prior_runs"],
            "notes": latest["notes"],
            "summary": latest["summary"],
        },
        "run_history": history,
        "delta": delta,
        "findings": latest["findings"],
        "coverage_ledger": latest["coverage_ledger"],
    }


def render_audit_markdown(snapshot: dict[str, Any]) -> str:
    if not snapshot.get("available") or not snapshot.get("latest_run"):
        raise SecurityAuditUnavailable("NO_AUDIT_SNAPSHOT")
    run = snapshot["latest_run"]
    s = run["summary"]
    lines = [
        f"# AEGIS SOC Security Audit Report ({run['run_id']})",
        "",
        "## 1. 감사 메타데이터 및 실행 경계",
        f"- **Run ID:** `{run['run_id']}` (`{run['run_status']}`)",
        f"- **기준 커밋(Source Ref):** `{run['source_ref']}`",
        f"- **프로파일 / 실행 정책:** `{run['profile']}` / `{run['execution_policy']}`",
        f"- **완료 시각:** `{run.get('completed_at') or 'N/A'}`",
        f"- **커버리지 원장:** {s['covered_units'] + s['candidate_units']} / {s['total_units']} 유닛 완료 ({s['coverage_ratio_pct']}%)",
        "",
        "## 2. 3-State 판정 요약",
        "| 판정 상태 | 건수 | 의미 |",
        "|---|---:|---|",
        f"| `CONFIRMED` | {s['confirmed_count']} | 소스 근거 + 독립 재현 완료 (심각도 부여) |",
        f"| `NEEDS_VALIDATION` | {s['needs_validation_count']} | 소스 근거 확보, 환경/샌드박스 검증 대기 (심각도 미부여) |",
        f"| `REJECTED` | {s['rejected_count']} | 독립 검증으로 기각 또는 패치 해소 확인 |",
        "",
    ]
    delta = snapshot.get("delta")
    if delta:
        lines.extend([
            f"## 3. 회차별 개선 비교 (`{delta['previous_run_id']}` → `{delta['current_run_id']}`)",
            f"- **해소된 항목:** {delta['resolved_count']}건",
            f"- **잔존 항목:** {delta['persisting_count']}건",
            f"- **신규 항목:** {delta['new_count']}건",
            "",
        ])
        for item in delta.get("resolved_items", []):
            lines.append(f"  - [해소] `{item['fingerprint']}` — {item['title']}")
        lines.append("")

    lines.append("## 4. 상세 판정 레코드 (Trace · Evidence · Verification)")
    for rec in snapshot.get("findings", []):
        verdict = str(rec.get("verdict") or "").upper()
        lines.extend([
            f"### [{verdict}] {rec.get('title', '')}",
            f"- **Fingerprint:** `{rec.get('fingerprint', '')}`",
            f"- **설명:** {rec.get('description', '')}",
        ])
        if rec.get("root_cause"):
            lines.append(f"- **근본 원인:** {rec['root_cause']}")
        elif rec.get("claimed_root_cause"):
            lines.append(f"- **추정 근본 원인:** {rec['claimed_root_cause']}")
        if rec.get("reason"):
            lines.append(f"- **기각/해소 사유:** {rec['reason']}")
        if rec.get("blockers"):
            lines.append("- **검증 블로커:** " + " / ".join(str(b) for b in rec["blockers"]))
        if rec.get("trace"):
            lines.append("- **경로 추적(Trace):**")
            for step in rec["trace"]:
                lines.append(
                    f"  - `{step.get('kind')}` `{step.get('file')}:{step.get('line')}` "
                    f"(`{step.get('scope')}`): {step.get('description')}"
                )
        lines.append("")

    lines.extend([
        "## 5. 커버리지 원장 (Coverage Ledger)",
        "| 서브시스템 | 신뢰 경계 | 공격 분류 | 상태 | 검토 파일 |",
        "|---|---|---|---|---:|",
    ])
    for unit in snapshot.get("coverage_ledger", []):
        lines.append(
            f"| `{unit['subsystem']}` | `{unit['boundary']}` | `{unit['attack_class']}` "
            f"| `{unit['status']}` | {unit['reviewed_paths_count']} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_audit_html(snapshot: dict[str, Any]) -> str:
    """Escape every dynamic field; zero inline script or untrusted HTML."""
    md = render_audit_markdown(snapshot)
    run = snapshot["latest_run"]
    s = run["summary"]
    esc = lambda v: html.escape(str(v), quote=True)  # noqa: E731

    delta_html = ""
    delta = snapshot.get("delta")
    if delta:
        items_html = "".join(
            f"<li><code>{esc(it['fingerprint'])}</code> — {esc(it['title'])}</li>"
            for it in delta.get("resolved_items", [])
        ) or "<li>이전 회차 대비 해소 항목 없음</li>"
        delta_html = (
            f"<section class='card delta'><h2>회차별 개선 비교 ({esc(delta['previous_run_id'])} → {esc(delta['current_run_id'])})</h2>"
            f"<p>해소 <strong>{esc(delta['resolved_count'])}</strong>건 · "
            f"잔존 <strong>{esc(delta['persisting_count'])}</strong>건 · "
            f"신규 <strong>{esc(delta['new_count'])}</strong>건</p>"
            f"<ul>{items_html}</ul></section>"
        )

    ledger_rows = "".join(
        f"<tr><td><code>{esc(u['subsystem'])}</code></td><td><code>{esc(u['boundary'])}</code></td>"
        f"<td>{esc(u['attack_class'])}</td><td><span class='badge badge-{esc(u['status'])}'>{esc(u['status'])}</span></td>"
        f"<td style='text-align:right'>{esc(u['reviewed_paths_count'])}</td></tr>"
        for u in snapshot.get("coverage_ledger", [])
    )

    finding_cards = "".join(
        f"<article class='finding finding-{esc(rec.get('verdict', ''))}'>"
        f"<div class='finding-head'><span class='badge badge-{esc(rec.get('verdict', ''))}'>{esc(str(rec.get('verdict', '')).upper())}</span>"
        f"<code>{esc(rec.get('fingerprint', ''))}</code></div>"
        f"<h3>{esc(rec.get('title', ''))}</h3>"
        f"<p>{esc(rec.get('description', ''))}</p>"
        f"{('<p><strong>사유:</strong> ' + esc(rec['reason']) + '</p>') if rec.get('reason') else ''}"
        f"</article>"
        for rec in snapshot.get("findings", [])
    )

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>AEGIS SOC Security Audit Report — {esc(run['run_id'])}</title>
<style>
body{{font-family:'Malgun Gothic',-apple-system,Segoe UI,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;line-height:1.6}}
.wrap{{max-width:960px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:32px;box-shadow:0 4px 20px rgba(15,23,42,.06)}}
h1{{margin:0 0 8px;font-size:22px}}
h2{{font-size:15px;margin:24px 0 10px;border-left:4px solid #2563eb;padding-left:10px}}
.meta{{font-size:12px;color:#475569;margin-bottom:18px}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}}
.kpi{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px}}
.kpi strong{{display:block;font-size:20px;margin-top:4px}}
.card.delta{{background:#eff6ff;border:1px solid #bfdbfe;border-radius:8px;padding:14px 16px;margin:16px 0}}
.finding{{border:1px solid #e2e8f0;border-radius:8px;padding:14px 16px;margin:10px 0}}
.finding h3{{margin:6px 0;font-size:14px}}
.finding-head{{display:flex;gap:8px;align-items:center;font-size:12px}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}}
.badge-confirmed{{background:#fee2e2;color:#991b1b}}
.badge-needs_validation{{background:#fef3c7;color:#92400e}}
.badge-rejected,.badge-covered{{background:#dcfce7;color:#166534}}
.badge-candidate{{background:#e0f2fe;color:#075985}}
table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}}
th,td{{border:1px solid #e2e8f0;padding:8px;text-align:left}}
th{{background:#f1f5f9}}
code{{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:11px}}
pre{{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow-x:auto;font-size:11px;white-space:pre-wrap}}
</style>
</head>
<body>
<div class="wrap">
  <h1>AEGIS SOC 자가 보안 감사 보고서 ({esc(run['run_id'])})</h1>
  <div class="meta">기준 커밋 <code>{esc(run['source_ref'])}</code> · 프로파일 <code>{esc(run['profile'])}</code> · 정책 <code>{esc(run['execution_policy'])}</code> · 완료 <code>{esc(run.get('completed_at') or 'N/A')}</code></div>
  <div class="kpis">
    <div class="kpi"><span>커버리지 완료율</span><strong>{esc(s['coverage_ratio_pct'])}%</strong></div>
    <div class="kpi"><span>확정 취약점 (CONFIRMED)</span><strong>{esc(s['confirmed_count'])}</strong></div>
    <div class="kpi"><span>검증 대기 (NEEDS_VALIDATION)</span><strong>{esc(s['needs_validation_count'])}</strong></div>
    <div class="kpi"><span>기각 · 해소 (REJECTED)</span><strong>{esc(s['rejected_count'])}</strong></div>
  </div>
  {delta_html}
  <h2>3-State 판정 상세</h2>
  {finding_cards}
  <h2>커버리지 원장 (Coverage Ledger)</h2>
  <table>
    <thead><tr><th>서브시스템</th><th>신뢰 경계</th><th>공격 분류</th><th>상태</th><th>검토 파일</th></tr></thead>
    <tbody>{ledger_rows}</tbody>
  </table>
  <h2>원문 Markdown 요약</h2>
  <pre>{esc(md)}</pre>
</div>
</body>
</html>"""
