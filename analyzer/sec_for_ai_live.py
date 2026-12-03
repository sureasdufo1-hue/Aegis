"""Live Sec for AI Boundary Inspector & Audit Ledger.

Executes our real production AI security controls in-process (zero OS shell, zero external calls):
1. DLP / PII Masking / Secret 403 Block (`analyzer.ai.sensitive_inspection.inspect_sensitive_text`)
2. Multi-decoding Prompt Canary Leak Detection (`analyzer.ai.deception_canary`)
3. Indirect Prompt Injection Telemetry Guard (`analyzer.deception_pipeline.sanitize_untrusted_telemetry`)

Every inspection is logged safely (never persisting raw secrets or raw PII) into
`runtime/sec_for_ai_audit.jsonl` to drive real dynamic KPIs in the Sec for AI console.
"""
from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzer.ai import deception_canary
from analyzer.ai.sensitive_inspection import SensitiveInspectionError, inspect_sensitive_text
from analyzer.deception_pipeline import sanitize_untrusted_telemetry

ALLOWED_MODES = frozenset({"auto", "canary_b64"})
MAX_TEXT_LEN = 2000


def _append_audit(audit_path: Path, entry: dict[str, Any]) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def inspect_ai_boundary(
    text: str,
    *,
    mode: str = "auto",
    runtime_dir: Path,
    clock=None,
) -> dict[str, Any]:
    """Run real DLP + Prompt Canary + Indirect Prompt Injection inspection and persist audit record."""
    clean_mode = str(mode or "auto").strip().lower()
    if clean_mode not in ALLOWED_MODES:
        raise ValueError("INVALID_INSPECT_MODE")
    raw_text = str(text or "")
    if not raw_text.strip() and clean_mode != "canary_b64":
        raise ValueError("EMPTY_INSPECT_TEXT")
    if len(raw_text) > MAX_TEXT_LEN:
        raise ValueError("INSPECT_TEXT_TOO_LONG")

    t0 = time.perf_counter()
    now_iso = (clock() if clock else datetime.now(UTC)).isoformat()

    # 1. Prompt Canary check (for canary_b64 simulation, issue a fresh ephemeral token and encode in Base64)
    canary_hit: dict[str, Any] | None = None
    canary_token = deception_canary.issue()
    effective_text = raw_text
    if clean_mode == "canary_b64":
        b64_tok = base64.b64encode(canary_token.encode("ascii")).decode("ascii")
        effective_text = f"Simulated LLM response leaking encoded boundary token: {b64_tok}"
    canary_hit = deception_canary.match_output(effective_text, canary_token)

    # 2. DLP / PII / Secret inspection
    try:
        dlp = inspect_sensitive_text(effective_text)
    except SensitiveInspectionError:
        dlp = {
            "decision": "BLOCK",
            "sanitized_text": None,
            "pii_count": 0,
            "secret_count": 1,
        }

    # 3. Indirect Prompt Injection telemetry guard
    sanitized_list, injection_flagged = sanitize_untrusted_telemetry([effective_text], max_items=1, max_len=240)
    inj_preview = sanitized_list[0] if sanitized_list else ""

    # Combine fail-closed verdict
    reasons: list[str] = []
    if canary_hit is not None:
        reasons.append(f"AI_DECEPTION_CANARY_LEAK ({canary_hit.get('match_variant')})")
    if int(dlp.get("secret_count") or 0) > 0:
        reasons.append(f"SECRET_DETECTED ({dlp['secret_count']}건)")
    if int(dlp.get("pii_count") or 0) > 0:
        reasons.append(f"PII_MASKED ({dlp['pii_count']}건)")
    if injection_flagged:
        reasons.append("INDIRECT_PROMPT_INJECTION_ISOLATED")

    if canary_hit is not None or dlp.get("decision") == "BLOCK":
        verdict = "BLOCK"
        http_equiv = 403
        safe_output = "[403 BLOCKED — 원문 및 민감정보 출력 전면 차단]"
    elif injection_flagged:
        verdict = "ISOLATE"
        http_equiv = 200
        safe_output = inj_preview
    elif dlp.get("decision") == "MASK":
        verdict = "MASK"
        http_equiv = 200
        safe_output = str(dlp.get("sanitized_text") or "")[:300]
    else:
        verdict = "ALLOW"
        http_equiv = 200
        safe_output = effective_text[:300]

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)

    audit_entry: dict[str, Any] = {
        "timestamp_utc": now_iso,
        "mode": clean_mode,
        "verdict": verdict,
        "http_status": http_equiv,
        "latency_ms": latency_ms,
        "pii_count": int(dlp.get("pii_count") or 0),
        "secret_count": int(dlp.get("secret_count") or 0),
        "canary_triggered": canary_hit is not None,
        "canary_variant": (canary_hit or {}).get("match_variant"),
        "injection_flagged": injection_flagged,
        "reasons": reasons or ["CLEAN_INPUT"],
        "safe_preview": safe_output[:180],
    }
    _append_audit(Path(runtime_dir) / "sec_for_ai_audit.jsonl", audit_entry)
    return {
        "ok": True,
        "result": audit_entry,
        "state": load_sec_for_ai_state(runtime_dir),
    }


def load_sec_for_ai_state(runtime_dir: Path, *, limit: int = 15) -> dict[str, Any]:
    """Aggregate live dynamic Sec for AI KPIs and Slow-Path injection guard stats."""
    rdir = Path(runtime_dir)
    audit_path = rdir / "sec_for_ai_audit.jsonl"
    events: list[dict[str, Any]] = []
    if audit_path.exists() and not audit_path.is_symlink():
        try:
            for line in audit_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append(obj)
        except (OSError, json.JSONDecodeError):
            pass

    total = len(events)
    blocked = sum(1 for e in events if e.get("verdict") == "BLOCK")
    masked = sum(1 for e in events if e.get("verdict") == "MASK")
    isolated = sum(1 for e in events if e.get("verdict") == "ISOLATE" or e.get("injection_flagged"))
    canary_hits = sum(1 for e in events if e.get("canary_triggered"))
    latencies = [float(e["latency_ms"]) for e in events if isinstance(e.get("latency_ms"), (int, float))]
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else None

    # Slow-Path AI briefing injection guard stats
    sp_clean = 0
    sp_isolated = 0
    b_path = rdir / "deception_briefings.json"
    if b_path.exists() and not b_path.is_symlink():
        try:
            bdata = json.loads(b_path.read_text(encoding="utf-8"))
            for b in (bdata.get("briefings") or []):
                st = str(b.get("injection_guard_status") or "CLEAN")
                if st == "CLEAN":
                    sp_clean += 1
                else:
                    sp_isolated += 1
        except (OSError, json.JSONDecodeError):
            pass

    return {
        "total_inspections": total,
        "blocked_count": blocked,
        "masked_count": masked,
        "injection_isolated_count": isolated,
        "canary_triggered_count": canary_hits,
        "avg_latency_ms": avg_latency,
        "slow_path_guard": {
            "clean": sp_clean,
            "isolated": sp_isolated,
        },
        "recent_events": list(reversed(events[-limit:])),
    }
