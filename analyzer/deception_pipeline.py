"""Fast-Path (Deterministic ms Containment) + Slow-Path (Async AI Briefing) Dual Pipeline.

Architecture:
- Fast-Path: Evaluates zero-FP deception alerts (Wazuh 100141, 100142, 100143) in milliseconds,
  updates MaliciousIpFeed, and executes bounded kernel-TTL nftables auto-containment.
- Slow-Path: Runs asynchronously in a background worker thread after Fast-Path returns,
  producing a grounded SOC analyst briefing (timeline, MITRE ATT&CK 19.2 mapping, TTL
  maintain/extend recommendation) via Ollama Qwen2.5 7B when online or deterministic fallback
  when offline (zero impact on Fast-Path latency).
"""
from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from analyzer.deception_containment import DEFAULT_TTL_SECONDS, MaliciousIpFeed, WatchlistEntry

RULE_ATTACK_MAP = {
    "100140": ("T1552.001", "Unsecured Credentials: Credentials In Files (Gingerbread Decoy Accessed)"),
    "100141": ("T1078", "Valid Accounts: Synthetic Honey-Token Replay Attempted"),
    "100142": ("T1078 / T1110", "Confirmed Active Intruder Chain: Repeated Synthetic Honey-Token Replay"),
    "100143": ("T1046 / T1021.004", "Non-Web Honey-Port Probe (TCP Port 3000 Fake SSH Banner)"),
}


@dataclass(frozen=True)
class SlowPathBriefing:
    job_id: str
    ip: str
    trigger_rule_id: str
    manager_alert_id: str
    containment_status: str
    ttl_seconds: int
    mitre_technique: str
    timeline_summary: str
    recommendation: str
    ai_mode: str  # OLLAMA_LIVE | DETERMINISTIC_FALLBACK
    fast_path_ms: float
    slow_path_ms: float
    created_at_utc: str


def _try_ollama_summary(prompt: str, *, endpoint: str = "http://127.0.0.1:11434/api/generate",
                        model: str = "qwen2.5:7b-instruct-q4_K_M", timeout: float = 3.0) -> str | None:
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            text = str(data.get("response", "")).strip()
            return text[:600] if text else None
    except Exception:
        return None


class DualPathDeceptionPipeline:
    """Separates millisecond Fast-Path containment from asynchronous Slow-Path AI analysis."""

    def __init__(
        self,
        watchlist_path: Path,
        briefings_path: Path,
        *,
        executor: Callable[[str], tuple[int, str]] | None = None,
        ai_summarizer: Callable[[str], str | None] | None = None,
        clock: Callable[[], datetime] | None = None,
    ):
        self.feed = MaliciousIpFeed(watchlist_path, clock=clock)
        self.briefings_path = Path(briefings_path)
        self._executor = executor
        self._ai_summarizer = ai_summarizer if ai_summarizer is not None else _try_ollama_summary
        self._clock = clock or (lambda: datetime.now(UTC))
        self._briefings_lock = threading.RLock()
        self._queue: queue.Queue[tuple[WatchlistEntry, float] | None] = queue.Queue()
        self._worker = threading.Thread(target=self._run_slow_path, name="aegis-slow-path-ai", daemon=True)
        self._worker.start()

    def load_briefings(self) -> list[dict]:
        if not self.briefings_path.exists():
            return []
        try:
            data = json.loads(self.briefings_path.read_text(encoding="utf-8"))
            return data.get("briefings", []) if isinstance(data, dict) else []
        except (ValueError, OSError):
            return []

    def _save_briefing(self, briefing: SlowPathBriefing) -> None:
        with self._briefings_lock:
            items = self.load_briefings()
            items.append(asdict(briefing))
            self.briefings_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "schema_version": 1,
                "scope": "AEGIS_SLOW_PATH_AI_BRIEFINGS",
                "updated_at_utc": self._clock().isoformat(),
                "briefings": items[-50:],
            }
            tmp_path = self.briefings_path.with_suffix(self.briefings_path.suffix + ".tmp")
            tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_path, self.briefings_path)

    def handle_alert_fast_path(
        self,
        *,
        src_ip: str,
        rule_id: str,
        manager_alert_id: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> tuple[WatchlistEntry | None, float]:
        """Execute deterministic Fast-Path containment and enqueue async Slow-Path AI briefing."""
        t0 = time.perf_counter()
        entry = self.feed.evaluate_and_record(
            src_ip=src_ip,
            rule_id=rule_id,
            manager_alert_id=manager_alert_id,
            ttl_seconds=ttl_seconds,
            executor=self._executor,
        )
        fast_ms = round((time.perf_counter() - t0) * 1000, 3)
        if entry is not None and entry.status in {"BLOCKED", "DRY_RUN"}:
            self._queue.put((entry, fast_ms))
        return entry, fast_ms

    def _run_slow_path(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                entry, fast_ms = item
                t0 = time.perf_counter()
                technique, desc = RULE_ATTACK_MAP.get(entry.trigger_rule_id, ("T1595", "Deception Event"))
                prompt = (
                    f"Summarize SOC deception containment in 2 short Korean sentences. "
                    f"IP={entry.ip}, Rule={entry.trigger_rule_id}, ATT&CK={technique}, "
                    f"Status={entry.status}, TTL={entry.ttl_seconds}s."
                )
                ai_text = self._ai_summarizer(prompt)
                if ai_text:
                    summary = ai_text
                    ai_mode = "OLLAMA_LIVE"
                else:
                    summary = (
                        f"[Fast-Path {fast_ms}ms 완료] 출발지 {entry.ip}에서 기만 규칙 {entry.trigger_rule_id}"
                        f"({desc})이 감지되어 {entry.status}(TTL {entry.ttl_seconds}s) 조치됨."
                    )
                    ai_mode = "DETERMINISTIC_FALLBACK"
                rec = (
                    "MAINTAIN_TTL_AND_REVIEW_SESSION: 기만 기반 확정 침입 시도이므로 TTL 유지 및 분석가 후속 검토 권고"
                    if entry.trigger_rule_id in {"100142", "100143"}
                    else "MONITOR_FOR_REPLAY: 단일 기만 신호 관측, 추가 재사용 여부 추적"
                )
                slow_ms = round((time.perf_counter() - t0) * 1000, 3)
                briefing = SlowPathBriefing(
                    job_id=f"sp-{entry.manager_alert_id}",
                    ip=entry.ip,
                    trigger_rule_id=entry.trigger_rule_id,
                    manager_alert_id=entry.manager_alert_id,
                    containment_status=entry.status,
                    ttl_seconds=entry.ttl_seconds,
                    mitre_technique=technique,
                    timeline_summary=summary,
                    recommendation=rec,
                    ai_mode=ai_mode,
                    fast_path_ms=fast_ms,
                    slow_path_ms=slow_ms,
                    created_at_utc=self._clock().isoformat(),
                )
                self._save_briefing(briefing)
            finally:
                self._queue.task_done()

    def wait_slow_path(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.02)

    def close(self) -> None:
        self._queue.put(None)
        self._worker.join(timeout=3.0)
