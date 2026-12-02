"""Real-time SOC Webhook Alerter (Discord / Telegram / Slack) with cooldown & host allowlist.

Evaluates live Highpass Production SRE/security telemetry and Honeypot EDL
blocks, deduplicates alerts via persistent cooldown (`runtime/alert_state.json`),
always logs alerts locally to `runtime/live_alert_history.jsonl`, and dispatches
to configured Discord/Telegram/Slack HTTPS webhooks when present.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ALLOWED_WEBHOOK_HOSTS = frozenset({
    "discord.com",
    "discordapp.com",
    "api.telegram.org",
    "hooks.slack.com",
})
DEFAULT_COOLDOWN_SECONDS = 300
SEVERITY_COLORS = {
    "CRITICAL": 0xEF4444,
    "HIGH": 0xF59E0B,
    "MEDIUM": 0x3B82F6,
    "INFO": 0x10B981,
}


@dataclass(frozen=True)
class LiveAlert:
    dedup_key: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    title: str
    message: str
    source: str
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_allowed_webhook_url(url: str) -> bool:
    """Strict HTTPS + host allowlist to prevent SSRF via webhook configuration."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_WEBHOOK_HOSTS


def load_webhook_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load webhook settings from JSON file and/or environment variables."""
    cfg: dict[str, Any] = {
        "enabled": True,
        "cooldown_seconds": DEFAULT_COOLDOWN_SECONDS,
        "discord_webhook_url": os.environ.get("AEGIS_DISCORD_WEBHOOK_URL", "").strip(),
        "slack_webhook_url": os.environ.get("AEGIS_SLACK_WEBHOOK_URL", "").strip(),
        "telegram_bot_token": os.environ.get("AEGIS_TELEGRAM_BOT_TOKEN", "").strip(),
        "telegram_chat_id": os.environ.get("AEGIS_TELEGRAM_CHAT_ID", "").strip(),
    }
    if config_path and config_path.exists() and not config_path.is_symlink():
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in cfg:
                    if key in raw and raw[key] not in (None, ""):
                        cfg[key] = raw[key]
        except (OSError, ValueError):
            pass
    return cfg


def evaluate_highpass_alerts(summary: dict[str, Any], *, now_iso: str | None = None) -> list[LiveAlert]:
    """Derive actionable SOC/SRE alerts from a Highpass Production telemetry snapshot."""
    ts = now_iso or datetime.now(UTC).isoformat()
    alerts: list[LiveAlert] = []
    fqdn = str(summary.get("fqdn") or "aegis-highpass-soc.japaneast.cloudapp.azure.com")
    sre = summary.get("sre_health") if isinstance(summary.get("sre_health"), dict) else {}
    https_info = sre.get("https") if isinstance(sre.get("https"), dict) else {}
    cats = summary.get("categories") if isinstance(summary.get("categories"), dict) else {}
    sb = summary.get("status_buckets") if isinstance(summary.get("status_buckets"), dict) else {}

    if https_info and not https_info.get("service_up", True):
        alerts.append(LiveAlert(
            dedup_key="highpass:service_down",
            severity="CRITICAL",
            title="Highpass Production Service DOWN",
            message=f"{fqdn} /api/health returned HTTP {https_info.get('http_status', 0)} (DB UP={https_info.get('database_up')}).",
            source="prod-highpass-01",
            timestamp_utc=ts,
        ))

    inj_cnt = int(cats.get("injection_attack") or 0)
    if inj_cnt > 0:
        alerts.append(LiveAlert(
            dedup_key="highpass:injection_attack",
            severity="CRITICAL",
            title=f"Highpass Web Injection / Traversal Detected ({inj_cnt} hits)",
            message=f"Active SQLi/XSS/Path Traversal patterns observed on {fqdn}. Inspect #alerts or #investigation immediately.",
            source="prod-highpass-01",
            timestamp_utc=ts,
        ))

    cnt_5xx = int(sb.get("5xx") or 0)
    if cnt_5xx > 0:
        alerts.append(LiveAlert(
            dedup_key="highpass:http_5xx",
            severity="HIGH",
            title=f"Highpass HTTP 5xx Server Errors ({cnt_5xx} hits)",
            message=f"{cnt_5xx} server errors detected on {fqdn}. Check container logs (`hipass-control-api`, `hipass-postgres`).",
            source="prod-highpass-01",
            timestamp_utc=ts,
        ))

    tls_days = https_info.get("tls_days_remaining")
    if isinstance(tls_days, int) and tls_days <= 14:
        alerts.append(LiveAlert(
            dedup_key="highpass:tls_expiry",
            severity="MEDIUM",
            title=f"Highpass TLS Certificate Expiring Soon (D-{tls_days})",
            message=f"Let's Encrypt certificate for {fqdn} expires in {tls_days} days. Verify Caddy ACME renewal.",
            source="prod-highpass-01",
            timestamp_utc=ts,
        ))

    return alerts


def evaluate_edl_block_alerts(added_ips: list[str], *, gateway_target: str, now_iso: str | None = None) -> list[LiveAlert]:
    """Create alerts for newly promoted & kernel-blocked EDL attacker IPs."""
    if not added_ips:
        return []
    ts = now_iso or datetime.now(UTC).isoformat()
    ip_list = ", ".join(added_ips[:10])
    return [
        LiveAlert(
            dedup_key=f"edl:blocked:{','.join(sorted(added_ips))}",
            severity="HIGH",
            title=f"Honeypot -> Highpass EDL Auto-Blocked {len(added_ips)} New IP(s)",
            message=f"Pre-emptively blocked [{ip_list}] on {gateway_target} (table inet aegis_edl).",
            source="deception-edl",
            timestamp_utc=ts,
        )
    ]


def _post_json(url: str, payload: dict[str, Any], *, timeout: float = 4.0) -> tuple[bool, str]:
    if not is_allowed_webhook_url(url):
        return False, "WEBHOOK_URL_NOT_ALLOWED"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "Aegis-SOC-Alerter/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except (urllib.error.URLError, OSError) as exc:
        return False, str(exc)


class LiveAlertDispatcher:
    """Cooldown-aware alert dispatcher with local JSONL audit log + Discord/Slack/Telegram delivery."""

    def __init__(
        self,
        *,
        config_path: Path,
        state_path: Path,
        history_path: Path,
        clock=None,
    ):
        self.config_path = Path(config_path)
        self.state_path = Path(state_path)
        self.history_path = Path(history_path)
        self._clock = clock or time.time

    def _load_state(self) -> dict[str, float]:
        if not self.state_path.exists():
            return {}
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            return {str(k): float(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self, state: dict[str, float]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(self.state_path.suffix + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _append_history(self, record: dict[str, Any]) -> None:
        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        with self.history_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def dispatch(self, alerts: list[LiveAlert], *, force: bool = False) -> list[dict[str, Any]]:
        if not alerts:
            return []
        cfg = load_webhook_config(self.config_path)
        if not cfg.get("enabled", True) and not force:
            return []

        cooldown = int(cfg.get("cooldown_seconds") or DEFAULT_COOLDOWN_SECONDS)
        now_ts = float(self._clock())
        state = self._load_state()
        results: list[dict[str, Any]] = []

        for alert in alerts:
            last_sent = state.get(alert.dedup_key, 0.0)
            if not force and (now_ts - last_sent) < cooldown:
                continue

            deliveries: dict[str, str] = {}
            discord_url = str(cfg.get("discord_webhook_url") or "").strip()
            if discord_url:
                ok, detail = _post_json(discord_url, {
                    "embeds": [{
                        "title": f"[{alert.severity}] {alert.title}",
                        "description": alert.message,
                        "color": SEVERITY_COLORS.get(alert.severity, 0x3B82F6),
                        "footer": {"text": f"Aegis SOC · {alert.source}"},
                        "timestamp": alert.timestamp_utc,
                    }]
                })
                deliveries["discord"] = "ok" if ok else f"err:{detail}"

            slack_url = str(cfg.get("slack_webhook_url") or "").strip()
            if slack_url:
                ok, detail = _post_json(slack_url, {
                    "text": f"*[{alert.severity}] {alert.title}*\n{alert.message}\n_Source: {alert.source}_"
                })
                deliveries["slack"] = "ok" if ok else f"err:{detail}"

            tg_token = str(cfg.get("telegram_bot_token") or "").strip()
            tg_chat = str(cfg.get("telegram_chat_id") or "").strip()
            if tg_token and tg_chat:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                ok, detail = _post_json(tg_url, {
                    "chat_id": tg_chat,
                    "text": f"[{alert.severity}] {alert.title}\n{alert.message}\nSource: {alert.source}",
                })
                deliveries["telegram"] = "ok" if ok else f"err:{detail}"

            if not deliveries:
                deliveries["local_log"] = "recorded (no external webhook configured)"

            state[alert.dedup_key] = now_ts
            rec = {**alert.to_dict(), "deliveries": deliveries}
            self._append_history(rec)
            results.append(rec)

        if results:
            self._save_state(state)
        return results
