from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from analyzer.live_alerter import (
    LiveAlert,
    LiveAlertDispatcher,
    evaluate_edl_block_alerts,
    evaluate_highpass_alerts,
    is_allowed_webhook_url,
)


def test_webhook_url_allowlist_blocks_ssrf():
    assert is_allowed_webhook_url("https://discord.com/api/webhooks/123/abc") is True
    assert is_allowed_webhook_url("https://api.telegram.org/bot123/sendMessage") is True
    assert is_allowed_webhook_url("https://hooks.slack.com/services/T/B/X") is True
    assert is_allowed_webhook_url("http://discord.com/api/webhooks/123/abc") is False
    assert is_allowed_webhook_url("https://169.254.169.254/latest/meta-data/") is False
    assert is_allowed_webhook_url("https://127.0.0.1:8878/api/console") is False


def test_evaluate_highpass_and_edl_alerts():
    summary = {
        "fqdn": "aegis-highpass-soc.japaneast.cloudapp.azure.com",
        "sre_health": {
            "https": {"service_up": False, "database_up": True, "http_status": 502, "tls_days_remaining": 7},
        },
        "categories": {"injection_attack": 2},
        "status_buckets": {"5xx": 3},
    }
    alerts = evaluate_highpass_alerts(summary, now_iso="2026-12-02T05:00:00+00:00")
    keys = {a.dedup_key for a in alerts}
    assert keys == {"highpass:service_down", "highpass:injection_attack", "highpass:http_5xx", "highpass:tls_expiry"}

    edl_alerts = evaluate_edl_block_alerts(["85.155.14.61"], gateway_target="hpadmin@20.222.125.133")
    assert len(edl_alerts) == 1
    assert "85.155.14.61" in edl_alerts[0].message


def test_dispatcher_enforces_cooldown_and_logs_history(tmp_path: Path):
    cfg = tmp_path / "webhooks.json"
    cfg.write_text(json.dumps({
        "enabled": True,
        "cooldown_seconds": 300,
        "discord_webhook_url": "https://discord.com/api/webhooks/111/token",
    }), encoding="utf-8")
    state = tmp_path / "state.json"
    history = tmp_path / "history.jsonl"

    now = [1000.0]
    dispatcher = LiveAlertDispatcher(config_path=cfg, state_path=state, history_path=history, clock=lambda: now[0])
    alert = LiveAlert("highpass:test", "HIGH", "Test", "Body", "prod-highpass-01", "2026-12-02T05:00:00+00:00")

    with patch("analyzer.live_alerter._post_json", return_value=(True, "HTTP 204")) as mock_post:
        r1 = dispatcher.dispatch([alert])
        assert len(r1) == 1
        assert r1[0]["deliveries"]["discord"] == "ok"
        assert mock_post.call_count == 1

        # Within 300s cooldown -> suppressed
        now[0] = 1100.0
        r2 = dispatcher.dispatch([alert])
        assert r2 == []
        assert mock_post.call_count == 1

        # After cooldown expires -> dispatches again
        now[0] = 1400.0
        r3 = dispatcher.dispatch([alert])
        assert len(r3) == 1
        assert mock_post.call_count == 2

    lines = history.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
