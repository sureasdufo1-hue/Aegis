"""Synthetic payload/MockTransport contracts; no outbound messages."""
import json

import httpx
import pytest
from test_notification_dispatcher import sample_incident as sample_incident  # noqa: PLC0414

from analyzer.alerting.dispatcher import NotificationConfig, NotificationDispatcher
from analyzer.models import Severity


def test_default_configuration_is_explicit_preview_without_automatic_send(monkeypatch):
    for key in ("AEGIS_AUTO_DISPATCH", "AEGIS_ALERT_DRY_RUN"):
        monkeypatch.delenv(key, raising=False)
    assert NotificationConfig().dry_run is True and NotificationConfig().auto_dispatch is False
    cfg = NotificationConfig.from_env()
    assert cfg.dry_run is True and cfg.auto_dispatch is False


@pytest.mark.parametrize("severity", list(Severity))
def test_missing_mapping_and_playbook_do_not_invent_high_risk_or_blocking(sample_incident, severity):
    sample_incident.highest_severity = severity
    sample_incident.activity_status = "SUSPICIOUS_ATTEMPT"
    sample_incident.playbook_ref = None
    for row in sample_incident.alerts:
        row.mitre_technique = None
    dispatcher = NotificationDispatcher()
    slack = dispatcher.format_slack_payload(sample_incident)
    discord = dispatcher.format_discord_payload(sample_incident)
    generic = dispatcher.format_generic_payload(sample_incident)
    text = json.dumps([slack, discord, generic], ensure_ascii=False)
    assert "T1046" not in text and "T1190" not in text and "playbooks/01_triage" not in text
    assert "nft add" not in text and "침해사고 긴급" not in text and "HIGH SEVERITY ALERT" not in text
    assert "NOT VERIFIED" in text and severity.value in text
    assert generic["incident"]["recommended_action"] is None
    assert generic["event_type"] == "security_observation"
    assert generic["incident"]["action_approval"] == "NOT_ASSESSED"


@pytest.mark.asyncio
@pytest.mark.parametrize("codes,status", [([500], "failed"), ([200,500], "partial_failure"),
                                         ([204,200], "completed"), ([], "not_configured")])
async def test_delivery_result_matches_actual_channels_and_failed_attempt_does_not_throttle(sample_incident, codes, status):
    replies = iter(codes)
    def handler(request):
        return httpx.Response(next(replies), text="SYNTHETIC_PRIVATE_BODY_MUST_NOT_LEAK")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        cfg = NotificationConfig(dry_run=False, slack_webhook_url="https://example.invalid/one" if codes else None,
                                 generic_webhook_url="https://example.invalid/two" if len(codes)>1 else None)
        dispatcher = NotificationDispatcher(cfg, client)
        result = await dispatcher.dispatch_incident(sample_incident)
    assert result["status"] == status
    assert dispatcher.is_throttled(sample_incident.src_ip) is any(c in (200,204) for c in codes)
    assert "SYNTHETIC_PRIVATE_BODY" not in str(dispatcher.history)


@pytest.mark.asyncio
async def test_transport_exception_does_not_expose_webhook_credential(sample_incident):
    def handler(request):
        raise httpx.ConnectError("SYNTHETIC_PRIVATE_WEBHOOK_TOKEN", request=request)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        dispatcher = NotificationDispatcher(NotificationConfig(dry_run=False,
            generic_webhook_url="https://example.invalid/SYNTHETIC_PRIVATE_WEBHOOK_TOKEN"), client)
        assert (await dispatcher.dispatch_incident(sample_incident))["status"] == "failed"
    assert dispatcher.history[-1].error_message == "NOTIFICATION_TRANSPORT_FAILED"
    assert "SYNTHETIC_PRIVATE" not in json.dumps(dispatcher.get_masked_config())


@pytest.mark.asyncio
async def test_simulated_test_alert_is_synthetic_attempt_and_has_no_cooldown(sample_incident, monkeypatch):
    captured = []
    dispatcher = NotificationDispatcher(NotificationConfig(dry_run=True))
    original = NotificationDispatcher.format_generic_payload
    def capture(selected, incident):
        payload = original(selected, incident); captured.append(payload); return payload
    monkeypatch.setattr(NotificationDispatcher, "format_generic_payload", capture)
    result = await dispatcher.send_test_notification()
    assert result["status"] == "dry_run" and not dispatcher.is_throttled(sample_incident.src_ip)
    assert captured[0]["incident"]["data_provenances"] == ["SYNTHETIC"]
    assert captured[0]["incident"]["activity_status"] == "SUSPICIOUS_ATTEMPT"
    assert captured[0]["incident"]["highest_severity"] == "HIGH"
