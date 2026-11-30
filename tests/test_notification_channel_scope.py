"""Channel/test isolation with synthetic incidents and in-memory HTTP only."""
from copy import deepcopy

import httpx
import pytest
from test_notification_dispatcher import sample_incident as sample_incident  # noqa: PLC0414

from analyzer.alerting.dispatcher import NotificationConfig, NotificationDispatcher


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["slack", "discord", "webhook"])
@pytest.mark.parametrize("dry_run", [True, False])
async def test_selected_test_channel_never_contacts_other_configured_destinations(channel, dry_run):
    requests = []
    def handler(request):
        requests.append(request); return httpx.Response(200)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        dispatcher = NotificationDispatcher(NotificationConfig(dry_run=dry_run,
            slack_webhook_url="https://example.invalid/slack", discord_webhook_url="https://example.invalid/discord",
            generic_webhook_url="https://example.invalid/webhook"), client)
        result = await dispatcher.send_test_notification(channel)
    expected = "dry_run" if dry_run else "success"
    assert result["dispatched_channels"] == [{"channel": channel, "status": expected}]
    assert [r.url.path for r in requests] == ([] if dry_run else ["/"+channel])
    assert [r.channel.value for r in dispatcher.history] == [channel]
    assert dispatcher._cooldown_tracker == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["", "SLACK", "unknown", [], True, 1])
async def test_invalid_channel_has_no_delivery_history_or_cooldown(channel):
    dispatcher = NotificationDispatcher(NotificationConfig(dry_run=True))
    result = await dispatcher.send_test_notification(channel)
    assert result["status"] == "invalid_channel" and result["dispatched_channels"] == []
    assert dispatcher.history == [] and dispatcher._cooldown_tracker == {}


@pytest.mark.asyncio
async def test_selected_unconfigured_channel_does_not_fall_back_to_another_destination():
    def handler(request):
        pytest.fail("No destination should be contacted")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        dispatcher = NotificationDispatcher(NotificationConfig(dry_run=False,
            slack_webhook_url="https://example.invalid/slack"), client)
        result = await dispatcher.send_test_notification("discord")
    assert result["status"] == "not_configured" and result["dispatched_channels"] == []
    assert dispatcher.history == []


@pytest.mark.asyncio
async def test_test_delivery_preserves_existing_real_incident_cooldown(sample_incident):
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200))) as client:
        dispatcher = NotificationDispatcher(NotificationConfig(dry_run=False,
            generic_webhook_url="https://example.invalid/webhook"), client)
        dispatcher.record_dispatch(sample_incident.src_ip)
        before = deepcopy(dispatcher._cooldown_tracker)
        result = await dispatcher.send_test_notification("webhook")
        assert result["status"] == "completed" and dispatcher._cooldown_tracker == before
        assert (await dispatcher.dispatch_incident(sample_incident))["status"] == "throttled"


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["diagnostic", "throttled"])
async def test_early_return_history_is_bounded_too(sample_incident, reason):
    dispatcher = NotificationDispatcher(NotificationConfig(dry_run=True))
    if reason == "diagnostic":
        sample_incident.attack_stages = ["Diagnostic / Telemetry"]
    else:
        dispatcher.record_dispatch(sample_incident.src_ip)
    identities = []
    for _ in range(105):
        await dispatcher.dispatch_incident(sample_incident)
        identities.append(dispatcher.history[-1].record_id)
    assert len(dispatcher.history) == 100
    assert [r.record_id for r in dispatcher.history] == identities[-100:]
