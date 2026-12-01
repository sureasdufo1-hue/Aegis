"""Default HTTP boundary tests; denied requests never reach stateful handlers."""
import json

import pytest
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

from dashboard.service_boundary import DENIAL_DETAIL, SafeWriteBoundary, permits_request


async def exchange(method, path, *, headers=(), scope_type="http"):
    calls, received, sent = [], [], []

    async def downstream(scope, receive, send):
        calls.append((scope["method"], scope["path"]))
        if scope["type"] == "http":
            await JSONResponse({"handler": "called"})(scope, receive, send)

    async def receive():
        received.append(True)
        raise AssertionError("The denial boundary must not receive the body")

    async def send(message):
        sent.append(message)

    await SafeWriteBoundary(downstream)({"type": scope_type, "method": method, "path": path,
                                         "headers": list(headers)}, receive, send)
    return calls, received, sent


@pytest.mark.asyncio
@pytest.mark.parametrize("path", [
    "/api/notifications/test", "/api/notifications/dispatch", "/api/pcap/carve",
    "/api/soar/quarantine/apply", "/api/soar/quarantine/fixture/rollback",
    "/api/ai/provider/select", "/api/incidents/fixture/ai-investigate",
    "/api/action-proposals/fixture/approve", "/api/action-proposals/fixture/execute",
    "/api/v1/approval/dual/first-approve", "/api/audit/logs", "/api/simulator/launch",
])
async def test_legacy_writes_are_rejected_before_body_or_handler(path):
    calls, received, sent = await exchange("POST", path)
    assert calls == received == []
    assert sent[0]["status"] == 403
    assert dict(sent[0]["headers"])[b"cache-control"] == b"no-store"
    assert json.loads(sent[1]["body"]) == {"detail": DENIAL_DETAIL}


@pytest.mark.asyncio
async def test_headers_and_environment_do_not_enable_retired_writes(monkeypatch):
    monkeypatch.setenv("AEGIS_LEGACY_WRITES_ENABLED", "true")
    calls, received, sent = await exchange("POST", "/api/action-proposals/fixture/reject", headers=(
        (b"origin", b"http://127.0.0.1:8878"), (b"x-aegis-review", b"local"),
        (b"authorization", b"Bearer synthetic-fixture"), (b"x-enable-legacy", b"true")))
    assert calls == received == [] and sent[0]["status"] == 403


@pytest.mark.parametrize("method,path", [
    ("PATCH", "/api/console/investigation-work"), ("PUT", "/api/future-write"),
    ("DELETE", "/api/future-write"), ("POST", "/api/future-write"),
    ("POST", "/api/console/cases/fixture/improvements/extra"),
    ("POST", "/api/console/cases/fixture/improvements\n"),
    ("POST", "/api/console/investigation-work/context"),
    ("POST", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/report"),
    ("POST", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/questions/extra"),
    ("POST", "/api/console/investigation-work/questions"),
    ("POST", "/api/console/investigation-work/timeline"),
    ("POST", "/api/console/investigation-work/record-checks"),
    ("POST", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/record-checks/extra"),
    ("PUT", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/record-checks"),
    ("POST", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/timeline/extra"),
    ("PUT", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/timeline"),
    ("POST", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/ai-briefing/review/extra"),
])
def test_unknown_methods_and_paths_are_not_a_future_write_grant(method, path):
    assert permits_request(method, path) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/threats/intel/batch", "/api/ai/xai/explain", "/api/xai/explain",
                                  "/api/ai/hypotheses/evaluate"])
async def test_exact_readonly_post_routes_still_reach_their_handlers(path):
    calls, _, sent = await exchange("POST", path)
    assert calls == [("POST", path)] and sent[0]["status"] == 200


@pytest.mark.parametrize("path", [
    "/api/console/cases/fixture/ai-briefing", "/api/console/cases/fixture/ai-briefing/review",
    "/api/console/cases/fixture/ai-analysis", "/api/console/cases/fixture/improvements",
    "/api/console/integrated-assets/fixture-asset/ai-briefing/review",
    "/api/console/investigation-work", "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005",
    "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/questions",
    "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/timeline",
    "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/record-checks",
    "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/ai-briefing",
    "/api/console/investigation-work/cf22b265-d06c-4a0c-b1e1-6308073f2005/ai-briefing/review",
])
def test_guarded_console_routes_are_admitted_to_their_existing_guards(path):
    assert permits_request("POST", path) is True


def test_console_boundary_does_not_replace_same_origin_and_loopback_guard():
    from dashboard.app import app

    response = TestClient(app).post("/api/console/investigation-work", json={
        "subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
        "actor": "Synthetic caller", "reason": "This caller lacks the existing local boundary."})
    assert response.status_code == 403
    assert response.json()["detail"] == "LOCAL_SAME_ORIGIN_WORK_REQUIRED"


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
async def test_read_methods_still_reach_normal_routing(method):
    calls, _, sent = await exchange(method, "/api/future-read")
    assert calls == [(method, "/api/future-read")] and sent[0]["status"] == 200


@pytest.mark.asyncio
async def test_non_http_scope_is_not_processed_as_an_http_write():
    calls, received, sent = await exchange("POST", "/api/legacy", scope_type="websocket")
    assert calls == [("POST", "/api/legacy")] and received == sent == []
