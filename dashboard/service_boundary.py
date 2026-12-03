"""Default HTTP write boundary; legacy handlers have no remote enable switch.

The admitted console handlers still enforce their own loopback, same-origin,
JSON and explicit review-header checks. This boundary grants no user identity.
"""
from __future__ import annotations

import re

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

DENIAL_DETAIL = "LEGACY_WRITE_ENDPOINT_DISABLED"
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_READ_ONLY_POSTS = frozenset({
    "/api/threats/intel/batch",
    "/api/ai/xai/explain",
    "/api/xai/explain",
    "/api/ai/hypotheses/evaluate",
})
_SUBJECT = r"[a-z][a-z0-9-]{0,79}"
_WORK_ID = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
_CONSOLE_POSTS = tuple(re.compile(pattern + r"\Z") for pattern in (
    rf"/api/console/cases/{_SUBJECT}/(?:ai-briefing(?:/review)?|ai-analysis(?:/review)?|improvements)",
    rf"/api/console/integrated-assets/{_SUBJECT}/ai-briefing(?:/review)?",
    rf"/api/console/investigation-work(?:/{_WORK_ID}(?:/(?:questions|timeline|record-checks))?)?",
    rf"/api/console/investigation-work/{_WORK_ID}/ai-briefing(?:/(?:review|knowledge))?",
    rf"/api/console/investigation-work/{_WORK_ID}/improvements",
    r"/api/console/firewall-cli",
    r"/api/console/deception-briefings/analyze",
    r"/api/console/security-audit/live-check",
    r"/api/console/live-triage",
    r"/api/console/sec-for-ai/inspect",
))


def permits_request(method: str, path: str) -> bool:
    """A fixed route-purpose policy, independent of body, headers and env vars."""
    return method in _READ_METHODS or method == "POST" and (
        path in _READ_ONLY_POSTS or any(pattern.fullmatch(path) for pattern in _CONSOLE_POSTS))


class SafeWriteBoundary:
    """Reject unknown or retired writes before receiving their request bodies."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not permits_request(scope.get("method", ""), scope.get("path", "")):
            response = JSONResponse({"detail": DENIAL_DETAIL}, status_code=403,
                                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)
