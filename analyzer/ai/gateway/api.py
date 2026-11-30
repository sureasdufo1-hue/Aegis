"""Authenticated HTTP inspection, fixed-model ingress and pre-read RAG ACL.

No startup, model download, token issuance, action execution or automatic PII
restoration. Missing trust/audit/backend fails closed. The component does not
claim OPA/semantic inspection, WORM/SIEM delivery or network bypass isolation.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import threading
import time
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from analyzer.ai.approvals.authenticated import (
    ApprovalAuthorizationError,
    AuthenticatedApprovalService,
)
from analyzer.ai.dispatch_security import (
    SecurityInspectionRejected,
    inspect_model_output,
    inspect_payload_input,
)
from analyzer.ai.gateway.auth import GatewayAuthenticationError, JwtTrust, verify_bearer
from analyzer.ai.gateway.backend import GatewayCompletion
from analyzer.ai.gateway.restoration import GatewayRestorationError, RestorationStore
from analyzer.ai.providers.activation import MODEL
from analyzer.ai.schemas.actions import ApprovalStatus
from analyzer.ai.sensitive_inspection import TokenVault, inspect_sensitive_text

MAX_BODY = 1048576
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_TOKEN = re.compile(r"\[PII_[A-Z]+_[1-9][0-9]{0,3}\]")


class GatewayRejected(ValueError):
    def __init__(self, code, status=403):
        self.code, self.status = code, status
        super().__init__(code)


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True,
                              allow_inf_nan=False)


class InspectionRequest(_Body):
    prompt: StrictStr = Field(min_length=1, max_length=65536)


class ChatMessage(_Body):
    # Clients cannot assign themselves the gateway's system/developer role.
    role: Literal["user", "assistant"]
    content: StrictStr = Field(min_length=1, max_length=16384)


class ChatRequest(_Body):
    model: Literal[MODEL]
    messages: list[ChatMessage] = Field(min_length=1, max_length=16)
    stream: Literal[False] = False


class RagRequest(_Body):
    query: StrictStr = Field(min_length=1, max_length=4096)
    top_k: int = Field(default=3, ge=1, le=3, strict=True)


class RestoreRequest(_Body):
    input_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    output_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


class HitlCreateRequest(_Body):
    proposal_id: StrictStr = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class HitlReviewRequest(_Body):
    nonce: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    proposal_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    policy_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    decision: Literal["APPROVE", "REJECT"]
    signature: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _resource_uuid(value):
    try:
        parsed = uuid.UUID(value)
        if parsed.version == 4 and str(parsed) == value:
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    return None


@contextmanager
def _chat_preparation(store, principal, request_id, original):
    if store is not None:
        with store.prepare(principal, request_id, original) as prepared:
            yield prepared
    else:
        value, decision, tokens = _prepare_prompt(original)
        yield SimpleNamespace(value=value, decision=decision, issued_tokens=tokens,
                              input_sha256=_sha(value.encode()), finish=lambda _output: None)


def _pairs(items):
    value = {}
    for key, part in items:
        if key in value:
            raise GatewayRejected("GATEWAY_BODY_INVALID", 400)
        value[key] = part
    return value


def _invalid_number(_value):
    raise GatewayRejected("GATEWAY_BODY_INVALID", 400)


async def _read_body(request, model):
    if request.query_params:
        raise GatewayRejected("GATEWAY_QUERY_PARAMETERS_FORBIDDEN", 400)
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise GatewayRejected("GATEWAY_JSON_REQUIRED", 415)
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise GatewayRejected("GATEWAY_ENCODING_FORBIDDEN", 415)
    raw = bytearray()
    try:
        async with asyncio.timeout(5):
            async for part in request.stream():
                if len(raw) + len(part) > MAX_BODY:
                    raise GatewayRejected("GATEWAY_BODY_TOO_LARGE", 413)
                raw.extend(part)
        request.state.content_sha256, request.state.content_bytes = _sha(raw), len(raw)
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs,
                           parse_constant=_invalid_number)
        return model.model_validate(value)
    except GatewayRejected:
        raise
    except TimeoutError:
        raise GatewayRejected("GATEWAY_BODY_TIMEOUT", 408) from None
    except Exception:  # noqa: BLE001 - Input/parser exceptions can contain plaintext.
        # Pydantic's error details include input values; return no such details.
        raise GatewayRejected("GATEWAY_BODY_INVALID", 400) from None


def _prepare_prompt(value):
    """Fingerprint a NEW normalized/tokenized copy, never rewrite source facts."""
    normalized = unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH)
    if "[PII_" in normalized:
        raise GatewayRejected("DLP_MASK_TOKEN_COLLISION")
    try:
        inspect_payload_input({"prompt": normalized})
        return normalized, "ALLOW", ()
    except SecurityInspectionRejected as error:
        if error.audit["reason_codes"] != ["DLP_MASK_PREPARATION_REQUIRED"]:
            raise
    with TokenVault() as vault:
        checked = inspect_sensitive_text(normalized, vault=vault)
        # Encoded PII that cannot be masked in the actual projection is denied.
        if checked["decision"] != "MASK":
            raise GatewayRejected("DLP_MASK_PREPARATION_UNAVAILABLE")
        prepared = checked["sanitized_text"]
        inspect_payload_input({"prompt": prepared})
        tokens = tuple(dict.fromkeys(_TOKEN.findall(prepared)))
        if not tokens or len(tokens) > 64:
            raise GatewayRejected("DLP_MASK_TOKEN_SCOPE_INVALID")
        return prepared, "MASK", tokens


def create_gateway(*, trust=None, audit=None, backend=None, rag=None, restoration=None, hitl=None,
                   allowed_chat_roles=frozenset(), clock=None, prompt_canary_enabled=False,
                   allowed_hosts=("127.0.0.1", "localhost")):
    """Trusted local assembly. HTTP cannot choose keys, ACLs, models or sinks."""
    if (type(prompt_canary_enabled) is not bool or
            trust is not None and type(trust) is not JwtTrust or
            restoration is not None and type(restoration) is not RestorationStore or
            hitl is not None and type(hitl) is not AuthenticatedApprovalService or
            type(allowed_chat_roles) is not frozenset or
            trust is not None and not allowed_chat_roles <= trust.allowed_roles or
            type(allowed_hosts) not in (tuple, list) or not allowed_hosts or
            any(type(host) is not str or host not in {"127.0.0.1", "localhost", "testserver"}
                for host in allowed_hosts)):
        raise ValueError("GATEWAY_CONFIGURATION_INVALID")
    now = clock or (lambda: datetime.now(UTC))
    application = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    backend_slot = threading.BoundedSemaphore(1)

    def record(request, phase, decision, code):
        state = request.state
        principal = getattr(state, "principal", None)
        event = {"request_id": state.request_id, "route": state.route_name,
                 "phase": phase, "decision": decision, "reason_code": code,
                 "subject_sha256": _sha((principal.issuer + "\0" + principal.subject).encode()) if principal else None,
                 "tenant_sha256": _sha((principal.issuer + "\0" + principal.tenant_id).encode()) if principal else None,
                 "content_sha256": getattr(state, "content_sha256", None),
                 "content_bytes": getattr(state, "content_bytes", None),
                 "backend_attempted": getattr(state, "backend_attempted", False),
                 "backend_response_received": getattr(state, "backend_received", False),
                 "model_executed": getattr(state, "model_executed", False)}
        if state.route_name in {"RESTORE", "HITL"}:
            event["related_request_id"] = getattr(state, "related_request_id", None)
        if phase == "FINAL" and code in {"AI_DECEPTION_CANARY_LEAK", "GATEWAY_OUTPUT_ALLOWED"} and hasattr(state, "canary_event"):
            event.update(state.canary_event)
        try:
            if audit is None:
                raise ValueError()
            started = time.perf_counter()
            try:
                # CHAT has no side effects before dispatch. Keep its metadata
                # phases together and durably commit before dispatch/final reply.
                # Other routes and legacy sinks retain immediate append behavior.
                if state.route_name == "CHAT" and callable(getattr(audit, "append_many", None)):
                    pending = getattr(state, "audit_pending", [])
                    pending.append(event)
                    state.audit_pending = pending
                    if phase in {"DISPATCH", "FINAL"}:
                        audit.append_many(pending)
                        state.audit_pending = []
                else:
                    audit.append(event)
            finally:
                state.audit_ms = getattr(state, "audit_ms", 0.0) + (time.perf_counter() - started) * 1000
        except Exception:  # noqa: BLE001 - Audit failures never permit dispatch or reflect paths.
            raise GatewayRejected("GATEWAY_AUDIT_UNAVAILABLE", 503) from None

    def response(request, body, status=200):
        if request.state.route_name == "HITL" and getattr(request.state, "principal", None) is not None:
            body = {**body, "token_expires_at": datetime.fromtimestamp(
                request.state.principal.expires_at, UTC).isoformat().replace("+00:00", "Z")}
        return JSONResponse(body, status_code=status, headers={
            "X-Trace-Id": request.state.request_id, "Cache-Control": "no-store",
            "Pragma": "no-cache", "Expires": "0", "X-Content-Type-Options": "nosniff"})

    @application.exception_handler(GatewayRejected)
    async def rejected(request, error):
        try:
            record(request, "FINAL", "UNAVAILABLE" if error.status == 503 else "REJECT", error.code)
        except GatewayRejected:
            error = GatewayRejected("GATEWAY_AUDIT_UNAVAILABLE", 503)
        return response(request, {"error": error.code, "documents": [],
                                  "message": "요청을 허용할 수 없습니다. 권한과 서비스 상태를 확인하세요."}, error.status)

    @application.exception_handler(SecurityInspectionRejected)
    async def inspection_rejected(request, error):
        code = error.audit["reason_codes"][0] if error.audit["reason_codes"] else "GATEWAY_INSPECTION_REJECTED"
        if code == "AI_DECEPTION_CANARY_LEAK":
            request.state.canary_event = {key: error.audit[key] for key in
                                         ("event_type", "canary_id_sha256", "match_variant")}
            request.state.content_sha256 = error.audit["content_sha256"]
            request.state.content_bytes = error.audit["content_bytes"]
        try:
            record(request, "FINAL", "BLOCK", code)
        except GatewayRejected as unavailable:
            return await rejected(request, unavailable)
        return response(request, {"error": "GATEWAY_SECURITY_BLOCKED", "reason_codes": error.audit["reason_codes"]}, 403)

    @application.exception_handler(GatewayAuthenticationError)
    async def expired(request, _error):
        return await rejected(request, GatewayRejected("GATEWAY_AUTHENTICATION_EXPIRED"))

    @application.exception_handler(GatewayRestorationError)
    async def restoration_unavailable(request, _error):
        return await rejected(request, GatewayRejected("GATEWAY_RESTORATION_DENIED"
            if request.state.route_name == "RESTORE" else "GATEWAY_RESTORATION_UNAVAILABLE",
            403 if request.state.route_name == "RESTORE" else 503))


    @application.exception_handler(ApprovalAuthorizationError)
    async def approval_denied(request, error):
        status = {"AUTHENTICATED_APPROVAL_UNAVAILABLE": 503, "AUTHENTICATED_APPROVAL_EXPIRED": 410,
                  "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED": 409}.get(error.reason_code, 403)
        return await rejected(request, GatewayRejected(error.reason_code, status))

    @application.middleware("http")
    async def safe_failure_boundary(request, call_next):
        started = time.perf_counter()
        try:
            result = await call_next(request)
        except Exception:  # noqa: BLE001 - Keep sensitive exceptions out of server error logging.
            # Do not let server error logging render a sensitive exception.
            if hasattr(request.state, "request_id"):
                result = await rejected(request, GatewayRejected("GATEWAY_REQUEST_UNAVAILABLE", 503))
            else:
                result = JSONResponse({"error": "GATEWAY_REQUEST_UNAVAILABLE"}, status_code=503,
                                headers={"Cache-Control": "no-store"})
        if getattr(request.state, "route_name", None) == "CHAT":
            # Fixed numeric counters only; no text, identifiers, paths or keys.
            metrics = {"gateway": (time.perf_counter() - started) * 1000}
            for key in ("audit", "inspection", "backend"):
                value = getattr(request.state, key + "_ms", None)
                if value is not None:
                    metrics[key] = value
            result.headers["Server-Timing"] = ", ".join(f"{key};dur={value:.3f}" for key, value in metrics.items())
        return result

    async def authenticate(request: Request):
        request.state.request_id = str(uuid.uuid4())
        if request.url.path.startswith("/v1/hitl/"):
            request.state.route_name = "HITL"
            request.state.related_request_id = _resource_uuid(request.path_params.get("ticket_id"))
        elif "request_id" in request.path_params:
            request.state.route_name = "RESTORE"
            request.state.related_request_id = _resource_uuid(request.path_params["request_id"])
        else:
            request.state.route_name = {"/v1/prompt/inspect": "INSPECT", "/v1/chat/completions": "CHAT",
                                        "/v1/rag/search": "RAG"}[request.url.path]
        record(request, "RECEIVED", "ATTEMPT", "GATEWAY_REQUEST_RECEIVED")
        if request.state.route_name == "HITL" and request.url.scheme != "https":
            raise GatewayRejected("GATEWAY_HITL_TLS_REQUIRED")
        if restoration is not None:
            restoration.cleanup_expired()
        try:
            if trust is None or len(request.headers.getlist("authorization")) != 1:
                raise GatewayAuthenticationError()
            principal = verify_bearer(request.headers["authorization"], trust, now=now())
        except GatewayAuthenticationError:
            raise GatewayRejected("GATEWAY_AUTHENTICATION_FAILED") from None
        request.state.principal = principal
        return principal

    router = APIRouter(prefix="/v1", dependencies=[Depends(authenticate)])

    @router.post("/prompt/inspect")
    async def inspect(request: Request):
        body = await _read_body(request, InspectionRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_BODY_PARSED")
        try:
            prepared, decision, tokens = _prepare_prompt(body.prompt)
        except (SecurityInspectionRejected, GatewayRejected):
            raise
        except Exception:  # noqa: BLE001 - Scanner unavailability must fail closed.
            raise GatewayRejected("GATEWAY_INSPECTION_UNAVAILABLE", 503) from None
        request.state.content_sha256, request.state.content_bytes = _sha(prepared.encode()), len(prepared.encode())
        record(request, "FINAL", decision, "GATEWAY_INSPECTION_COMPLETED")
        return response(request, {"decision": decision, "prepared_sha256": _sha(prepared.encode()),
            "prepared_bytes": len(prepared.encode()), "issued_token_count": len(tokens),
            "backend_attempted": False, "scope": "PATTERN_AND_ADR020_INSPECTION_ONLY"})

    @router.post("/rag/search")
    async def rag_search(request: Request):
        body = await _read_body(request, RagRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_BODY_PARSED")
        prepared, decision, _tokens = _prepare_prompt(body.query)
        request.state.content_sha256, request.state.content_bytes = _sha(prepared.encode()), len(prepared.encode())
        record(request, "INPUT", decision, "GATEWAY_INPUT_INSPECTED")
        if rag is None:
            raise GatewayRejected("GATEWAY_RAG_UNAVAILABLE", 503)
        try:
            result = await run_in_threadpool(rag.search, request.state.principal, prepared,
                                            top_k=body.top_k, clock=now)
        except Exception:  # noqa: BLE001 - Source/query exceptions must not be reflected.
            raise GatewayRejected("GATEWAY_RAG_UNAVAILABLE", 503) from None
        if result.get("status") == "DENIED":
            raise GatewayRejected("GATEWAY_RAG_ACCESS_DENIED")
        if result.get("status") != "AVAILABLE":
            raise GatewayRejected("GATEWAY_RAG_UNAVAILABLE", 503)
        # Source documents remain untrusted; no unsafe content leaves this API.
        inspect_payload_input({"prompt": _encode(result).decode()})
        inspect_model_output(json.dumps(result, ensure_ascii=False), completed=False,
                             identity_verified=False, allowed_tokens=())
        verify_bearer(request.headers["authorization"], trust, now=now())
        record(request, "FINAL", "ALLOW", "GATEWAY_RAG_ALLOWED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, result)

    @router.post("/chat/completions")
    async def chat(request: Request):
        body = await _read_body(request, ChatRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_BODY_PARSED")
        original = _encode({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                            "messages": [item.model_dump() for item in body.messages]}).decode()
        started = time.perf_counter()
        try:
            with _chat_preparation(restoration, request.state.principal,
                                   request.state.request_id, original) as prepared:
                request.state.inspection_ms = (time.perf_counter() - started) * 1000
                return await complete_chat(request, prepared)
        except (SecurityInspectionRejected, GatewayRejected, GatewayRestorationError,
                GatewayAuthenticationError):
            raise
        except Exception:  # noqa: BLE001 - Scanner unavailability must fail closed.
            raise GatewayRejected("GATEWAY_INSPECTION_UNAVAILABLE", 503) from None
        finally:
            if not hasattr(request.state, "inspection_ms"):
                request.state.inspection_ms = (time.perf_counter() - started) * 1000

    async def complete_chat(request, prepared):
        request.state.content_sha256 = prepared.input_sha256
        request.state.content_bytes = len(prepared.value.encode())
        record(request, "INPUT", prepared.decision, "GATEWAY_INPUT_INSPECTED")
        if not request.state.principal.roles & allowed_chat_roles:
            raise GatewayRejected("GATEWAY_CHAT_ACCESS_DENIED")
        if backend is None:
            raise GatewayRejected("GATEWAY_BACKEND_UNAVAILABLE", 503)
        # Recheck expiry after body/inspection, immediately before dispatch.
        verify_bearer(request.headers["authorization"], trust, now=now())
        if not backend_slot.acquire(blocking=False):
            raise GatewayRejected("GATEWAY_BACKEND_BUSY", 429)
        # Write the intent before invoking a backend. Audit failure means no call.
        # A later attempt/unknown result is not evidence of completed inference.
        try:
            record(request, "DISPATCH", "ATTEMPT", "GATEWAY_BACKEND_ATTEMPT")
            # Durable audit I/O can outlive the token; it is not an auth lease.
            verify_bearer(request.headers["authorization"], trust, now=now())
        except BaseException:
            backend_slot.release()
            raise
        request.state.backend_attempted, request.state.model_executed = True, None
        canary_token = None
        started = time.perf_counter()
        try:
            if prompt_canary_enabled:
                from analyzer.ai.deception_canary import issue
                canary_token = issue()
            kwargs = {"trace_id": request.state.request_id}
            if canary_token is not None:
                kwargs["canary_token"] = canary_token
            result = await run_in_threadpool(backend.generate, prepared.value, **kwargs)
        except SecurityInspectionRejected as error:
            request.state.backend_attempted = error.details["generate_request_dispatched"]
            request.state.backend_received = error.details["generate_response_received"]
            request.state.model_executed = error.details["model_executed"]
            raise
        except Exception:  # noqa: BLE001 - Native/model exceptions may contain response data.
            raise GatewayRejected("GATEWAY_BACKEND_UNAVAILABLE", 503) from None
        finally:
            request.state.backend_ms = (time.perf_counter() - started) * 1000
            backend_slot.release()
        request.state.backend_received = True
        if (type(result) is not GatewayCompletion or type(result.model_executed) is not bool or
                type(result.content) is not str):
            raise GatewayRejected("GATEWAY_BACKEND_RESPONSE_INVALID", 503)
        request.state.model_executed = result.model_executed
        try:
            raw_output = result.content.encode("utf-8", "strict")
        except UnicodeError:
            raise GatewayRejected("GATEWAY_BACKEND_RESPONSE_INVALID", 503) from None
        if not 0 < len(raw_output) <= 262144:
            raise GatewayRejected("GATEWAY_BACKEND_RESPONSE_INVALID", 503)
        request.state.content_sha256, request.state.content_bytes = _sha(raw_output), len(raw_output)
        inspect_model_output(result.content, completed=result.model_executed,
                             identity_verified=result.model_executed, allowed_tokens=prepared.issued_tokens,
                             canary_token=canary_token)
        if canary_token is not None:
            request.state.canary_event = {"event_type": "AI_DECEPTION_CANARY_CHECKED",
                "canary_id_sha256": _sha(canary_token.encode()), "match_variant": "NONE"}
        try:
            verify_bearer(request.headers["authorization"], trust, now=now())
        except GatewayAuthenticationError:
            raise GatewayRejected("GATEWAY_AUTHENTICATION_EXPIRED") from None
        # A disconnected client cannot leave a newly restorable response behind.
        if await request.is_disconnected():
            raise GatewayRejected("GATEWAY_CLIENT_DISCONNECTED", 503)
        descriptor = prepared.finish(result.content)
        record(request, "FINAL", prepared.decision, "GATEWAY_OUTPUT_ALLOWED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        retained = None if descriptor is None else {
            "request_id": descriptor.request_id, "input_sha256": descriptor.input_sha256,
            "output_sha256": descriptor.output_sha256,
            "expires_at": datetime.fromtimestamp(descriptor.expires_at, UTC).isoformat().replace("+00:00", "Z")}
        return response(request, {"id": request.state.request_id, "object": "chat.completion",
            "model": MODEL, "choices": [{"index": 0, "message": {"role": "assistant", "content": result.content},
                                           "finish_reason": "stop"}],
            "inspection": {"input_decision": prepared.decision, "restoration_permitted": retained is not None,
                           "restoration": retained},
            "model_executed": result.model_executed})

    async def restore_body(request, request_id):
        if request.url.scheme != "https":
            raise GatewayRejected("GATEWAY_RESTORATION_TLS_REQUIRED")
        if _resource_uuid(request_id) is None:
            raise GatewayRejected("GATEWAY_RESOURCE_INVALID", 400)
        body = await _read_body(request, RestoreRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_RESTORATION_REQUESTED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        if restoration is None:
            raise GatewayRejected("GATEWAY_RESTORATION_DENIED")
        return body

    @router.post("/chat/completions/{request_id}/restore")
    async def restore_output(request: Request, request_id: str):
        body = await restore_body(request, request_id)
        content = restoration.restore(request.state.principal, request_id,
            body.input_sha256, body.output_sha256)
        verify_bearer(request.headers["authorization"], trust, now=now())
        record(request, "FINAL", "ALLOW", "GATEWAY_RESTORATION_RELEASE_PREPARED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        restoration.check_release(request.state.principal, request_id, body.input_sha256, body.output_sha256)
        return response(request, {"request_id": request_id, "content": content, "one_time": True})

    @router.post("/chat/completions/{request_id}/restore/close")
    async def close_restoration(request: Request, request_id: str):
        body = await restore_body(request, request_id)
        restoration.cancel(request.state.principal, request_id, body.input_sha256, body.output_sha256)
        record(request, "FINAL", "ALLOW", "GATEWAY_RESTORATION_CLOSED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, {"request_id": request_id, "closed": True})

    def hitl_service(request, ticket_id=None):
        if request.url.query:
            raise GatewayRejected("GATEWAY_HITL_QUERY_DENIED", 400)
        if ticket_id is not None and _resource_uuid(ticket_id) is None:
            raise GatewayRejected("GATEWAY_RESOURCE_INVALID", 400)
        if hitl is None or not hitl.available:
            raise GatewayRejected("AUTHENTICATED_APPROVAL_UNAVAILABLE", 503)
        verify_bearer(request.headers["authorization"], trust, now=now())
        return hitl

    def ticket_projection(selected):
        authorization = selected.authorization
        if authorization is None:
            raise GatewayRejected("AUTHENTICATED_APPROVAL_DENIED")
        proposal = selected.proposed_action
        action = {key: proposal.model_dump(mode="json")[key] for key in (
            "proposal_id", "action_type", "target", "direction", "duration_minutes", "rule_syntax_preview", "rationale")}
        action.update(proposal_sha256=authorization.proposal_sha256, execution_mode=selected.execution_mode.value)
        return {"scope": "JWT_BOUND_LOCAL_APPROVAL_ONLY", "ticket_id": selected.approval_id,
            "proposal_sha256": authorization.proposal_sha256, "policy_sha256": authorization.policy_sha256,
            "status": selected.status.value, "execution_mode": selected.execution_mode.value,
            "created_at": selected.created_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "expires_at": selected.expires_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "nonce_consumed": authorization.nonce_consumed_at is not None, "action": action,
            "real_actions_executed": 0, "automatic_actions_enabled": False,
            "human_identity_proof": False, "model_executed": False}

    def hitl_audit(request):
        def append(event):
            identity = _resource_uuid(event["ticket_id"])
            if identity is None:
                raise GatewayRejected("GATEWAY_HITL_AUDIT_BINDING_INVALID", 503)
            request.state.related_request_id = identity
            request.state.content_sha256 = event["proposal_sha256"]
            request.state.content_bytes = None
            operation = {"PENDING": "CREATE", "APPROVED": "APPROVE", "REJECTED": "REJECT"}.get(event["decision"])
            if operation is None:
                raise GatewayRejected("GATEWAY_HITL_AUDIT_BINDING_INVALID", 503)
            record(request, "FINAL", "ALLOW", "GATEWAY_HITL_" + operation + "_COMMIT_PREPARED")
            # fsync/readback does not extend the JWT's authorization lifetime.
            verify_bearer(request.headers["authorization"], trust, now=now())
            return True
        return append

    @router.get("/hitl/proposals")
    async def hitl_proposals(request: Request):
        service = hitl_service(request)
        rows = service.list_proposals(request.state.principal)
        public = [{key: row[key] for key in ("proposal_id", "proposal_sha256", "action_type", "target",
            "direction", "duration_minutes", "rule_syntax_preview", "rationale", "execution_mode")} for row in rows]
        # There is no ticket for catalogue reads; never fabricate a related UUID.
        record(request, "OUTPUT", "ALLOW", "GATEWAY_HITL_CATALOG_ALLOWED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, {"scope": "JWT_BOUND_LOCAL_APPROVAL_ONLY", "proposals": public,
            "real_actions_executed": 0, "automatic_actions_enabled": False, "human_identity_proof": False})

    @router.post("/hitl/requests")
    async def hitl_create(request: Request):
        service = hitl_service(request)
        body = await _read_body(request, HitlCreateRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_HITL_BODY_PARSED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        created = service.create(request.state.principal, body.proposal_id, audit=hitl_audit(request))
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, {**ticket_projection(created["record"]), "nonce": created["nonce"],
                                  "nonce_issued_once": True})

    @router.get("/hitl/requests/{ticket_id}")
    async def hitl_get(request: Request, ticket_id: str):
        service = hitl_service(request, ticket_id)
        selected = service.get(request.state.principal, ticket_id)
        record(request, "FINAL", "ALLOW", "GATEWAY_HITL_TICKET_READ")
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, ticket_projection(selected))

    @router.post("/hitl/requests/{ticket_id}/review")
    async def hitl_review(request: Request, ticket_id: str):
        service = hitl_service(request, ticket_id)
        body = await _read_body(request, HitlReviewRequest)
        record(request, "INPUT", "ATTEMPT", "GATEWAY_HITL_BODY_PARSED")
        payload = {"decision": body.decision, "nonce": body.nonce, "policy_sha256": body.policy_sha256,
                   "proposal_sha256": body.proposal_sha256, "ticket_id": ticket_id}
        # This session MAC binds exact ASCII action bytes. It is not a human's
        # asymmetric digital signature or protection after bearer-token theft.
        token = request.headers["authorization"][7:]
        signature = hmac.new(token.encode("utf-8"), _encode(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, body.signature):
            raise GatewayRejected("GATEWAY_HITL_SIGNATURE_DENIED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        selected = service.review(request.state.principal, ticket_id, nonce=body.nonce,
            decision=ApprovalStatus.APPROVED if body.decision == "APPROVE" else ApprovalStatus.REJECTED,
            proposal_sha256=body.proposal_sha256, policy_sha256=body.policy_sha256, audit=hitl_audit(request))
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, ticket_projection(selected))

    application.include_router(router)

    static_root = Path(__file__).with_name("static")
    review_headers = {"Cache-Control": "no-store", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                   "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}

    @application.get("/review")
    async def review_view():
        return FileResponse(static_root / "review.html", media_type="text/html", headers=review_headers)

    @application.get("/static/review.js")
    async def review_script():
        return FileResponse(static_root / "review.js", media_type="application/javascript", headers=review_headers)

    @application.get("/static/review.css")
    async def review_style():
        return FileResponse(static_root / "review.css", media_type="text/css", headers=review_headers)

    @application.get("/healthz")
    def health():
        return {"status": "ok", "scope": "GATEWAY_PROCESS_LIVENESS_ONLY"}

    @application.get("/readyz")
    def ready():
        # Installed dependencies or an injected Python object are not production
        # connectivity evidence for Redis/OPA/Elastic or bypass isolation.
        return JSONResponse({"status": "NOT_VERIFIED", "authentication_configured": trust is not None,
            "audit_configured": audit is not None, "backend_configured": backend is not None,
            "prompt_canary_enabled": prompt_canary_enabled,
            "rag_configured": rag is not None, "production_dependencies_verified": False}, status_code=503)

    return application
