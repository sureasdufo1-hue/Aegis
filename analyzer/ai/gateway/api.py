"""Authenticated HTTP inspection, fixed-model ingress and pre-read RAG ACL.

No startup, model download, token issuance, action execution or automatic PII
restoration. Missing trust/audit/backend fails closed. The component does not
claim OPA/semantic inspection, WORM/SIEM delivery or network bypass isolation.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from analyzer.ai.dispatch_security import (
    SecurityInspectionRejected,
    inspect_model_output,
    inspect_payload_input,
)
from analyzer.ai.gateway.auth import GatewayAuthenticationError, JwtTrust, verify_bearer
from analyzer.ai.gateway.backend import GatewayCompletion
from analyzer.ai.providers.activation import MODEL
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


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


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


def create_gateway(*, trust=None, audit=None, backend=None, rag=None,
                   allowed_chat_roles=frozenset(), clock=None,
                   allowed_hosts=("127.0.0.1", "localhost")):
    """Trusted local assembly. HTTP cannot choose keys, ACLs, models or sinks."""
    if (trust is not None and type(trust) is not JwtTrust or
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
        try:
            if audit is None:
                raise ValueError()
            audit.append(event)
        except Exception:  # noqa: BLE001 - Audit failures never permit dispatch or reflect paths.
            raise GatewayRejected("GATEWAY_AUDIT_UNAVAILABLE", 503) from None

    def response(request, body, status=200):
        return JSONResponse(body, status_code=status, headers={
            "X-Trace-Id": request.state.request_id, "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"})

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
        try:
            record(request, "FINAL", "BLOCK", code)
        except GatewayRejected as unavailable:
            return await rejected(request, unavailable)
        return response(request, {"error": "GATEWAY_SECURITY_BLOCKED", "reason_codes": error.audit["reason_codes"]}, 403)

    @application.exception_handler(GatewayAuthenticationError)
    async def expired(request, _error):
        return await rejected(request, GatewayRejected("GATEWAY_AUTHENTICATION_EXPIRED"))

    @application.middleware("http")
    async def safe_failure_boundary(request, call_next):
        try:
            return await call_next(request)
        except Exception:  # noqa: BLE001 - Keep sensitive exceptions out of server error logging.
            # Do not let server error logging render a sensitive exception.
            if hasattr(request.state, "request_id"):
                return await rejected(request, GatewayRejected("GATEWAY_REQUEST_UNAVAILABLE", 503))
            return JSONResponse({"error": "GATEWAY_REQUEST_UNAVAILABLE"}, status_code=503,
                                headers={"Cache-Control": "no-store"})

    async def authenticate(request: Request):
        request.state.request_id = str(uuid.uuid4())
        request.state.route_name = {"/v1/prompt/inspect": "INSPECT", "/v1/chat/completions": "CHAT",
                                    "/v1/rag/search": "RAG"}[request.url.path]
        record(request, "RECEIVED", "ATTEMPT", "GATEWAY_REQUEST_RECEIVED")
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
        try:
            prepared, decision, tokens = _prepare_prompt(original)
        except (SecurityInspectionRejected, GatewayRejected):
            raise
        except Exception:  # noqa: BLE001 - Scanner unavailability must fail closed.
            raise GatewayRejected("GATEWAY_INSPECTION_UNAVAILABLE", 503) from None
        request.state.content_sha256, request.state.content_bytes = _sha(prepared.encode()), len(prepared.encode())
        record(request, "INPUT", decision, "GATEWAY_INPUT_INSPECTED")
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
        try:
            result = await run_in_threadpool(backend.generate, prepared, trace_id=request.state.request_id)
        except SecurityInspectionRejected as error:
            request.state.backend_attempted = error.details["generate_request_dispatched"]
            request.state.backend_received = error.details["generate_response_received"]
            request.state.model_executed = error.details["model_executed"]
            raise
        except Exception:  # noqa: BLE001 - Native/model exceptions may contain response data.
            raise GatewayRejected("GATEWAY_BACKEND_UNAVAILABLE", 503) from None
        finally:
            backend_slot.release()
        request.state.backend_received = True
        if type(result) is not GatewayCompletion or type(result.model_executed) is not bool:
            raise GatewayRejected("GATEWAY_BACKEND_RESPONSE_INVALID", 503)
        request.state.model_executed = result.model_executed
        inspect_model_output(result.content, completed=result.model_executed,
                             identity_verified=result.model_executed, allowed_tokens=tokens)
        try:
            verify_bearer(request.headers["authorization"], trust, now=now())
        except GatewayAuthenticationError:
            raise GatewayRejected("GATEWAY_AUTHENTICATION_EXPIRED") from None
        record(request, "FINAL", decision, "GATEWAY_OUTPUT_ALLOWED")
        verify_bearer(request.headers["authorization"], trust, now=now())
        return response(request, {"id": request.state.request_id, "object": "chat.completion",
            "model": MODEL, "choices": [{"index": 0, "message": {"role": "assistant", "content": result.content},
                                           "finish_reason": "stop"}],
            "inspection": {"input_decision": decision, "restoration_permitted": False},
            "model_executed": result.model_executed})

    application.include_router(router)

    @application.get("/healthz")
    def health():
        return {"status": "ok", "scope": "GATEWAY_PROCESS_LIVENESS_ONLY"}

    @application.get("/readyz")
    def ready():
        # Installed dependencies or an injected Python object are not production
        # connectivity evidence for Redis/OPA/Elastic or bypass isolation.
        return JSONResponse({"status": "NOT_VERIFIED", "authentication_configured": trust is not None,
            "audit_configured": audit is not None, "backend_configured": backend is not None,
            "rag_configured": rag is not None, "production_dependencies_verified": False}, status_code=503)

    return application
