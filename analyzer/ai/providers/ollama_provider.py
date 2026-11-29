"""Explicit local provider, bounded strict responses and no synthetic fallback.

Construction selects no default model/runtime version and performs no I/O.
Actual model/digest/runtime authority remains the trusted activation caller's job.
"""
import json
import logging
import math
import os
import re
import time
import urllib.request

from analyzer.ai import reviewed_output
from analyzer.ai.dispatch_security import (
    SecurityInspectionRejected,
    inspect_model_output,
    inspect_payload_input,
)
from analyzer.ai.providers.base import BaseLLMProvider, ProviderResponse
from analyzer.ai.providers.native_metrics import native_performance
from analyzer.ai.schemas.analysis import AIIncidentAnalysis

logger = logging.getLogger("soc.ai.providers.ollama")
ENDPOINT = "http://127.0.0.1:11434"
MAX_RESPONSE_BYTES = 512 * 1024
MAX_ANALYSIS_BYTES = 256 * 1024
MAX_PROMPT_CHARS = 65536
SCHEMA_GUIDE = """Return one JSON object only. incident_id must match exactly.
Omitted conclusions are unknown. Do not invent observations, citations, IPs,
ports, tactics, confidence, data-loss safety or containment recommendations.
Fields: incident_id; analysis_status (pending/completed/failed/partial);
summary (string/null); observed_facts, hypotheses, unknowns (string arrays);
risk_assessment (null or {level:null|LOW|MEDIUM|HIGH|CRITICAL,rationale:null|string,
blast_radius:null|string,data_loss_risk:null|boolean}); attack_mapping (object
array with technique_id, optional technique_name/tactic/confidence and explicit
grounded_in_evidence); evidence_refs; knowledge_refs (complete object citations,
never bare strings); recommended_investigations; recommended_actions.
Do not supply model_info or generated_at. Those are execution metadata.
"""


def _need(value, code):
    if not value:
        raise ValueError(code)


def _strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "DUPLICATE_JSON_FIELD")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError("NONFINITE_JSON_NUMBER")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)


def prepare_incident_request(model, incident_id, system_prompt, user_prompt, evidence_context, rag_context):
    """Build the existing incident payload without provider, identity or transport I/O."""
    _need(type(incident_id) is str and 0 < len(incident_id) <= 128, "BOUNDED_INCIDENT_ID_REQUIRED")
    prompts = (system_prompt, user_prompt, evidence_context, rag_context)
    _need(all(type(value) is str for value in prompts) and
          sum(len(value) for value in prompts) <= MAX_PROMPT_CHARS, "BOUNDED_EXPLICIT_PROMPTS_REQUIRED")
    schema = AIIncidentAnalysis.model_json_schema()
    for field in ("model_info", "generated_at"):
        schema["properties"].pop(field, None)
    schema["properties"]["recommended_actions"]["maxItems"] = 0
    compact_limits = {"observed_facts": 2, "hypotheses": 1, "unknowns": 2,
                      "recommended_investigations": 1, "knowledge_refs": 1}
    for name, maximum in compact_limits.items():
        schema["properties"][name]["maxItems"] = maximum
    for branch in schema["properties"]["summary"].get("anyOf", []):
        if branch.get("type") == "string":
            branch["maxLength"] = 240
    policy = None
    if incident_id in reviewed_output.CASE_IDS:
        context = _strict_json(evidence_context)
        _need(isinstance(context, dict) and context.get("kind") == "HISTORICAL_REVIEWED_CASE_DATA",
              "REVIEWED_CASE_CONTEXT_REQUIRED")
        policy = context.get("reviewed_output_contract")
        reviewed_output.validate_contract(policy, incident_id)
        reviewed_output.constrain_schema(schema, policy)
    guide = reviewed_output.SCHEMA_GUIDE if policy is not None else SCHEMA_GUIDE
    payload = {"model": model, "system": system_prompt + "\n\n" + guide,
        "prompt": user_prompt + "\n\n[SECURITY EVIDENCE]\n" + evidence_context +
                  "\n\n[PLAYBOOK KNOWLEDGE]\n" + rag_context,
        "format": schema, "stream": False, "think": False, "keep_alive": 0,
        "options": {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024}}
    return payload, policy, compact_limits


def preflight_incident_input(provider_input, *, model, input_sha256=None):
    """Inspect the same full request before a caller claims or clears a draft."""
    payload, _policy, _limits = prepare_incident_request(model, **provider_input)
    return inspect_payload_input(payload, input_sha256=input_sha256)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise ValueError("OLLAMA_REDIRECT_REJECTED")


class ModelAnalysisUnavailable(RuntimeError):
    """No draft; dispatch uncertainty remains distinct from no model execution."""

    def __init__(self, *, dispatched, response_received, completed_response=False):
        super().__init__("OLLAMA_ANALYSIS_REJECTED_NO_FALLBACK")
        self.failure_metadata = {
            "generate_request_dispatched": dispatched,
            "generate_response_received": response_received,
            "model_executed": True if completed_response else (None if dispatched else False),
            "execution_outcome": "COMPLETED_OUTPUT_REJECTED" if completed_response else
                                 ("UNKNOWN" if dispatched else "NOT_DISPATCHED"),
            "fallback_used": False,
        }


class OllamaProvider(BaseLLMProvider):
    """A configured loopback provider; HTTP success is not model attestation."""

    def __init__(self, endpoint: str | None = None, model: str | None = None,
                 timeout_seconds: float | None = None, enable_fallback: bool | None = None,
                 execution_mode: str | None = None):
        selected_endpoint = endpoint if endpoint is not None else os.getenv("LLM_BASE_URL", ENDPOINT)
        _need(type(selected_endpoint) is str and selected_endpoint.rstrip("/") == ENDPOINT,
              "EXACT_LOCAL_OLLAMA_ENDPOINT_REQUIRED")
        selected_model = model if model is not None else os.getenv("LLM_MODEL")
        _need(type(selected_model) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}", selected_model),
              "EXPLICIT_OLLAMA_MODEL_REQUIRED")
        selected_timeout = timeout_seconds if timeout_seconds is not None else os.getenv("LLM_TIMEOUT", "30.0")
        _need(not isinstance(selected_timeout, bool), "BOUNDED_OLLAMA_TIMEOUT_REQUIRED")
        selected_timeout = float(selected_timeout)
        _need(math.isfinite(selected_timeout) and 0 < selected_timeout <= 300, "BOUNDED_OLLAMA_TIMEOUT_REQUIRED")
        _need(enable_fallback is None or type(enable_fallback) is bool, "BOOLEAN_FALLBACK_ARGUMENT_REQUIRED")
        _need(execution_mode in (None, "LIVE_LOCAL"), "LOCAL_EXECUTION_MODE_REQUIRED")
        self.endpoint, self.model, self.timeout = ENDPOINT, selected_model, selected_timeout
        self.execution_mode = "LIVE_LOCAL"
        # Constructor argument retained for compatibility, never honored.
        self.fallback_requested = enable_fallback is True
        self.enable_fallback = False
        self._runtime_identity = None

    @property
    def provider_name(self) -> str:
        return "ollama-local"

    @property
    def model_name(self) -> str:
        return self.model

    @property
    def runtime_identity(self):
        return self._runtime_identity

    def verified_identity_metadata(self):
        from analyzer.ai.providers.activation import require_runtime_identity
        return require_runtime_identity(self)

    def _request_json(self, path, *, payload=None, timeout):
        _need(path in ("/api/tags", "/api/version", "/api/generate"), "FIXED_OLLAMA_API_REQUIRED")
        request = urllib.request.Request(self.endpoint + path,
            data=None if payload is None else json.dumps(payload, allow_nan=False).encode(),
            headers={"Accept": "application/json", "Accept-Encoding": "identity",
                     "Content-Type": "application/json"}, method="GET" if payload is None else "POST")
        # No environment proxy or redirect can move evidence outside loopback.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            _need(response.status == 200 and response.geturl() == self.endpoint + path,
                  "OLLAMA_HTTP_OR_TARGET_REJECTED")
            _need(response.headers.get_content_type() == "application/json" and
                  response.headers.get("Content-Encoding", "identity").lower() == "identity",
                  "OLLAMA_JSON_RESPONSE_REQUIRED")
            length = response.headers.get("Content-Length")
            _need(length is None or re.fullmatch(r"[0-9]+", length) and int(length) <= MAX_RESPONSE_BYTES,
                  "OLLAMA_RESPONSE_SIZE_BOUND")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            _need(len(raw) <= MAX_RESPONSE_BYTES and (length is None or len(raw) == int(length)),
                  "OLLAMA_RESPONSE_SIZE_OR_LENGTH_DIFFERS")
        return _strict_json(raw.decode("utf-8", "strict"))

    def health_check(self) -> bool:
        try:
            data = self._request_json("/api/tags", timeout=3.0)
            _need(type(data) is dict and type(data.get("models")) is list and len(data["models"]) <= 256,
                  "BOUNDED_MODEL_LIST_REQUIRED")
            return any(type(row) is dict and row.get("name") == self.model for row in data["models"])
        except Exception:  # noqa: BLE001 - Health failure never permits a fallback.
            return False

    def analyze_incident(self, incident_id: str, system_prompt: str, user_prompt: str,
                         evidence_context: str, rag_context: str) -> ProviderResponse:
        start = time.perf_counter()
        dispatched, response_received, postchecked, completed_response = False, False, False, False
        try:
            payload, policy, compact_limits = prepare_incident_request(
                self.model, incident_id, system_prompt, user_prompt, evidence_context, rag_context)
            inspect_payload_input(payload)
            identity_started = time.perf_counter()
            identity = self.verified_identity_metadata()
            identity_before_ms = (time.perf_counter() - identity_started) * 1000
            # Mark dispatch conservatively before HTTP; errors never claim execution=0.
            dispatched = True
            request_started = time.perf_counter()
            result = self._request_json("/api/generate", payload=payload, timeout=self.timeout)
            request_ms = (time.perf_counter() - request_started) * 1000
            response_received = True
            identity_started = time.perf_counter()
            after = self.verified_identity_metadata()
            identity_after_ms = (time.perf_counter() - identity_started) * 1000
            postchecked = True
            _need(identity.get("proof_sha256") == after.get("proof_sha256"), "RUNTIME_EPOCH_CHANGED_DURING_GENERATION")
            _need(type(result) is dict and result.get("done") is True and result.get("model") == self.model and
                  result.get("done_reason") == "stop" and
                  type(result.get("response")) is str and 0 < len(result["response"].encode()) <= MAX_ANALYSIS_BYTES,
                  "COMPLETE_CONFIGURED_MODEL_RESPONSE_REQUIRED")
            completed_response = True
            response_text = result["response"]
            inspect_model_output(response_text, completed=True,
                                 identity_verified=after.get("model_identity_verified") is True,
                                 allowed_tokens=())
            parsed = _strict_json(response_text)
            _need(type(parsed) is dict and parsed.get("incident_id") == incident_id and
                  not {"model_info", "generated_at"}.intersection(parsed), "INCIDENT_OR_EXECUTION_METADATA_REJECTED")
            analysis = AIIncidentAnalysis.model_validate_json(response_text, strict=True)
            _need(not analysis.recommended_actions, "ANALYSIS_ONLY_ACTIONS_REQUIRED_EMPTY")
            _need(all(len(getattr(analysis, name)) <= maximum for name, maximum in compact_limits.items())
                  and (analysis.summary is None or len(analysis.summary) <= 240), "COMPACT_DRAFT_BOUNDS_REQUIRED")
            if policy is not None:
                reviewed_output.validate_analysis(analysis, policy)
            counters = {}
            for name in ("eval_count", "prompt_eval_count", "eval_duration", "prompt_eval_duration"):
                value = result.get(name)
                _need(value is None or type(value) is int and value >= 0, "NATIVE_MODEL_COUNTER_TYPE_REQUIRED")
                counters[name] = value
            latency = (time.perf_counter() - start) * 1000
            analysis.model_info = {"provider": self.provider_name, "model_name": self.model,
                "is_mock": False, "model_executed": True, "execution_mode": "LIVE_LOCAL",
                "model_identity_verified": True, "model_execution_basis": "LOCKED_LOCAL_GENERATE_RESPONSE",
                "runtime_identity": after,
                "tokens_used": counters["eval_count"], "prompt_tokens": counters["prompt_eval_count"],
                "performance": native_performance(result, client_request_ms=request_ms,
                    identity_before_ms=identity_before_ms, identity_after_ms=identity_after_ms),
                "eval_duration_ms": None if counters["eval_duration"] is None else counters["eval_duration"] / 1e6,
                "prompt_eval_duration_ms": None if counters["prompt_eval_duration"] is None else counters["prompt_eval_duration"] / 1e6,
                "latency_ms": latency, "fallback_used": False}
            return ProviderResponse(analysis=analysis, model_name=self.model, tokens_used=counters["eval_count"],
                                    latency_ms=latency, raw_output=response_text)
        except SecurityInspectionRejected as exc:
            if exc.details.get("generate_request_dispatched") is True:
                self._runtime_identity = None
            raise
        except Exception:  # noqa: BLE001 - Never fabricate a result or reflect untrusted response details.
            logger.warning("Ollama analysis rejected; no fallback result was generated.")
            error = ModelAnalysisUnavailable(dispatched=dispatched, response_received=response_received,
                                             completed_response=completed_response)
            if dispatched and not postchecked:
                try:
                    self.verified_identity_metadata()
                    error.failure_metadata["post_request_identity_rechecked"] = True
                except Exception:  # noqa: BLE001 - preserve uncertain dispatch without a second model request.
                    error.failure_metadata["post_request_identity_rechecked"] = False
            # A failing postcheck never leaves an apparently reusable activation.
            if dispatched:
                self._runtime_identity = None
            raise error from None
