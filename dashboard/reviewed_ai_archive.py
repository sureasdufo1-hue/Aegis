"""Explicitly pinned historical drafts; never an active provider or model proof issuer.

The trusted local operator selects reviewed snapshot bytes. Journal decisions are
read afresh, so an old ACCEPT is not authority after a later rejection. No file
discovery, native process, HTTP call, inference or knowledge promotion occurs.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from analyzer.ai import reviewed_output
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
    RuntimeActivationUnavailable,
    _approved_sources,
    _read_pinned,
)
from analyzer.ai.providers.ollama_provider import _strict_json
from analyzer.ai.schemas.analysis import AIIncidentAnalysis
from dashboard.case_ai_review import CaseAIReviewStore, canonical_draft_sha256

CASE_IDS = frozenset({"web-sql-20261125", "diagnostic-20261124"})


class ArchivedAIUnavailable(ValueError):
    """Content-free historical admission failure; never a model execution failure."""


def _need(ok):
    if not ok:
        raise ArchivedAIUnavailable("ARCHIVED_AI_SOURCE_UNAVAILABLE")


def canonical_sha256(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PinnedAIFile:
    path: Path
    size: int
    sha256: str

    def read(self):
        _need(isinstance(self.path, Path) and self.path.is_absolute()
              and type(self.size) is int and 0 < self.size <= 65536
              and type(self.sha256) is str and re.fullmatch(r"[0-9a-f]{64}", self.sha256))
        # Reuse the existing bounded stable-FD reader only. This does not issue
        # RuntimeIdentity or activate a provider, and never reads model weights.
        raw, _ = _read_pinned(self.path, self.size, self.sha256, retain=True)
        return _strict_json(raw.decode("utf-8", "strict"))


@dataclass(frozen=True)
class ArchivedAICase:
    case_id: str
    draft: PinnedAIFile
    native_response: PinnedAIFile
    native_request: PinnedAIFile
    receipt: PinnedAIFile
    journal: CaseAIReviewStore


class ReviewedAIArchive:
    """Only explicitly reviewed, exact-byte historical cases; no implicit source."""

    def __init__(self, entries: list[ArchivedAICase]):
        _need(type(entries) is list and 1 <= len(entries) <= 2)
        _need(all(type(row) is ArchivedAICase and row.case_id in CASE_IDS
                  and type(row.journal) is CaseAIReviewStore for row in entries))
        _need(len({row.case_id for row in entries}) == len(entries))
        self._entries = {row.case_id: row for row in entries}

    def journal(self, case_id):
        _need(case_id in self._entries)
        return self._entries[case_id].journal

    def resolve(self, case_id: str, *, card: dict, prepared: dict):
        """Admit snapshots against the caller's freshly resolved case/input.

        model_executed describes the original recorded run. Nothing here proves
        current readiness, authenticates a human reviewer or re-runs the model.
        """
        try:
            _need(case_id in self._entries and card.get("case_id") == case_id)
            row = self._entries[case_id]
            _approved_sources()  # Exact approved metadata only; no native I/O.
            saved, wrapper = row.draft.read(), row.native_response.read()
            request, receipt = row.native_request.read(), row.receipt.read()
            _need(saved.get("status_code") == 200 and saved["body"].get("status") == "draft")
            draft = saved["body"]["ai_draft"]
            _need(draft["case_id"] == case_id and draft["source_origin"] == "HISTORICAL_MEASURED"
                  and draft["model_executed"] is True and draft["actions_created"] == 0
                  and draft["approval_requests"] == [] and draft["global_gates"] == "BLOCKED")
            _need(canonical_draft_sha256(draft) == draft["draft_sha256"])
            current_input = prepared["provider_input"]
            _need(canonical_sha256(current_input) == draft["input_sha256"])
            _need(request["model"] == MODEL
                  and request["system"] == current_input["system_prompt"] + "\n\n" + reviewed_output.SCHEMA_GUIDE
                  and request["prompt"] == current_input["user_prompt"] + "\n\n[SECURITY EVIDENCE]\n"
                  + current_input["evidence_context"] + "\n\n[PLAYBOOK KNOWLEDGE]\n" + current_input["rag_context"])
            _need(request["stream"] is False and request["think"] is False and request["keep_alive"] == 0
                  and request["options"] == {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024}
                  and type(request["format"]) is dict)
            _need(wrapper["scope"] == "DECODED_NATIVE_API_RESPONSE_NOT_WIRE_BYTES")
            native = wrapper["response"]
            _need(native["model"] == MODEL and native["done"] is True and native["done_reason"] == "stop")
            native_analysis = _strict_json(native["response"])
            _need(type(native_analysis) is dict and not {"model_info", "generated_at"} & native_analysis.keys())
            _need(all(draft["analysis"].get(key) == value for key, value in native_analysis.items()))
            analysis = AIIncidentAnalysis.model_validate_json(native["response"], strict=True)
            normalized = analysis.model_dump(mode="json", exclude={"generated_at", "model_info"})
            _need(normalized == {key: value for key, value in draft["analysis"].items()
                                 if key not in {"generated_at", "model_info"}})
            _need(analysis.incident_id == case_id)
            reviewed_output.validate_analysis(analysis, prepared["reviewed_output_contract"])
            _need(set(analysis.evidence_refs) <= set(prepared["evidence_refs"]))
            info, proof = draft["analysis"]["model_info"], draft["runtime_identity"]
            _need(info["model_executed"] is True and info["model_identity_verified"] is True
                  and info["input_sha256"] == draft["input_sha256"]
                  and info["runtime_identity"]["proof_sha256"] == proof["proof_sha256"])
            _need(all(proof.get(key) == value for key, value in {
                "server_version": VERSION, "model_name": MODEL, "model_manifest_sha256": MANIFEST_SHA256,
                "executable_sha256": EXE_SHA256, "approved_lock_sha256": APPROVED_LOCK_SHA256,
                "adr_id": "ADR-019", "model_identity_verified": True,
            }.items()))
            _need(receipt["result"] == "PASS"
                  and receipt.get("owned_model_server_pid", receipt.get("owned_server_pid")) == proof["server_pid"])
            cases = [item for item in receipt["cases"] if item["case_id"] == case_id]
            _need(len(cases) == 1 and cases[0]["status_code"] == 200
                  and cases[0]["draft_sha256"] == draft["draft_sha256"]
                  and cases[0]["input_sha256"] == draft["input_sha256"])
            review = row.journal.latest(case_id, draft["draft_sha256"])
            if review is not None:
                _need(review["input_sha256"] == draft["input_sha256"]
                      and review["runtime_proof_sha256"] == proof["proof_sha256"])
            return {"draft": draft, "review": review, "source_sha256": canonical_sha256(card),
                    "origin": "HISTORICAL_MEASURED", "model_executed_now": False}
        except (KeyError, TypeError, ValueError, OSError, UnicodeError, RuntimeActivationUnavailable):
            raise ArchivedAIUnavailable("ARCHIVED_AI_SOURCE_UNAVAILABLE") from None
