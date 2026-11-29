"""Unavailable XAI capability until verified evidence and feature measurement exist.

Request labels, addresses, signatures, and caller-provided proof are untrusted
context. They cannot establish observations, calibrated scores, or a verdict.
"""
from __future__ import annotations

from typing import Any, NoReturn


class EvidenceUnavailable(RuntimeError):
    """Content-free failure shared by evidence-dependent legacy capabilities."""

    def __init__(self, capability: str):
        self.capability = capability
        super().__init__("VERIFIED_EVIDENCE_PROVIDER_NOT_READY")

    def response(self) -> dict[str, Any]:
        return {
            "status": "BLOCKED",
            "reason": "VERIFIED_EVIDENCE_PROVIDER_NOT_READY",
            "capability": self.capability,
            "ready": False,
            "runtime_status": "NOT VERIFIED",
        }


class XAIEngine:
    """Reserved interface; no verified/calibrated feature provider is wired."""

    def explain_threat(self, query: dict[str, Any]) -> NoReturn:
        # Deliberately do not inspect or transform caller-supplied evidence.
        raise EvidenceUnavailable("XAI_EXPLANATION")


xai_engine = XAIEngine()
