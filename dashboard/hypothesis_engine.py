"""Unavailable hypothesis evaluation; no server-side evidence provider is wired.

Incident identifiers, scenarios, and IP addresses select no factual profiles.
A future implementation must obtain independently verified evidence and an
approved evaluation contract before it can produce conclusions or confidence.
"""
from __future__ import annotations

from typing import Any, NoReturn

from dashboard.xai_engine import EvidenceUnavailable


class HypothesisEngine:
    """Keep the call interface without manufacturing investigation evidence."""

    def evaluate_incident(
        self,
        incident_id: str,
        attacker_ip: str = "10.77.20.20",
        target_ip: str = "10.77.30.20",
        scenario: str | None = None,
    ) -> NoReturn:
        raise EvidenceUnavailable("HYPOTHESIS_EVALUATION")

    def evaluate_custom(self, req_data: dict[str, Any]) -> NoReturn:
        # Caller assertions, including evidence/provenance flags, are not proof.
        raise EvidenceUnavailable("HYPOTHESIS_EVALUATION")


hypothesis_engine = HypothesisEngine()
