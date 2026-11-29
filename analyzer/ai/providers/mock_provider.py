"""Deterministic fixture provider; never an incident analyst or live fallback."""
from analyzer.ai.providers.base import BaseLLMProvider, ProviderResponse
from analyzer.ai.schemas.analysis import AIIncidentAnalysis, AnalysisStatus


class MockLLMProvider(BaseLLMProvider):
    """No input-derived conclusions, fabricated citations, scores or actions."""

    @property
    def provider_name(self) -> str:
        # Identifier retained for existing routes; fixture metadata is explicit.
        return "mock-grounded"

    @property
    def model_name(self) -> str:
        return "mock-soc-analyst-v1"

    def health_check(self) -> bool:
        """Only this in-process fixture exists; no model was contacted."""
        return True

    def analyze_incident(self, incident_id: str, system_prompt: str, user_prompt: str,
                         evidence_context: str, rag_context: str) -> ProviderResponse:
        analysis = AIIncidentAnalysis(
            incident_id=incident_id, analysis_status=AnalysisStatus.PENDING,
            unknowns=["Fixture only: no model was executed and no incident conclusions were generated."],
            model_info={"provider": self.provider_name, "model_name": self.model_name,
                        "is_mock": True, "model_executed": False, "execution_mode": "FIXTURE_ONLY",
                        "fixture_only": True, "fallback_used": False})
        return ProviderResponse(analysis=analysis, model_name=self.model_name)
