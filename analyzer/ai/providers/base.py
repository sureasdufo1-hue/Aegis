from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from analyzer.ai.schemas.analysis import AIIncidentAnalysis


class ProviderResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False, hide_input_in_errors=True)
    analysis: AIIncidentAnalysis
    model_name: StrictStr = Field(min_length=1, max_length=256)
    tokens_used: StrictInt | None = Field(default=None, ge=0)
    latency_ms: float | None = Field(default=None, ge=0)
    raw_output: StrictStr | None = Field(default=None, max_length=262144)


class BaseLLMProvider(ABC):
    """Abstract interface for LLM inference providers."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        pass

    @property
    @abstractmethod
    def model_name(self) -> str:
        pass

    @abstractmethod
    def health_check(self) -> bool:
        pass

    @abstractmethod
    def analyze_incident(
        self,
        incident_id: str,
        system_prompt: str,
        user_prompt: str,
        evidence_context: str,
        rag_context: str,
    ) -> ProviderResponse:
        pass
