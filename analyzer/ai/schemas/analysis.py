"""Bounded analysis shapes; omitted conclusions remain unknown, not accepted."""
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from analyzer.models import Severity


class AnalysisStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"


class _AnalysisModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False,
                              hide_input_in_errors=True, validate_assignment=True)


class AttackTechniqueMapping(_AnalysisModel):
    technique_id: StrictStr = Field(pattern=r"^T[0-9]{4}(?:\.[0-9]{3})?$")
    technique_name: StrictStr | None = Field(default=None, max_length=512)
    tactic: StrictStr | None = Field(default=None, max_length=128)
    confidence: Literal["HIGH", "MEDIUM", "LOW"] | None = None
    grounded_in_evidence: list[StrictStr] = Field(default_factory=list, max_length=128)


class RiskAssessment(_AnalysisModel):
    level: Severity | None = Field(default=None, strict=False)
    rationale: StrictStr | None = Field(default=None, max_length=4096)
    blast_radius: StrictStr | None = Field(default=None, max_length=4096)
    data_loss_risk: StrictBool | None = None


class KnowledgeCitation(_AnalysisModel):
    document_title: StrictStr = Field(min_length=1, max_length=512)
    chunk_id: StrictStr = Field(min_length=1, max_length=256)
    file_path: StrictStr = Field(min_length=1, max_length=1024)
    relevance_score: float | None = Field(default=None, ge=0, le=1)
    key_takeaway: StrictStr | None = Field(default=None, max_length=4096)
    sha256: StrictStr | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    source_version: StrictStr | None = Field(default=None, max_length=256)


class AIIncidentAnalysis(_AnalysisModel):
    """A model/fixture response, never an independent evidence or runtime gate."""
    incident_id: StrictStr = Field(min_length=1, max_length=128)
    analysis_status: AnalysisStatus = Field(default=AnalysisStatus.PENDING, strict=False)
    summary: StrictStr | None = Field(default=None, max_length=8192)
    observed_facts: list[StrictStr] = Field(default_factory=list, max_length=128)
    hypotheses: list[StrictStr] = Field(default_factory=list, max_length=128)
    unknowns: list[StrictStr] = Field(default_factory=list, max_length=128)
    risk_assessment: RiskAssessment | None = None
    attack_mapping: list[AttackTechniqueMapping] = Field(default_factory=list, max_length=64)
    evidence_refs: list[StrictStr] = Field(default_factory=list, max_length=128)
    knowledge_refs: list[KnowledgeCitation] = Field(default_factory=list, max_length=32)
    recommended_investigations: list[StrictStr] = Field(default_factory=list, max_length=64)
    recommended_actions: list[StrictStr] = Field(default_factory=list, max_length=64)
    model_info: dict[str, Any] = Field(default_factory=dict, max_length=32)
    # Response-object creation time, never the incident's source timestamp.
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
