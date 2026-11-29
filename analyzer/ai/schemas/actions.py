from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator


class ActionType(StrEnum):
    BLOCK_IP = "BLOCK_IP"
    ISOLATE_HOST = "ISOLATE_HOST"
    RATE_LIMIT = "RATE_LIMIT"
    GENERATE_TICKET = "GENERATE_TICKET"
    TUNE_RULE = "TUNE_RULE"


class Direction(StrEnum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"
    BOTH = "BOTH"


class ExecutionMode(StrEnum):
    DRY_RUN = "DRY_RUN"
    TICKET_ONLY = "TICKET_ONLY"
    MOCK = "MOCK"
    LIVE = "LIVE"


class PolicyVerdict(StrEnum):
    ALLOWED = "ALLOWED"
    DENIED_PROTECTED_ASSET = "DENIED_PROTECTED_ASSET"
    DENIED_INVALID_TARGET = "DENIED_INVALID_TARGET"
    DENIED_SYNTAX_ERROR = "DENIED_SYNTAX_ERROR"
    DENIED_FAIL_CLOSED = "DENIED_FAIL_CLOSED"


class PolicyValidationResult(BaseModel):
    is_valid: bool = False
    verdict: PolicyVerdict = PolicyVerdict.DENIED_FAIL_CLOSED
    target: str
    violations: list[str] = Field(default_factory=list)
    protected_asset_details: str | None = None
    validated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ProposedAction(BaseModel):
    proposal_id: str = Field(description="Unique proposal ID, e.g. PROP-xxx")
    incident_id: str
    action_type: ActionType
    target: str = Field(description="Target IP, CIDR, or rule identifier")
    direction: Direction = Direction.INBOUND
    duration_minutes: int = Field(default=60, description="Recommended temporary quarantine TTL")
    rule_syntax_preview: str = Field(description="Exact dry-run firewall rule preview")
    rationale: str = Field(description="Grounded explanation for this proposed action")


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class ApprovalAuthorization(BaseModel):
    """Local verified-principal binding; neither raw JWT nor raw nonce storage."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: int = Field(default=1, strict=True, ge=1, le=1)
    scope: str = Field(default="JWT_PRINCIPAL_NONCE_APPROVAL_ONLY", pattern="^JWT_PRINCIPAL_NONCE_APPROVAL_ONLY$")
    issuer_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    tenant_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    requester_subject_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    requester_principal_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    requester_expires_at: int = Field(strict=True, ge=0, le=253402300799)
    proposal_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    policy_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    nonce_sha256: str = Field(strict=True, pattern="^[a-f0-9]{64}$")
    nonce_consumed_at: datetime | None = None
    reviewer_principal_sha256: str | None = Field(default=None, strict=True, pattern="^[a-f0-9]{64}$")

    @field_validator("nonce_consumed_at")
    @classmethod
    def aware_consumption(cls, value):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("APPROVAL_AUTHORIZATION_INVALID")
        return value

    @model_validator(mode="after")
    def coherent_consumption(self):
        if (self.nonce_consumed_at is None) != (self.reviewer_principal_sha256 is None):
            raise ValueError("APPROVAL_AUTHORIZATION_INVALID")
        return self


class ActionApprovalRecord(BaseModel):
    """
    Human-in-the-Loop (HITL) Action Approval Object.
    Separates AI recommendations from deterministic policy verification and human authorization.
    """
    approval_id: str = Field(description="New ticket UUIDv4; legacy identifiers remain readable")
    incident_id: str
    proposed_action: ProposedAction
    policy_validation: PolicyValidationResult
    status: ApprovalStatus = ApprovalStatus.PENDING
    execution_mode: ExecutionMode = ExecutionMode.DRY_RUN
    authorization: ApprovalAuthorization | None = None
    
    # Audit trail
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_notes: str | None = None
    
    # Execution telemetry
    execution_output: str | None = None
    executed_at: datetime | None = None
    _lifetime_binding: tuple = PrivateAttr(default=())
    _explicit_lifetime: bool = PrivateAttr(default=False)

    def model_post_init(self, _context) -> None:
        # An in-process mutation/copy is not permission to renew a ticket.
        # This is not a cryptographic seal on previously stored JSON history.
        self._lifetime_binding = (self.created_at, self.expires_at)
        self._explicit_lifetime = {"created_at", "expires_at"} <= self.model_fields_set
