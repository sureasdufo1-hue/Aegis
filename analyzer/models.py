from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from analyzer.evidence import RawEventEvidence


class EngineType(StrEnum):
    SURICATA = "SURICATA"
    SNORT = "SNORT"
    WAZUH = "WAZUH"
    HOST = "HOST"
    GENERIC = "GENERIC"


class EventType(StrEnum):
    ALERT = "ALERT"
    HTTP = "HTTP"
    DNS = "DNS"
    TLS = "TLS"
    FLOW = "FLOW"
    FILE = "FILE"
    ANOMALY = "ANOMALY"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class DataProvenance(StrEnum):
    """Declared event origin; RUNTIME is not proof of a validated runtime gate."""

    SYNTHETIC = "SYNTHETIC"
    RUNTIME = "RUNTIME"
    UNKNOWN = "UNKNOWN"


def classify_data_provenance(record: dict[str, Any]) -> DataProvenance:
    """Preserve explicit origin and recognize historical simulator markers.

    An engine-looking JSON shape or a production log path is insufficient to
    establish origin. Synthetic markers always override a claimed runtime label.
    """
    marker = record.get("data_provenance", record.get("provenance"))
    if isinstance(marker, dict):
        marker = marker.get("kind", marker.get("type"))
    marker = str(marker or "").upper()
    generator = str(record.get("generator", record.get("source", ""))).lower()
    http = record.get("http") or {}
    user_agent = str(http.get("http_user_agent", "")) if isinstance(http, dict) else ""
    if (
        marker == DataProvenance.SYNTHETIC
        or record.get("synthetic") is True
        or record.get("simulation") is True
        or record.get("simulated") is True
        or "simulator" in generator
        or "synthetic" in generator
        or "Aegis-RedTeam-Simulator" in user_agent
        or record.get("scenario_id")
        or record.get("scenario")
    ):
        return DataProvenance.SYNTHETIC
    if marker == DataProvenance.RUNTIME:
        return DataProvenance.RUNTIME
    return DataProvenance.UNKNOWN


class NormalizedAlert(BaseModel):
    id: str = Field(description="Unique alert identifier")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    engine: EngineType = Field(default=EngineType.SURICATA)
    event_type: EventType = Field(default=EventType.ALERT)
    data_provenance: DataProvenance = Field(default=DataProvenance.UNKNOWN)
    source_path: str | None = Field(default=None, description="Input artifact path, not runtime attestation")
    
    # Signature & Rule Details
    signature: str = Field(description="Alert message/signature name")
    sid: int = Field(description="Signature ID")
    rev: int = Field(default=1, description="Signature revision")
    gid: int = Field(default=1, description="Generator ID")
    category: str = Field(default="Generic Security Event", description="Classification / Category")
    severity: Severity = Field(default=Severity.MEDIUM)
    
    # 5-Tuple Network Coordinates
    src_ip: str
    src_port: int | None = None
    dst_ip: str
    dst_port: int | None = None
    protocol: str = "TCP"
    
    # Enriched Telemetry
    community_id: str | None = None
    mitre_technique: str | None = None
    payload_printable: str | None = None
    http_hostname: str | None = None
    http_uri: str | None = None
    http_user_agent: str | None = None
    dns_query: str | None = None
    tls_sni: str | None = None
    
    # Raw Event
    raw_data: dict[str, Any] = Field(default_factory=dict)
    # Internal forensic input; normal API/AI serialization must not expand exposure.
    raw_evidence: RawEventEvidence | None = Field(default=None, exclude=True, repr=False)
