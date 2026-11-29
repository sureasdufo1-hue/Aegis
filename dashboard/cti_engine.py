"""Truthful lookup metadata with separately enabled synthetic references.

No external provider or verified reputation feed is configured by this module.
Historical fixture payloads are preserved below and excluded by default.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from analyzer.detection.threat_intel import ThreatIntelEngine


class CTIReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    data_provenance: Literal["NOT_VERIFIED", "SYNTHETIC"] = "NOT_VERIFIED"
    runtime_verified: Literal[False] = False
    source: str = "NO_VERIFIED_FEED_CONFIGURED"
    source_observed_at: None = None
    expires_at: None = None
    external_provider_queried: Literal[False] = False
    indicator: str
    indicator_type: str
    reputation_score: int | None = Field(default=None, ge=0, le=100)
    verdict: Literal["UNKNOWN", "SYNTHETIC_MATCH"] = "UNKNOWN"
    abuseipdb_score: int | None = Field(default=None, ge=0, le=100)
    total_reports: int | None = Field(default=None, ge=0)
    last_reported_at: None = None
    threat_categories: list[str] | None = None
    virustotal: dict[str, Any] | None = None
    geo: dict[str, str] = Field(default_factory=lambda: {"country": "UNKNOWN", "code": "UNKNOWN"})
    asn: str | None = None
    isp: str | None = None
    mitre_techniques: list[str] | None = None
    recommended_action: str = "No action is authorized by this lookup. Obtain verified, time-scoped evidence before a verdict."
    cached_at: str
    is_private_ip: bool
    lookup_scope: Literal["VERIFIED_FEEDS_ONLY", "SYNTHETIC_FIXTURE_ONLY"]
    synthetic_sample: dict[str, Any] | None = None


# Historical synthetic fixtures only. Vendor labels/counts and suggested actions
# below are not queried providers, real observations or authorized actions.
CTI_DATABASE: dict[str, dict[str, Any]] = {
    "10.77.20.20": {
        "reputation_score": 95,
        "verdict": "MALICIOUS",
        "abuseipdb_score": 95,
        "total_reports": 184,
        "threat_categories": ["Port Scan", "SSH Brute Force", "SQL Injection", "Log4j RCE", "DoS Flood"],
        "virustotal": {
            "positives": 48,
            "total": 72,
            "detections": ["CrowdStrike: Malicious", "Microsoft: Exploit.Generic", "Fortinet: RedTeam.Probe"],
        },
        "asn": "AS0 (Isolated Hyper-V Private Network)",
        "isp": "Aegis Red Team Traffic Simulator (ZONE-ATTACK)",
        "mitre_techniques": ["T1046", "T1190", "T1110.001", "T1498.001"],
        "recommended_action": "Perimeter Drop via nftables on soc-gateway (ZONE-ATTACK to ZONE-VICTIM)",
    },
    "10.77.30.20": {
        "reputation_score": 0,
        "verdict": "INTERNAL_SAFE",
        "abuseipdb_score": 0,
        "total_reports": 0,
        "threat_categories": ["Authorized Target Host"],
        "virustotal": {"positives": 0, "total": 72, "detections": []},
        "asn": "AS0 (Internal DMZ)",
        "isp": "Aegis Protected Target Asset (ZONE-VICTIM)",
        "mitre_techniques": [],
        "recommended_action": "Protect asset; Whitelist in SOAR containment policies",
    },
    "198.51.100.44": {
        "reputation_score": 100,
        "verdict": "MALICIOUS",
        "abuseipdb_score": 100,
        "total_reports": 1420,
        "threat_categories": ["Cobalt Strike C2", "Interactive Reverse Shell", "Data Exfiltration"],
        "virustotal": {
            "positives": 64,
            "total": 72,
            "detections": ["Kaspersky: Trojan.C2.CobaltStrike", "Mandiant: UNC2452", "SentinelOne: Malicious.C2"],
        },
        "asn": "AS64496 (TEST-NET-2 Threat Simulation)",
        "isp": "External Malicious C2 Infrastructure",
        "mitre_techniques": ["T1071.001", "T1059.004", "T1571"],
        "recommended_action": "Immediate Outbound Firewall Block & Host Isolation with 24h TTL",
    },
    "185.220.101.5": {
        "reputation_score": 88,
        "verdict": "SUSPICIOUS",
        "abuseipdb_score": 88,
        "total_reports": 842,
        "threat_categories": ["Tor Exit Node", "Anonymizer", "Brute Force Ingress"],
        "virustotal": {
            "positives": 32,
            "total": 72,
            "detections": ["AbuseIPDB: High Risk Tor Exit", "Spamhaus: DROP List"],
        },
        "asn": "AS200651 (Zwiebelfreunde e.V.)",
        "isp": "Tor Anonymization Network",
        "mitre_techniques": ["T1090.003", "T1595"],
        "recommended_action": "Enforce Multi-Factor Authentication or Rate-Limit Inbound Traffic",
    },
    "203.0.113.88": {
        "reputation_score": 92,
        "verdict": "MALICIOUS",
        "abuseipdb_score": 92,
        "total_reports": 630,
        "threat_categories": ["Mirai Botnet Scanner", "IoT Exploitation", "Telnet Brute Force"],
        "virustotal": {
            "positives": 42,
            "total": 72,
            "detections": ["TrendMicro: Botnet.Mirai", "Avast: IoT.Scanner"],
        },
        "asn": "AS64497 (TEST-NET-3)",
        "isp": "Mirai Ingress Node",
        "mitre_techniques": ["T1110", "T1046"],
        "recommended_action": "Apply SOAR IP Quarantine with 120min TTL",
    },
    "45.33.32.156": {
        "reputation_score": 75,
        "verdict": "SUSPICIOUS",
        "abuseipdb_score": 75,
        "total_reports": 310,
        "threat_categories": ["Automated Masscan", "Reconnaissance"],
        "virustotal": {
            "positives": 18,
            "total": 72,
            "detections": ["Shadowserver: Scanner", "AlienVault: Scanning Activity"],
        },
        "asn": "AS63949 (Akamai Technologies)",
        "isp": "Cloud / Hosting Provider",
        "mitre_techniques": ["T1595.001"],
        "recommended_action": "Log and observe; Block if request frequency exceeds 50 req/min",
    },
    "evil-c2.lab": {
        "reputation_score": 100,
        "verdict": "MALICIOUS",
        "abuseipdb_score": 100,
        "total_reports": 95,
        "threat_categories": ["DNS Exfiltration Tunnel", "Cobalt Strike SNI"],
        "virustotal": {
            "positives": 58,
            "total": 72,
            "detections": ["Sophos: Malicious.DNS.Tunnel", "PaloAlto: C2.Domain"],
        },
        "asn": "AS0 (Internal Simulated DNS)",
        "isp": "Simulated APT Exfiltration Domain",
        "mitre_techniques": ["T1071.004", "T1048.003", "T1573.002"],
        "recommended_action": "DNS Sinkholing & Immediate Host Memory Dump",
    },
}


class CTIEngine:
    """An explicit local fixture mode cannot populate ordinary lookup results."""

    _PRIVATE_NETWORKS = tuple(ip_network(value) for value in
                              ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))

    def __init__(self, *, include_synthetic: bool = False) -> None:
        if type(include_synthetic) is not bool:
            raise ValueError("EXPLICIT_SYNTHETIC_CTI_MODE_REQUIRED")
        self._include_synthetic = include_synthetic
        self.cache: dict[tuple[str, str], CTIReport] = {}

    @property
    def include_synthetic(self) -> bool:
        return self._include_synthetic

    def lookup(self, indicator: str) -> CTIReport:
        if type(indicator) is not str or not 0 < len(indicator.strip()) <= 253:
            raise ValueError("CTI_INDICATOR_REQUIRED")
        clean_ind = indicator.strip()
        try:
            address = ip_address(clean_ind)
        except ValueError:
            address = None
            clean_ind = clean_ind.casefold()
        is_private = address is not None and (address.is_loopback or any(
            address.version == network.version and address in network for network in self._PRIVATE_NETWORKS))
        scope = "SYNTHETIC_FIXTURE_ONLY" if self._include_synthetic else "VERIFIED_FEEDS_ONLY"
        key = (scope, clean_ind)
        if key in self.cache:
            return self.cache[key].model_copy(deep=True)

        report = CTIReport(indicator=clean_ind, indicator_type="IP" if address is not None else "DOMAIN",
                           cached_at=datetime.now(UTC).isoformat(), is_private_ip=is_private,
                           lookup_scope=scope)
        if self._include_synthetic:
            sample = deepcopy(CTI_DATABASE.get(clean_ind))
            if sample is None:
                match = (ThreatIntelEngine.check_ip(clean_ind, include_synthetic=True) if address is not None else
                         ThreatIntelEngine.check_domain(clean_ind, include_synthetic=True))
                if match is not None:
                    sample = {"threat_group": match.threat_group, "confidence": match.sample_confidence,
                              "description": match.description}
            if sample is not None:
                report = report.model_copy(update={"data_provenance": "SYNTHETIC", "verdict": "SYNTHETIC_MATCH",
                    "source": "BUNDLED_CTI_DEMO_FIXTURES", "synthetic_sample": sample,
                    "recommended_action": "Synthetic reference only. Do not act on the sample labels or suggested actions."})
        if len(self.cache) >= 256:
            self.cache.pop(next(iter(self.cache)))
        self.cache[key] = report.model_copy(deep=True)
        return report.model_copy(deep=True)

    def batch_lookup(self, indicators: list[str]) -> list[CTIReport]:
        return [self.lookup(ind) for ind in indicators]


cti_engine = CTIEngine()
