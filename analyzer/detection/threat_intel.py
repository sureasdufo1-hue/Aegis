"""Bundled Lab references, excluded from ordinary intelligence lookups.

No verified external feed is configured here. Explicit fixture access does not
turn a sample label or score into a real observation or malicious verdict.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ThreatIntelMatch(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator: str
    indicator_type: str  # IP, DOMAIN, HASH
    threat_group: str
    confidence: float | None = None
    description: str
    data_provenance: Literal["SYNTHETIC", "NOT_VERIFIED"] = "NOT_VERIFIED"
    runtime_verified: Literal[False] = False
    source: str = "NO_VERIFIED_FEED_CONFIGURED"
    source_observed_at: None = None
    expires_at: None = None
    sample_confidence: float | None = Field(default=None, ge=0, le=1)


# Historical names retained for fixture compatibility. These are samples,
# never a verified feed or current reputation assertion about the indicators.
KNOWN_BAD_IPS = {
    "198.51.100.44": ("CobaltStrike_C2", 0.95, "Active Cobalt Strike Command & Control Server"),
    "203.0.113.88": ("Mirai_Botnet", 0.90, "Mirai Botnet Scanner & Brute Force Source"),
    "45.33.32.156": ("Masscan_Automated", 0.85, "Internet-wide Scanner Host"),
    "185.220.101.5": ("Tor_Exit_Node", 0.80, "Tor Anonymization Network Exit Node"),
}

KNOWN_BAD_DOMAINS = {
    "evil-c2.lab": ("APT_Exfil", 0.98, "Simulated DNS Data Exfiltration Tunnel Domain"),
    "miner.cryptopool.xyz": ("CoinMiner", 0.90, "Cryptocurrency Mining Pool Connection"),
}


class ThreatIntelEngine:
    @staticmethod
    def check_ip(ip: str, *, include_synthetic: bool = False) -> ThreatIntelMatch | None:
        if type(include_synthetic) is not bool:
            raise ValueError("EXPLICIT_SYNTHETIC_IOC_MODE_REQUIRED")
        if include_synthetic is True and type(ip) is str and ip in KNOWN_BAD_IPS:
            group, conf, desc = KNOWN_BAD_IPS[ip]
            return ThreatIntelMatch(
                indicator=ip,
                indicator_type="IP",
                threat_group=group,
                description=desc,
                data_provenance="SYNTHETIC",
                source="BUNDLED_LAB_IOC_SAMPLES",
                sample_confidence=conf,
            )
        return None

    @staticmethod
    def check_domain(domain: str, *, include_synthetic: bool = False) -> ThreatIntelMatch | None:
        if type(include_synthetic) is not bool:
            raise ValueError("EXPLICIT_SYNTHETIC_IOC_MODE_REQUIRED")
        if type(domain) is str:
            domain = domain.strip().casefold()
        if include_synthetic is True and type(domain) is str and domain in KNOWN_BAD_DOMAINS:
            group, conf, desc = KNOWN_BAD_DOMAINS[domain]
            return ThreatIntelMatch(
                indicator=domain,
                indicator_type="DOMAIN",
                threat_group=group,
                description=desc,
                data_provenance="SYNTHETIC",
                source="BUNDLED_LAB_IOC_SAMPLES",
                sample_confidence=conf,
            )
        return None
