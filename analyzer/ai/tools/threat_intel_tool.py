import time
from typing import Any

from analyzer.ai.tools.base import BaseInvestigationTool, ToolResult
from analyzer.detection.threat_intel import ThreatIntelEngine


class ThreatIntelLookupTool(BaseInvestigationTool):
    """
    Read-only lookup metadata; no verified feed is currently configured.

    The trusted caller may construct a synthetic fixture tool. Tool arguments
    cannot enable that mode, and sample matches never become malicious verdicts.
    """

    def __init__(self, *, include_synthetic: bool = False):
        if type(include_synthetic) is not bool:
            raise ValueError("EXPLICIT_SYNTHETIC_TOOL_MODE_REQUIRED")
        self._include_synthetic = include_synthetic

    @property
    def name(self) -> str:
        return "lookup_threat_intel"

    @property
    def description(self) -> str:
        return ("Reads explicitly enabled synthetic Lab IOC references; no verified reputation is provided."
                if self._include_synthetic else
                "Reports UNKNOWN because no external intelligence source is configured; bundled Lab samples are excluded.")

    @property
    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "indicator": {
                    "type": "string",
                    "description": "IP address or domain name to query (e.g. '198.51.100.44' or 'evil-c2.lab')",
                },
            },
            "required": ["indicator"],
            "additionalProperties": False,
        }

    def execute(self, **kwargs) -> ToolResult:
        start_time = time.perf_counter()
        indicator = kwargs.get("indicator")
        if (set(kwargs) != {"indicator"} or type(indicator) is not str or
                not 0 < len(indicator.strip()) <= 253):
            return ToolResult(
                success=False,
                tool_name=self.name,
                data=[],
                error_message="IOC_TOOL_ARGUMENTS_REJECTED",
                latency_ms=(time.perf_counter() - start_time) * 1000,
            )

        indicator = indicator.strip()
        match = (ThreatIntelEngine.check_ip(indicator, include_synthetic=self._include_synthetic) or
                 ThreatIntelEngine.check_domain(indicator, include_synthetic=self._include_synthetic))
        if match:
            return ToolResult(
                success=True,
                tool_name=self.name,
                data=[{
                    "indicator": match.indicator,
                    "type": match.indicator_type,
                    "verdict": "SYNTHETIC_IOC_MATCH",
                    "confidence": None,
                    "data_provenance": match.data_provenance,
                    "runtime_verified": False,
                    "source": match.source,
                    "source_observed_at": None,
                    "expires_at": None,
                    "external_provider_queried": False,
                    "synthetic_sample": {"threat_group": match.threat_group,
                                         "confidence": match.sample_confidence,
                                         "description": match.description},
                }],
                records_returned=1,
                latency_ms=(time.perf_counter() - start_time) * 1000,
            )

        # No provider observation exists. A miss is neither benign nor low risk.
        return ToolResult(
            success=True,
            tool_name=self.name,
            data=[{
                "indicator": indicator,
                "verdict": "UNKNOWN",
                "confidence": None,
                "data_provenance": "NOT_VERIFIED",
                "runtime_verified": False,
                "source": "NO_VERIFIED_FEED_CONFIGURED",
                "source_observed_at": None,
                "expires_at": None,
                "external_provider_queried": False,
                "lookup_scope": "SYNTHETIC_FIXTURE_ONLY" if self._include_synthetic else "VERIFIED_FEEDS_ONLY",
                "note": "Absence of threat intel hit does NOT prove benign behavior.",
            }],
            records_returned=0,
            latency_ms=(time.perf_counter() - start_time) * 1000,
        )
