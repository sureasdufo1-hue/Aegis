"""Unavailable legacy live-model E2E entrypoint; import has no effects.

AI investigation is analysis-only and does not create approvals or actions.
An analysis result is not native detection, SIEM, response or E2E acceptance;
those require their separately authorized execution and measured evidence.
This former script deliberately contacts no provider, network or repository.
"""

import json


def run_real_model_e2e() -> int:
    """Report the unavailable capability without starting an investigation."""
    print(json.dumps({
        "result": "BLOCKED",
        "runtime_status": "NOT VERIFIED",
        "scope": "LEGACY_REAL_LLM_E2E_UNAVAILABLE",
        "reason": "ANALYSIS_ONLY_IS_NOT_NATIVE_E2E_ACCEPTANCE",
        "model_calls": 0,
        "network_calls": 0,
        "approval_requests_created": 0,
        "actions_executed": 0,
        "service_changes": 0,
    }, sort_keys=True, separators=(",", ":")))
    return 2


if __name__ == "__main__":
    raise SystemExit(run_real_model_e2e())
