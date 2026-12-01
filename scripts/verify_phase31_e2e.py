#!/usr/bin/env python3
"""Review collected Phase 31 evidence without injecting events into the live pipeline.

The former runner bypassed the Wazuh Agent by appending synthetic events directly
to the Manager. Such a test cannot pass the packet-to-Agent-to-Dashboard gate.
Use the separate synthetic demonstration for offline application tests.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.verify_master_release_gate import evaluate_quality_gates


def run_phase31_verification(registry_path: Path | None = None) -> dict:
    reviewed = evaluate_quality_gates(registry_path)
    gates = {name: reviewed["gates"].get(name, {"status": reviewed["status"]})
             for name in ("GATE-SIEM-01", "GATE-E2E-01")}
    statuses = {record["status"] for record in gates.values()}
    status = "FAIL" if "FAIL" in statuses else "BLOCKED" if "BLOCKED" in statuses else "PASS"
    return {
        "phase": "Phase 31", "status": status, "scope": "offline_evidence_review",
        "gates": {"GATE-PHASE31-01": status}, "reviewed_gates": gates,
        "reason": "Collected declarations and artifact integrity reviewed only; no live packets, Agent forwarding, Indexer query, or Dashboard observation performed by this script",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output", type=Path, help="Optional new review report; historical evidence is never overwritten by default")
    args = parser.parse_args()
    result = run_phase31_verification(args.registry)
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text)
    raise SystemExit({"PASS": 0, "FAIL": 1, "BLOCKED": 2}[result["status"]])


if __name__ == "__main__":
    main()
