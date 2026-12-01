#!/usr/bin/env python3
"""Read-only status for the disabled legacy automatic E2E entrypoint.

This command performs no scenario, traffic, approval, firewall or service action.
Without --registry it reports seven BLOCKED scenarios and exits 2. An explicitly
selected registry may be reviewed for declarations and artifact hashes only;
that review never establishes a new runtime execution or E2E acceptance.
stdout is one JSON document. --help is ordinary CLI help, not a JSON report.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = (
    ("E2E-01", "Reconnaissance and network-volume evidence"),
    ("E2E-02", "Web application evidence"),
    ("E2E-03", "Authentication evidence"),
    ("E2E-04", "Indirect prompt injection isolation evidence"),
    ("E2E-05", "RAG integrity and recovery evidence"),
    ("E2E-06", "Benign diagnostic and false-positive evidence"),
    ("E2E-07", "AI stop control and Core SOC continuity evidence"),
)
REASON = "LEGACY_AUTOMATION_IS_NOT_A_RUNTIME_VALIDATOR"
OFFLINE_SCOPE = "OFFLINE_DECLARATION_AND_HASH_REVIEW_ONLY"
MAX_REGISTRY_BYTES = 1024 * 1024


def _network_path(value: str) -> bool:
    return value.startswith(("//", "\\")) or "://" in value


class _RegistrySnapshot:
    """Minimal read-only view of the exact bounded UTF-8 registry read once."""

    def __init__(self, text: str):
        self._text = text

    def is_file(self) -> bool:
        return True

    def read_text(self, encoding: str = "utf-8") -> str:
        if encoding != "utf-8":
            raise ValueError("UTF8_REGISTRY_REQUIRED")
        return self._text


def _review_registry(registry_path: Path, repo_root: Path) -> dict[str, Any]:
    """Use the existing offline evaluator; return no submitted free-form text."""
    base = {"scope": OFFLINE_SCOPE, "runtime_execution_performed": False}
    if _network_path(str(registry_path)):
        return {**base, "status": "FAIL", "reason": "LOCAL_REGISTRY_REQUIRED", "gates": {}}
    try:
        with registry_path.open("rb") as stream:
            raw = stream.read(MAX_REGISTRY_BYTES + 1)
        if len(raw) > MAX_REGISTRY_BYTES:
            return {**base, "status": "BLOCKED", "reason": "REGISTRY_READ_LIMIT", "gates": {}}
        registry_text = raw.decode("utf-8")
        submitted = json.loads(registry_text)
    except FileNotFoundError:
        return {**base, "status": "BLOCKED", "reason": "REGISTRY_NOT_AVAILABLE", "gates": {}}
    except (OSError, UnicodeError, ValueError):
        return {**base, "status": "FAIL", "reason": "REGISTRY_UNREADABLE_OR_INVALID", "gates": {}}
    # Reject explicit network artifact paths before the evaluator resolves them.
    if isinstance(submitted, dict) and isinstance(submitted.get("gates"), dict):
        for entry in submitted["gates"].values():
            if not isinstance(entry, dict) or not isinstance(entry.get("artifacts"), list):
                continue
            for artifact in entry["artifacts"]:
                if (isinstance(artifact, dict) and isinstance(artifact.get("path"), str)
                        and _network_path(artifact["path"])):
                    return {**base, "status": "FAIL", "reason": "LOCAL_ARTIFACTS_REQUIRED", "gates": {}}
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    try:
        from scripts.verify_master_release_gate import evaluate_quality_gates
        reviewed = evaluate_quality_gates(_RegistrySnapshot(registry_text), repo_root=repo_root)
        status = reviewed["status"]
        if status not in {"PASS", "FAIL", "BLOCKED"}:
            raise ValueError("UNSUPPORTED_REVIEW_STATUS")
        gates = {
            name: {"status": entry["status"]}
            for name, entry in reviewed["gates"].items()
            if isinstance(name, str) and name.startswith("GATE-") and
            isinstance(entry, dict) and entry.get("status") in {"PASS", "FAIL", "BLOCKED"}
        }
    except (ImportError, OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        return {**base, "status": "BLOCKED", "reason": "OFFLINE_REVIEW_UNAVAILABLE", "gates": {}}
    return {**base, "status": status, "reason": "DECLARATION_AND_HASH_REVIEW_IS_NOT_RUNTIME_ACCEPTANCE", "gates": gates}


def review_e2e_readiness(
    registry_path: Path | None = None, *, repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Report unavailable runtime validation without modifying any artifact."""
    offline = _review_registry(registry_path, repo_root) if registry_path is not None else None
    return {
        "status": "FAIL" if offline and offline["status"] == "FAIL" else "BLOCKED",
        "scope": "LEGACY_ENTRYPOINT_STATUS_ONLY",
        "reason": REASON,
        "runtime_status": "NOT VERIFIED",
        "runtime_execution_count": 0,
        "scenarios_executed": 0,
        "results": [
            {"id": scenario_id, "name": name, "status": "BLOCKED", "reason": REASON}
            for scenario_id, name in SCENARIOS
        ],
        "offline_review": offline,
        "guidance": "Use independently collected evidence and the repository evidence contract; this legacy command does not execute the SOC pipeline.",
        "contract": "docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path,
                        help="Explicit local registry for read-only offline declaration/hash review; runtime stays BLOCKED")
    args = parser.parse_args(argv)
    result = review_e2e_readiness(args.registry)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 1 if result["status"] == "FAIL" else 2


if __name__ == "__main__":
    raise SystemExit(main())
