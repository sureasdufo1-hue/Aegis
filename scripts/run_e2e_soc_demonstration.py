#!/usr/bin/env python3
"""Offline synthetic SOC workflow demonstration; never evidence of live E2E detection.

Only the explicit output directory is written. No IDS, simulator, CTI network
lookup, shared EVE log, Docker command, or firewall is invoked.
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals.repository import ApprovalRepository
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import ActionType, ApprovalStatus, ProposedAction
from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity


def run_e2e_demonstration(output_dir: Path | None = None) -> dict:
    output_dir = output_dir or REPO_ROOT / "logs/synthetic/e2e-demo"
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    stages = {}

    def stage(name: str, status: str, scope: str, **detail: object) -> None:
        stages[name] = {"status": status, "scope": scope, "provenance": "synthetic", **detail}

    stage("1_network_telemetry", "BLOCKED", "runtime", reason="Hyper-V mirroring and tcpdump packet visibility NOT VERIFIED")
    alerts = [
        NormalizedAlert(
            id=f"SYNTHETIC-DEMO-{index}", timestamp=now + timedelta(seconds=index),
            engine=EngineType.SURICATA, sid=sid, signature=signature, severity=severity,
            src_ip="10.77.20.20", dst_ip="10.77.30.20", dst_port=port,
            data_provenance=DataProvenance.SYNTHETIC, source_path="in-memory synthetic demo",
            raw_data={"synthetic": True, "provenance": "synthetic", "scenario": "offline-demo"},
        )
        for index, (sid, signature, severity, port) in enumerate((
            (9000001, "SOC-SCAN: synthetic NULL scan", Severity.MEDIUM, 80),
            (9010001, "SOC-ATTACK: synthetic SQL Injection", Severity.HIGH, 80),
            (9030010, "SOC-MALWARE: synthetic Reverse Shell marker", Severity.CRITICAL, 4444),
        ))
    ]
    stage("2_attack_simulation", "PASS", "simulation", synthetic_events_generated=len(alerts), network_packets_sent=0)
    stage("3_dual_ids_detection", "BLOCKED", "runtime", cross_match=None, reason="No Suricata/Snort engines executed; alerts are constructed test inputs")

    engine = CorrelationEngine(window_minutes=15)
    incident = None
    for alert in alerts:
        incident = engine.process_alert(alert) or incident
    correlated = incident is not None and len(incident.attack_stages) >= 2
    stage("4_correlation_escalation", "PASS" if correlated else "FAIL", "simulation",
          window_minutes=15, escalated_incident_id=incident.incident_id if incident else None,
          attack_stages=incident.attack_stages if incident else [])
    stage("5_cti_enrichment", "BLOCKED", "runtime", reason="External CTI not queried by offline demonstration")

    incident_data = incident.model_dump(mode="json") if incident else {}
    content = "# SYNTHETIC SOC workflow demonstration\n\nNot a live incident or runtime gate result.\n\n"
    content += "```json\n" + json.dumps(incident_data, indent=2, ensure_ascii=False) + "\n```\n"
    md_path, html_path = output_dir / "synthetic_incident.md", output_dir / "synthetic_incident.html"
    md_path.write_text(content, encoding="utf-8")
    html_path.write_text("<!doctype html><html lang='en'><meta charset='utf-8'><title>Synthetic SOC demonstration</title><pre>" + html.escape(content) + "</pre></html>", encoding="utf-8")
    stage("6_incident_report", "PASS", "simulation", markdown_file=str(md_path), html_file=str(html_path))

    repo = ApprovalRepository(storage_path=output_dir / "synthetic_approvals.json")
    proposal = ProposedAction(
        proposal_id=f"SYNTHETIC-{now.timestamp()}", incident_id=incident.incident_id if incident else "SYNTHETIC-NONE",
        action_type=ActionType.BLOCK_IP, target="10.77.20.20",
        rule_syntax_preview="nft add rule inet filter forward ip saddr 10.77.20.20 drop",
        rationale="Offline synthetic approval workflow; no firewall change",
    )
    record = repo.create_approval_request(proposal.incident_id, proposal, PolicyValidator.validate_proposal(proposal))
    approved, reviewed = repo.review_approval(record.approval_id, ApprovalStatus.APPROVED, reviewer="synthetic-demo")
    executed, output = ActionExecutor().execute_approved_action(reviewed) if approved and not isinstance(reviewed, str) else (False, str(reviewed))
    stage("7_soar_hitl_action", "PASS" if executed else "FAIL", "simulation",
          execution_mode="DRY_RUN", firewall_changed=False, execution_output=output)
    stage("8_sensor_feedback_loop", "BLOCKED", "runtime", feedback_loop_verified=False,
          reason="No sensor counters or mirrored packets observed")
    simulation_ok = all(s["status"] == "PASS" for s in stages.values() if s["scope"] == "simulation")
    report = {
        "title": "SYNTHETIC SOC Workflow Demonstration", "timestamp": now.isoformat(),
        "provenance": "synthetic", "scope": "simulation", "stages": stages,
        "simulation_status": "PASS" if simulation_ok else "FAIL",
        "overall_status": "BLOCKED" if simulation_ok else "FAIL",
        "gates": {"GATE-E2E-01": "BLOCKED"},
        "runtime_reason": "Synthetic application checks do not establish packet visibility, IDS detection, or Wazuh Agent-to-Dashboard traceability",
    }
    (output_dir / "e2e_soc_demonstration_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    report = run_e2e_demonstration(args.output_dir)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    raise SystemExit({"PASS": 0, "FAIL": 1, "BLOCKED": 2}[report["overall_status"]])


if __name__ == "__main__":
    main()
