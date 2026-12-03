"""Unit tests for CTEM Audit Drift detection and Live Security Invariants (P1-P3)."""
from __future__ import annotations

from pathlib import Path

from dashboard.security_audit_reader import (
    compute_audit_drift,
    load_security_audit_snapshot,
    render_audit_html,
    render_audit_markdown,
    run_live_security_invariants,
)


def test_live_security_invariants_all_pass(tmp_path: Path):
    res = run_live_security_invariants(tmp_path)
    assert res["total_count"] == 6
    assert res["passed_count"] == 6
    assert res["all_passed"] is True
    ids = [c["id"] for c in res["checks"]]
    assert ids == ["INV-01", "INV-02", "INV-03", "INV-04", "INV-05", "INV-06"]


def test_compute_audit_drift_detects_commits_since_255ef4a():
    drift = compute_audit_drift("255ef4a")
    assert drift["available"] is True
    assert drift["stale"] is True
    assert drift["commits_since_audit"] > 0
    assert drift["changed_code_files_count"] > 0
    subsystems = {u["subsystem"] for u in drift["unaudited_subsystems"]}
    assert "analyzer/firewall_cli" in subsystems
    assert "analyzer/live_alerter" in subsystems


def test_reports_include_honest_drift_section():
    snap = load_security_audit_snapshot()
    assert snap["available"] is True
    assert "audit_drift" in snap
    md = render_audit_markdown(snap)
    html_doc = render_audit_html(snap)
    if snap["audit_drift"]["stale"]:
        assert "Audit Freshness & Drift" in md
        assert "NEEDS_REAUDIT" in md
        assert "Audit Freshness" in html_doc
        assert "NEEDS_REAUDIT" in html_doc
