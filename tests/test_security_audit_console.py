"""Tests for read-only security-audit integration in Security Intelligence & Reports."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from dashboard.app import app
from dashboard.security_audit_reader import (
    load_security_audit_snapshot,
    render_audit_html,
    render_audit_markdown,
)


def _write_run(root: Path, run_id: str, source_ref: str, findings: list[dict], ledger: list[dict]) -> None:
    d = root / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "run-metadata.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "source_ref": source_ref,
                "profile": "standard",
                "run_status": "complete",
                "execution_policy": "sandboxed-source-and-local-only",
                "completed_at": "2026-12-01T21:12:00+09:00",
            }
        ),
        encoding="utf-8",
    )
    (d / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    (d / "coverage-ledger.json").write_text(json.dumps(ledger), encoding="utf-8")


def test_security_audit_reader_computes_run_delta_and_escapes_html(tmp_path: Path):
    ledger_1 = [
        {
            "coverage_id": "u1",
            "subsystem": "dashboard/api",
            "surface": "s1",
            "boundary": "b1",
            "attack_class": "ATTACK-CLASSES.md#Access control",
            "status": "candidate",
            "reviewed_paths": ["dashboard/app.py"],
            "local_checks": [{"agent_id": "h1"}],
        }
    ]
    findings_1 = [
        {
            "verdict": "needs_validation",
            "fingerprint": "fp/test-lead",
            "title": "Test <script>alert(1)</script> Lead",
            "description": "Desc",
            "claimed_root_cause": "Root",
            "trace": [{"kind": "entrypoint", "file": "a.py", "line": 1, "scope": "f", "description": "d"}],
            "evidence": [{"file": "a.py", "line": 1, "description": "e"}],
            "blockers": ["sandbox"],
            "validation_plan": {"local": "pytest"},
        }
    ]
    ledger_2 = [{**ledger_1[0], "status": "covered"}]
    findings_2 = [
        {
            "verdict": "rejected",
            "fingerprint": "fp/test-lead",
            "title": "Test <script>alert(1)</script> Lead",
            "description": "Fixed",
            "claimed_root_cause": "Root",
            "trace": [{"kind": "entrypoint", "file": "a.py", "line": 1, "scope": "f", "description": "d"}],
            "evidence": [{"file": "a.py", "line": 1, "description": "e"}],
            "reason": "Patched",
        }
    ]
    _write_run(tmp_path, "run-1", "aaaaaaa111", findings_1, ledger_1)
    _write_run(tmp_path, "run-2", "bbbbbbb222", findings_2, ledger_2)

    snap = load_security_audit_snapshot(tmp_path)
    assert snap["available"] is True
    assert snap["latest_run"]["run_id"] == "run-2"
    assert snap["delta"]["resolved_count"] == 1
    assert snap["delta"]["resolved_items"][0]["fingerprint"] == "fp/test-lead"

    md = render_audit_markdown(snap)
    assert "run-1" in md and "run-2" in md
    html_doc = render_audit_html(snap)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc


def test_console_security_audit_endpoints_and_static_assets():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))

    # Static assets registered in ConsoleStaticFiles allowlist
    assert client.get("/static/security-audit-intel.js").status_code == 200
    assert client.get("/static/security-audit-intel.css").status_code == 200

    # Console page includes Security Audit CTEM hub
    home = client.get("/")
    assert home.status_code == 200
    assert "security-audit-hub" in home.text

    # API returns 200 with real run-1 / run-2 data and strict headers
    resp = client.get("/api/console/security-audit")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["available"] is True
    assert payload["latest_run"]["run_id"] == "run-2"
    assert payload["delta"]["resolved_count"] == 3

    # HTML and Markdown report endpoints enforce strict headers
    rep_html = client.get("/api/console/security-audit/report?format=html")
    assert rep_html.status_code == 200
    assert "default-src 'none'" in rep_html.headers.get("content-security-policy", "")
    assert rep_html.headers.get("x-frame-options") == "DENY"

    rep_md = client.get("/api/console/security-audit/report?format=markdown")
    assert rep_md.status_code == 200
    assert "# AEGIS SOC Security Audit Report" in rep_md.text

    # Invalid run_id fails closed
    assert client.get("/api/console/security-audit?run_id=../etc").status_code == 404
