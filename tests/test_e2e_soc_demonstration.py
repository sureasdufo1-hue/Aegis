"""Synthetic workflow success must never establish a live SOC release gate."""
from pathlib import Path

from scripts.run_e2e_soc_demonstration import run_e2e_demonstration
from scripts.verify_master_release_gate import check_e2e_demonstration_artifact


def test_demonstration_runs_offline_and_keeps_runtime_blocked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # An accidental use of the old shared log paths would now fail this test.
    runtime = tmp_path / "logs/suricata/eve.json"
    runtime.parent.mkdir(parents=True)
    runtime.write_text("runtime sentinel\n", encoding="utf-8")
    snort = tmp_path / "logs/snort/alert_json.txt"
    snort.parent.mkdir(parents=True)
    snort.write_text("snort sentinel\n", encoding="utf-8")
    import socket
    import subprocess
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network forbidden")))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("subprocess forbidden")))
    report = run_e2e_demonstration(output_dir=tmp_path / "synthetic")
    assert report["provenance"] == "synthetic"
    assert report["simulation_status"] == "PASS"
    assert report["overall_status"] == "BLOCKED"
    assert report["gates"]["GATE-E2E-01"] == "BLOCKED"
    stages = report["stages"]
    assert len(stages) == 8
    assert stages["3_dual_ids_detection"]["cross_match"] is None
    assert stages["4_correlation_escalation"]["status"] == "PASS"
    assert len(stages["4_correlation_escalation"]["attack_stages"]) == 3
    assert Path(stages["6_incident_report"]["markdown_file"]).is_file()
    assert stages["7_soar_hitl_action"]["execution_mode"] == "DRY_RUN"
    assert stages["7_soar_hitl_action"]["firewall_changed"] is False
    assert stages["8_sensor_feedback_loop"]["feedback_loop_verified"] is False
    assert runtime.read_text(encoding="utf-8") == "runtime sentinel\n"
    assert snort.read_text(encoding="utf-8") == "snort sentinel\n"
    assert {s["status"] for s in stages.values()} <= {"PASS", "FAIL", "BLOCKED"}


def test_no_registry_never_auto_runs_a_demonstration(tmp_path, monkeypatch):
    monkeypatch.setattr("scripts.run_e2e_soc_demonstration.run_e2e_demonstration", lambda **kwargs: (_ for _ in ()).throw(AssertionError("must not run")))
    passed, detail = check_e2e_demonstration_artifact(tmp_path / "absent.json")
    assert passed is False
    assert "NOT VERIFIED" in detail
