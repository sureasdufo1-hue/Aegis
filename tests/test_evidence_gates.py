"""Regression tests for false-positive runtime gate acceptance paths."""
import copy
import hashlib
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from scripts.verify_full_stack_health import check_health_response, run_static_preflight
from scripts.verify_master_release_gate import APPROVED_PROFILE, GATE_IDS, evaluate_quality_gates
from scripts.verify_phase31_e2e import run_phase31_verification

REVIEW_TIME = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


@pytest.fixture
def registry(tmp_path):
    """Temporary schema fixtures only; never a collected Lab runtime registry."""
    artifact = tmp_path / "capture-output.txt"
    artifact.write_text("operator-captured command output fixture\n", encoding="utf-8")
    entry = {
        "status": "PASS", "scope": "runtime", "provenance": "runtime",
        "observed_at": "2026-11-23T10:00:00+00:00", "test_id": "TC-OPERATOR-RECORDED",
        "command": "operator supplied verification command", "expected": "recorded expected result",
        "actual": "recorded actual result",
        "artifacts": [{"kind": "command_output", "path": artifact.name, "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}],
    }
    # Use literal contract values so an incorrect production constant cannot
    # silently make both fixture and validator agree on an obsolete platform.
    profile = {
        "hypervisor": "VMware Workstation Pro", "platform_decision": "ADR-013",
        "sensor_mode": "passive", "monitor_has_l3": False,
        "attacker_ip": "10.77.20.20", "victim_ip": "10.77.30.20",
    }
    data = {"schema_version": 1, "profile": profile, "gates": {g: copy.deepcopy(entry) for g in GATE_IDS}}
    path = tmp_path / "runtime-gates.json"
    return path, data, artifact


def review(registry):
    path, data, _ = registry
    path.write_text(json.dumps(data), encoding="utf-8")
    return evaluate_quality_gates(path, repo_root=path.parent, now=REVIEW_TIME)


def test_complete_runtime_declarations_and_hashes_can_pass_offline_review(registry):
    assert APPROVED_PROFILE == registry[1]["profile"]
    report = review(registry)
    assert report["status"] == "PASS"
    assert all("offline review" in g["reason"] for g in report["gates"].values())


def test_current_platform_profile_alone_never_passes_evidence_gates(registry):
    registry[1]["gates"] = {}
    report = review(registry)
    assert report["status"] == "BLOCKED"
    assert all(g["status"] == "BLOCKED" for g in report["gates"].values())
    assert not any("SOURCE-OF-TRUTH CONFLICT" in reason for reason in report["reasons"])


def test_absent_registry_is_blocked_even_with_gate_names(tmp_path):
    (tmp_path / "AGENTS.md").write_text("\n".join(GATE_IDS), encoding="utf-8")
    assert evaluate_quality_gates(repo_root=tmp_path)["status"] == "BLOCKED"


def test_copied_known_synthetic_pcap_cannot_be_declared_runtime(registry):
    root = registry[0].parent
    capture = root / "copied-capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    digest = hashlib.sha256(capture.read_bytes()).hexdigest()
    manifest = root / "pcaps/metadata/pcap_manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps([{"filename": "original.pcap", "sha256": digest, "data_provenance": "SYNTHETIC"}]), encoding="utf-8")
    registry[1]["gates"]["GATE-NET-01"]["artifacts"] = [{"path": capture.name, "sha256": digest, "kind": "pcap"}]
    assert review(registry)["gates"]["GATE-NET-01"]["status"] == "BLOCKED"


@pytest.mark.parametrize("provenance", ["synthetic", "unknown", "static", None])
def test_synthetic_or_unknown_cannot_satisfy_runtime_gate(registry, provenance):
    registry[1]["gates"]["GATE-NET-01"]["provenance"] = provenance
    report = review(registry)
    assert report["gates"]["GATE-NET-01"]["status"] == "BLOCKED"
    assert report["gates"]["GATE-SURI-01"]["status"] == "BLOCKED"
    assert report["gates"]["GATE-E2E-01"]["status"] == "BLOCKED"


def test_hash_mutation_is_fail_and_blocks_descendants(registry):
    registry[2].write_text("changed after observation", encoding="utf-8")
    report = review(registry)
    assert report["status"] == "FAIL"
    assert "SHA-256 mismatch" in report["gates"]["GATE-HOST-01"]["reason"]


def test_failed_upstream_never_allows_downstream_pass(registry):
    registry[1]["gates"]["GATE-NET-01"]["status"] = "FAIL"
    report = review(registry)
    assert report["status"] == "FAIL"
    assert report["gates"]["GATE-DETECT-01"]["status"] == "BLOCKED"
    assert report["gates"]["GATE-SIEM-01"]["status"] == "BLOCKED"


@pytest.mark.parametrize("timestamp", ["2027-01-01T00:00:00Z", "2026-11-23T10:00:00", "invalid"])
def test_future_naive_or_invalid_timestamp_fails(registry, timestamp):
    registry[1]["gates"]["GATE-HOST-01"]["observed_at"] = timestamp
    assert review(registry)["status"] == "FAIL"


@pytest.mark.parametrize("missing", ["test_id", "command", "expected", "actual", "artifacts"])
def test_execution_record_fields_are_required(registry, missing):
    registry[1]["gates"]["GATE-HOST-01"].pop(missing)
    assert review(registry)["status"] == "BLOCKED"


@pytest.mark.parametrize("hypervisor", [
    "Hyper-V", "HyperV", "VMware", "VMware Workstation", "VMware vSphere",
    "VirtualBox", "KVM", "vmware workstation pro", "VMware Workstation Pro ",
    None, True, [], {},
])
def test_historical_or_unapproved_hypervisor_is_source_conflict(registry, hypervisor):
    registry[1]["profile"]["hypervisor"] = hypervisor
    report = review(registry)
    assert report["status"] == "BLOCKED"
    assert all(g["status"] == "BLOCKED" for g in report["gates"].values())
    assert "SOURCE-OF-TRUTH CONFLICT" in report["reasons"][0]
    assert "ADR-013 VMware Workstation Pro" in report["reasons"][0]


@pytest.mark.parametrize("decision", ["ADR-005", "ADR-014", "", None, 13, [], {}])
def test_current_platform_requires_exact_approved_decision(registry, decision):
    registry[1]["profile"]["platform_decision"] = decision
    report = review(registry)
    assert report["status"] == "BLOCKED"
    assert "SOURCE-OF-TRUTH CONFLICT" in report["reasons"][0]


def test_missing_current_platform_decision_is_source_conflict(registry):
    registry[1]["profile"].pop("platform_decision")
    assert review(registry)["status"] == "BLOCKED"


@pytest.mark.parametrize("field,value", [
    ("sensor_mode", "inline"), ("sensor_mode", "ips"), ("sensor_mode", []),
    ("monitor_has_l3", True), ("monitor_has_l3", 0), ("monitor_has_l3", "false"),
    ("monitor_has_l3", None), ("attacker_ip", "10.77.20.50"),
    ("victim_ip", "10.77.30.100"), ("attacker_ip", 10772020),
    ("victim_ip", ["10.77.30.20"]),
])
def test_current_platform_preserves_passive_no_l3_fixed_ip_and_type_guards(registry, field, value):
    registry[1]["profile"][field] = value
    report = review(registry)
    assert report["status"] == "BLOCKED"
    assert all(g["status"] == "BLOCKED" for g in report["gates"].values())
    assert "SOURCE-OF-TRUTH CONFLICT" in report["reasons"][0]


def test_runtime_declaration_cannot_override_synthetic_json_artifact(registry):
    path = registry[0].parent / "synthetic.json"
    path.write_text(json.dumps({"event": {"data_provenance": "SYNTHETIC"}}), encoding="utf-8")
    registry[1]["gates"]["GATE-HOST-01"]["artifacts"] = [{"kind": "json_event", "path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}]
    assert review(registry)["status"] == "BLOCKED"


def test_packet_visibility_requires_mirror_and_firewall(registry):
    registry[1]["gates"]["GATE-MIRROR-01"]["status"] = "BLOCKED"
    report = review(registry)
    assert report["gates"]["GATE-NET-01"]["status"] == "BLOCKED"
    assert report["gates"]["GATE-SURI-01"]["status"] == "BLOCKED"


@pytest.mark.parametrize("name,content", [("metadata.md", "PASS"), ("empty.txt", "")])
def test_metadata_or_empty_files_cannot_pass_runtime_gate(registry, name, content):
    path = registry[0].parent / name
    path.write_text(content, encoding="utf-8")
    registry[1]["gates"]["GATE-HOST-01"]["artifacts"] = [{"kind": "command_output", "path": name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}]
    assert review(registry)["status"] == "BLOCKED"


def test_artifact_cannot_escape_repository(registry):
    registry[1]["gates"]["GATE-HOST-01"]["artifacts"][0]["path"] = "../outside.txt"
    assert review(registry)["status"] == "FAIL"


@pytest.mark.parametrize("status", [[], {}, "PARTIAL", "Probably PASS"])
def test_malformed_gate_status_fails_without_crashing(registry, status):
    registry[1]["gates"]["GATE-HOST-01"]["status"] = status
    assert review(registry)["status"] == "FAIL"


@pytest.mark.parametrize("kind", [[], {}, "metadata"])
def test_malformed_artifact_kind_fails_without_crashing(registry, kind):
    registry[1]["gates"]["GATE-HOST-01"]["artifacts"][0]["kind"] = kind
    assert review(registry)["status"] == "FAIL"


@pytest.mark.parametrize("status,body,healthy", [(404, {"status": "healthy"}, False), (200, {"status": "healthy"}, True), (200, {"status": "failed"}, False), (500, {}, False)])
def test_health_response_requires_200_and_healthy_body(status, body, healthy):
    assert check_health_response(SimpleNamespace(status_code=status, json=lambda: body)) is healthy


def test_static_preflight_never_claims_runtime_health(tmp_path):
    report = run_static_preflight(tmp_path)
    assert report["scope"] == "static"
    assert report["runtime_status"] == "BLOCKED"
    assert "NOT VERIFIED" in report["runtime_reason"]


def test_phase31_default_does_not_touch_docker_or_live_logs(tmp_path, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no injection allowed")))
    report = run_phase31_verification(tmp_path / "absent.json")
    assert report["status"] == "BLOCKED"
    assert report["gates"]["GATE-PHASE31-01"] == "BLOCKED"
