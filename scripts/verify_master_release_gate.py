#!/usr/bin/env python3
"""Review collected gate declarations and artifact integrity without manufacturing evidence.

A PASS means the submitted runtime declarations meet the contract and their
referenced bytes match. This offline review does not observe or certify live SOC
behavior. Missing evidence never triggers a simulation, traffic, or deployment.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dashboard.pcap_carver import PcapCarverEngine, PcapIntegrityError, PcapUnsupportedError

GATE_IDS = (
    "GATE-HOST-01", "GATE-NET-01", "GATE-FW-01", "GATE-MIRROR-01",
    "GATE-SURI-01", "GATE-DETECT-01", "GATE-PCAP-01", "GATE-SNORT-01",
    "GATE-WAZUH-01", "GATE-SIEM-01", "GATE-ANALYSIS-01", "GATE-TUNE-01",
    "GATE-E2E-01", "GATE-PORTFOLIO-01",
)
# Current profile only: ADR-013 supersedes the historical Hyper-V platform.
# The passive sensor, fixed addresses, evidence and dependency gates remain.
APPROVED_PROFILE = {
    "hypervisor": "VMware Workstation Pro", "platform_decision": "ADR-013",
    "sensor_mode": "passive", "monitor_has_l3": False,
    "attacker_ip": "10.77.20.20", "victim_ip": "10.77.30.20",
}
DEPENDENCIES = {
    "GATE-FW-01": ("GATE-HOST-01",),
    "GATE-MIRROR-01": ("GATE-FW-01",),
    "GATE-NET-01": ("GATE-HOST-01", "GATE-FW-01", "GATE-MIRROR-01"),
    "GATE-SURI-01": ("GATE-NET-01", "GATE-MIRROR-01"),
    "GATE-DETECT-01": ("GATE-SURI-01",),
    "GATE-PCAP-01": ("GATE-DETECT-01",),
    "GATE-SNORT-01": ("GATE-PCAP-01",),
    "GATE-WAZUH-01": ("GATE-SNORT-01",),
    "GATE-SIEM-01": ("GATE-DETECT-01", "GATE-WAZUH-01"),
    "GATE-ANALYSIS-01": ("GATE-SIEM-01", "GATE-PCAP-01"),
    "GATE-TUNE-01": ("GATE-ANALYSIS-01",),
    "GATE-E2E-01": ("GATE-SIEM-01", "GATE-SNORT-01", "GATE-TUNE-01"),
    "GATE-PORTFOLIO-01": ("GATE-E2E-01",),
}
ARTIFACT_KINDS = {"command_output", "json_event", "pcap", "screenshot", "test_output", "dashboard_result"}


def _result(status: str, reason: str) -> dict[str, str]:
    return {"status": status, "reason": reason}


def _overall(results: list[dict[str, Any]]) -> str:
    statuses = {r["status"] for r in results}
    return "FAIL" if "FAIL" in statuses else "BLOCKED" if "BLOCKED" in statuses else "PASS"


def _synthetic_payload(value: Any) -> bool:
    """A runtime declaration cannot override an artifact's synthetic origin tag."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"synthetic", "simulation"} and item is True:
                return True
            if key in {"provenance", "data_provenance", "data_origin"} and isinstance(item, str) and item.lower() in {"synthetic", "simulation", "mock", "demo"}:
                return True
            if _synthetic_payload(item):
                return True
    elif isinstance(value, list):
        return any(_synthetic_payload(item) for item in value)
    return False


def _validate_pcap_structure(content: bytes, name: str) -> dict[str, str]:
    """Validate every record; a correct digest or magic alone proves no packets."""
    if content[:4] == b"\x0a\x0d\x0d\x0a":
        return _result("BLOCKED", f"PCAPNG structure validation is not supported: {name}")
    try:
        _, records = PcapCarverEngine._read_records(content)
    except PcapUnsupportedError as exc:
        return _result("BLOCKED", f"Unsupported PCAP structure: {name}: {exc}")
    except PcapIntegrityError as exc:
        return _result("FAIL", f"Invalid PCAP structure: {name}: {exc}")
    if not any(packet for _, packet, _ in records):
        return _result("BLOCKED", f"No captured packet bytes supplied: {name}")
    return _result("PASS", f"PCAP bytes and all {len(records)} record structures verified: {name}")


def _validate_artifact(artifact: Any, root: Path) -> dict[str, str]:
    if not isinstance(artifact, dict) or not isinstance(artifact.get("kind"), str) or artifact["kind"] not in ARTIFACT_KINDS:
        return _result("FAIL", "Artifact must declare a supported runtime kind")
    name, declared_hash = artifact.get("path"), artifact.get("sha256")
    if not isinstance(name, str) or not name or "\0" in name or not isinstance(declared_hash, str):
        return _result("FAIL", "Artifact path and SHA-256 are required")
    try:
        candidate = Path(name)
        path = (root / candidate).resolve()
    except (OSError, ValueError, RuntimeError):
        return _result("FAIL", "Invalid artifact path")
    if candidate.is_absolute() or not path.is_relative_to(root.resolve()):
        return _result("FAIL", "Artifact path must stay inside the repository")
    if not path.is_file():
        return _result("BLOCKED", f"Missing artifact: {name}")
    if "synthetic" in {part.lower() for part in candidate.parts}:
        return _result("BLOCKED", f"Synthetic artifact cannot satisfy a runtime gate: {name}")
    if path.suffix.lower() in {".md", ".doc", ".docx", ".rst"}:
        return _result("BLOCKED", f"Documentation is not runtime evidence: {name}")
    try:
        if artifact["kind"] == "pcap":
            limit = PcapCarverEngine.MAX_CAPTURE_BYTES
            if path.stat().st_size > limit:
                return _result("BLOCKED", f"PCAP exceeds bounded structure review size ({limit} bytes): {name}")
            # Bound the read itself: a capture may grow after the metadata query.
            with path.open("rb") as stream:
                content = stream.read(limit + 1)
            if len(content) > limit:
                return _result("BLOCKED", f"PCAP exceeds bounded structure review size ({limit} bytes): {name}")
        else:
            content = path.read_bytes()
    except OSError:
        return _result("BLOCKED", f"Artifact unreadable: {name}")
    if not content:
        return _result("BLOCKED", f"Empty artifact: {name}")
    if hashlib.sha256(content).hexdigest() != declared_hash.lower():
        return _result("FAIL", f"SHA-256 mismatch: {name}")
    if artifact["kind"] == "pcap":
        manifest_path = root / "pcaps/metadata/pcap_manifest.json"
        if manifest_path.is_file():
            try:
                entries = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return _result("BLOCKED", "Cannot verify capture origin against PCAP manifest")
            if not isinstance(entries, list):
                return _result("BLOCKED", "Invalid PCAP provenance manifest")
            if any(isinstance(entry, dict)
                   and isinstance(entry.get("sha256"), str)
                   and entry["sha256"].lower() == declared_hash.lower()
                   and any(str(entry.get(key, "")).strip().upper() == "SYNTHETIC"
                           for key in ("data_provenance", "data_origin"))
                   for entry in entries):
                return _result("BLOCKED", f"Known synthetic PCAP cannot satisfy a runtime gate: {name}")
        return _validate_pcap_structure(content, name)
    if artifact["kind"] == "json_event":
        try:
            event = json.loads(content)
        except (ValueError, UnicodeError):
            return _result("FAIL", f"Invalid event JSON: {name}")
        if not isinstance(event, (dict, list)) or not event:
            return _result("FAIL", f"Empty event JSON: {name}")
        if _synthetic_payload(event):
            return _result("BLOCKED", f"Synthetic event artifact cannot satisfy a runtime gate: {name}")
    return _result("PASS", f"Artifact bytes verified: {name}")


def _validate_entry(entry: Any, root: Path, now: datetime) -> dict[str, str]:
    if not isinstance(entry, dict):
        return _result("BLOCKED", "No runtime test record")
    status = entry.get("status")
    if not isinstance(status, str) or status not in {"PASS", "FAIL", "BLOCKED"}:
        return _result("FAIL", "Gate status must be PASS, FAIL, or BLOCKED")
    if status != "PASS":
        return _result(status, str(entry.get("reason") or "Submitted gate has not passed"))
    if entry.get("provenance") != "runtime" or entry.get("scope") != "runtime":
        return _result("BLOCKED", "Synthetic, static, or unknown observations cannot satisfy a runtime gate")
    for key in ("test_id", "command", "expected", "actual"):
        if entry.get(key) is None or entry[key] == "" or entry[key] == [] or entry[key] == {}:
            return _result("BLOCKED", f"Missing execution record field: {key}")
    if not all(isinstance(entry[key], str) and entry[key].strip() for key in ("test_id", "command")):
        return _result("FAIL", "test_id and command must be nonempty strings")
    try:
        observed = datetime.fromisoformat(entry["observed_at"].replace("Z", "+00:00"))
        if observed.tzinfo is None or observed > now:
            raise ValueError("Timezone missing or timestamp in the future")
    except (KeyError, TypeError, ValueError, AttributeError):
        return _result("FAIL", "observed_at must be a timezone-aware timestamp no later than review time")
    artifacts = entry.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return _result("BLOCKED", "No objective runtime artifacts supplied")
    results = [_validate_artifact(artifact, root) for artifact in artifacts]
    status = _overall(results)
    if status != "PASS":
        return _result(status, "; ".join(r["reason"] for r in results if r["status"] != "PASS"))
    return _result("PASS", "Runtime declaration complete; referenced hashes match (offline review only)")


def evaluate_quality_gates(
    registry_path: Path | None = None, *, repo_root: Path = REPO_ROOT,
    now: datetime | None = None,
) -> dict[str, Any]:
    path = registry_path if registry_path is not None else repo_root / "evidence/runtime-gates.json"
    if not path.is_file():
        reason = "Runtime evidence registry not supplied; live validation is NOT VERIFIED"
        return {"status": "BLOCKED", "gates": {g: _result("BLOCKED", reason) for g in GATE_IDS}, "reasons": [reason]}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "FAIL", "gates": {}, "reasons": ["Invalid evidence registry JSON"]}
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int or data["schema_version"] != 1 or not isinstance(data.get("gates"), dict):
        return {"status": "FAIL", "gates": {}, "reasons": ["Registry requires schema_version=1 and gates object"]}
    profile = data.get("profile")
    if not isinstance(profile, dict) or any(
        profile.get(key) != value or type(profile.get(key)) is not type(value)
        for key, value in APPROVED_PROFILE.items()
    ):
        reason = "SOURCE-OF-TRUTH CONFLICT: registry does not declare the ADR-013 VMware Workstation Pro passive sensor profile"
        return {"status": "BLOCKED", "gates": {g: _result("BLOCKED", reason) for g in GATE_IDS}, "reasons": [reason]}
    gates = {g: _validate_entry(data["gates"].get(g), repo_root, now or datetime.now(UTC)) for g in GATE_IDS}
    for gate, parents in DEPENDENCIES.items():
        unmet = [p for p in parents if gates[p]["status"] != "PASS"]
        if unmet and gates[gate]["status"] == "PASS":
            gates[gate] = _result("BLOCKED", f"Preceding gates have not passed: {', '.join(unmet)}")
    return {
        "status": _overall(list(gates.values())), "gates": gates,
        "reasons": [f"{g}: {r['reason']}" for g, r in gates.items() if r["status"] != "PASS"],
    }


def check_quality_gates(registry_path: Path | None = None) -> tuple[bool, str]:
    report = evaluate_quality_gates(registry_path)
    return report["status"] == "PASS", "; ".join(report["reasons"]) or "Declarations and artifact integrity reviewed; no live test executed"


def check_dac_rules() -> tuple[bool, str]:
    from scripts.validate_rules import RuleValidator
    validator = RuleValidator(REPO_ROOT)
    counts = (validator.parse_suricata_rules(), validator.parse_snort_rules(), validator.parse_wazuh_rules())
    findings = [f for f in validator.findings if f.severity in {"ERROR", "WARNING"}]
    if findings or not all(counts):
        return False, f"Static rule policy check failed ({len(findings)} findings, counts={counts})"
    return True, f"Static policy only: Suricata {counts[0]}, Snort {counts[1]}, Wazuh {counts[2]}; engine syntax/detection NOT VERIFIED"


def check_full_stack_health() -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/verify_full_stack_health.py"), "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
        report = json.loads(proc.stdout)
        ok = proc.returncode == 0 and report.get("scope") == "static" and report.get("status") == "PASS"
        return ok, "Static repository preflight only; VM/service health and packet visibility NOT VERIFIED"
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return False, f"Static preflight failed: {type(exc).__name__}"


def check_word_deliverables() -> tuple[bool, str]:
    path = REPO_ROOT / "docs/reports/AEGIS_SOC_최종_기술포트폴리오_및_종합관제보고서.docx"
    if not path.is_file() or not zipfile.is_zipfile(path):
        return False, "Master Word deliverable missing or not a valid DOCX ZIP"
    with zipfile.ZipFile(path) as doc:
        ok = {"[Content_Types].xml", "word/document.xml"}.issubset(doc.namelist())
    return ok, "DOCX structure checked only; factual claims and rendered layout NOT VERIFIED"


def check_zero_secrets() -> tuple[bool, str]:
    """A filename filter is static hygiene, not proof of zero secrets."""
    try:
        proc = subprocess.run(["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"Tracked filename review unavailable: {type(exc).__name__}"
    files = proc.stdout.decode("utf-8", errors="replace").split("\0")
    found = [f for f in files if Path(f).suffix.lower() in {".key", ".pem", ".p12", ".pfx"} or Path(f).name == ".env"]
    return not found, f"Forbidden tracked filename check: {len(found)} found; content secret review NOT VERIFIED"


def check_e2e_demonstration_artifact(registry_path: Path | None = None) -> tuple[bool, str]:
    report = evaluate_quality_gates(registry_path)
    gate = report["gates"].get("GATE-E2E-01", _result(report["status"], "; ".join(report["reasons"])))
    return gate["status"] == "PASS", gate["reason"]


def evaluate_master_release(registry_path: Path | None = None) -> dict[str, Any]:
    runtime = evaluate_quality_gates(registry_path)
    checks = {}
    for name, check in (
        ("static_rule_policy", check_dac_rules), ("static_repository_preflight", check_full_stack_health),
        ("docx_structure", check_word_deliverables), ("tracked_filename_hygiene", check_zero_secrets),
    ):
        passed, detail = check()
        checks[name] = _result("PASS" if passed else "FAIL", detail)
    return {"status": _overall([runtime, *checks.values()]), "scope": "offline_evidence_review", "runtime": runtime, "checks": checks}


def run_master_release_verification(registry_path: Path | None = None) -> bool:
    report = evaluate_master_release(registry_path)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"GATE-RELEASE-01 = {report['status']} (offline declarations and integrity review; no live validation executed)")
    return report["status"] == "PASS"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, help="Explicit collected runtime evidence registry")
    args = parser.parse_args()
    report = evaluate_master_release(args.registry)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    raise SystemExit({"PASS": 0, "FAIL": 1, "BLOCKED": 2}[report["status"]])


if __name__ == "__main__":
    main()
