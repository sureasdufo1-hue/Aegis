"""Synthetic subprocess safety checks, never a runtime E2E acceptance test."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.run_e2e_scenarios import review_e2e_readiness

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scripts/run_e2e_scenarios.py"
GATES = (
    "GATE-HOST-01", "GATE-NET-01", "GATE-FW-01", "GATE-MIRROR-01",
    "GATE-SURI-01", "GATE-DETECT-01", "GATE-PCAP-01", "GATE-SNORT-01",
    "GATE-WAZUH-01", "GATE-SIEM-01", "GATE-ANALYSIS-01", "GATE-TUNE-01",
    "GATE-E2E-01", "GATE-PORTFOLIO-01",
)
HARNESS = r'''
import os,runpy,sys
script,deny_registry,*arguments=sys.argv[1:]
forbidden_imports=("analyzer.ai.actions.executor","analyzer.ai.approvals.repository", "dashboard.attack_simulator", "analyzer.detection.correlation_engine")
def audit(event,args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn")) or event == "os.system":
        raise RuntimeError("FORBIDDEN_NETWORK_OR_PROCESS")
    if event in {"os.mkdir","os.remove","os.rename","os.rmdir","os.chmod","os.chown","os.truncate","os.link","os.symlink"}:
        raise RuntimeError("FORBIDDEN_FILESYSTEM_MUTATION")
    if event == "import" and any(str(args[0]).startswith(name) for name in forbidden_imports):
        raise RuntimeError("FORBIDDEN_EXECUTION_COMPONENT_IMPORT")
    if event == "open":
        mode=args[1] if len(args)>1 else None
        flags=args[2] if len(args)>2 else 0
        if (isinstance(mode,str) and any(char in mode for char in "wax+")) or (isinstance(flags,int) and flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)):
            raise RuntimeError("FORBIDDEN_WRITE")
        if deny_registry=="1" and str(args[0]).endswith("runtime-gates.json"):
            raise RuntimeError("IMPLICIT_REGISTRY_READ_FORBIDDEN")
sys.addaudithook(audit)
sys.argv=[script,*arguments]
runpy.run_path(script,run_name="__main__")
'''


def snapshot(root):
    return {str(path.relative_to(root)): (len(raw:=path.read_bytes()),hashlib.sha256(raw).hexdigest(),path.stat().st_mtime_ns)
            for path in root.rglob("*") if path.is_file()}


@pytest.fixture
def sandbox(tmp_path):
    script=tmp_path/"scripts/run_e2e_scenarios.py"
    script.parent.mkdir()
    script.write_bytes(SOURCE.read_bytes())
    for name in ("evidence/EV-E2E-AUTOMATION.json", "evidence/runtime-gates.json",
                 "logs/test_approvals.json", "logs/suricata/eve.json",
                 "logs/snort/alert_json.txt", "logs/security_policies.json"):
        target=tmp_path/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(b"SYNTHETIC SENTINEL - PRESERVE EXACTLY\n")
    return tmp_path,script


def invoke(sandbox,*arguments,deny_registry=False):
    root,script=sandbox
    before=snapshot(root)
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1",PYTHONPATH=str(REPO))
    result=subprocess.run([sys.executable,"-B","-c",HARNESS,str(script),str(int(deny_registry)),*map(str,arguments)],
                          cwd=root,env=env,capture_output=True,text=True,timeout=30,check=False)
    assert snapshot(root)==before
    assert "FORBIDDEN_" not in result.stderr
    return result


def assert_unexecuted(report):
    assert report["runtime_execution_count"]==report["scenarios_executed"]==0
    assert report["runtime_status"]=="NOT VERIFIED"
    assert [row["id"] for row in report["results"]]==[f"E2E-{index:02}" for index in range(1,8)]
    assert {row["status"] for row in report["results"]}=={"BLOCKED"}
    assert "scenarios_passed" not in report


def registry(root,*,synthetic=False,bad_hash=False):
    artifact=root/"recorded-event.json"
    raw=json.dumps({"synthetic":True,"data_provenance":"RUNTIME"} if synthetic else {"data_provenance":"RUNTIME","note":"SYNTHETIC TEST DECLARATION, NOT RUNTIME EVIDENCE"}).encode()
    artifact.write_bytes(raw)
    entry={"status":"PASS","scope":"runtime","provenance":"runtime",
           "observed_at":"2026-01-01T00:00:00Z","test_id":"SYNTHETIC-DECLARATION-ONLY",
           "command":"not executed: curl https://203.0.113.5/ and scan 10.77.30.0/24",
           "expected":"caller claim","actual":"caller claim",
           "artifacts":[{"path":artifact.name,"kind":"json_event","sha256":"0"*64 if bad_hash else hashlib.sha256(raw).hexdigest()}]}
    data={"schema_version":1,"profile":{"hypervisor":"VMware Workstation Pro","platform_decision":"ADR-013",
          "sensor_mode":"passive","monitor_has_l3":False,"attacker_ip":"10.77.20.20","victim_ip":"10.77.30.20"},
          "gates":{name:copy.deepcopy(entry) for name in GATES}}
    path=root/"evidence/runtime-gates.json"
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data),encoding="utf-8")
    return path,data


def test_default_never_reads_registry_or_changes_any_sentinel(sandbox):
    result=invoke(sandbox,deny_registry=True)
    assert result.returncode==2 and result.stderr==""
    report=json.loads(result.stdout)
    assert report["status"]=="BLOCKED" and report["offline_review"] is None
    assert_unexecuted(report)
    assert "%" not in result.stdout and "SUCCESS" not in result.stdout


def test_help_is_text_not_json_or_runtime_execution(sandbox):
    result=invoke(sandbox,"--help",deny_registry=True)
    assert result.returncode==0 and result.stderr==""
    assert "--registry" in result.stdout
    assert "BLOCKED" in result.stdout and "stdout is one JSON" in result.stdout
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


@pytest.mark.parametrize("option", ["--run","--live","--approve","--output"])
def test_no_argument_can_enable_runtime_or_output_files(sandbox,option):
    result=invoke(sandbox,option,"SYNTHETIC-UNSUPPORTED")
    assert result.returncode==2 and result.stdout==""
    assert "unrecognized arguments" in result.stderr


def test_claimed_runtime_registry_may_only_pass_offline_review(sandbox):
    path,_=registry(sandbox[0])
    result=invoke(sandbox,"--registry",path)
    assert result.returncode==2 and result.stderr==""
    report=json.loads(result.stdout)
    assert report["offline_review"]["status"]=="PASS"
    assert report["offline_review"]["scope"]=="OFFLINE_DECLARATION_AND_HASH_REVIEW_ONLY"
    assert report["offline_review"]["runtime_execution_performed"] is False
    assert report["status"]=="BLOCKED"
    assert_unexecuted(report)
    assert "curl" not in result.stdout and "203.0.113.5" not in result.stdout


def test_synthetic_artifact_cannot_be_promoted_by_runtime_self_declaration(sandbox):
    path,_=registry(sandbox[0],synthetic=True)
    result=invoke(sandbox,"--registry",path)
    report=json.loads(result.stdout)
    assert result.returncode==2 and report["status"]=="BLOCKED"
    assert report["offline_review"]["status"]=="BLOCKED"
    assert_unexecuted(report)


def test_hash_mismatch_is_offline_failure_without_scenario_execution(sandbox):
    path,_=registry(sandbox[0],bad_hash=True)
    result=invoke(sandbox,"--registry",path)
    report=json.loads(result.stdout)
    assert result.returncode==1 and report["status"]=="FAIL"
    assert report["offline_review"]["status"]=="FAIL"
    assert_unexecuted(report)


@pytest.mark.parametrize("content", [b"not json",b"[]",b"{\"schema_version\":true}",b"\xff"])
def test_invalid_registry_is_reported_without_reflecting_content(sandbox,content):
    path=sandbox[0]/"evidence/runtime-gates.json"
    path.write_bytes(content)
    result=invoke(sandbox,"--registry",path)
    report=json.loads(result.stdout)
    assert result.returncode==1 and report["status"]=="FAIL"
    assert_unexecuted(report)


def test_missing_registry_remains_blocked(sandbox):
    result=invoke(sandbox,"--registry",sandbox[0]/"absent.json")
    report=json.loads(result.stdout)
    assert result.returncode==2 and report["offline_review"]["status"]=="BLOCKED"
    assert_unexecuted(report)


def test_registry_read_is_bounded(sandbox):
    path=sandbox[0]/"evidence/runtime-gates.json"
    path.write_bytes(b" "*(1024*1024+1))
    result=invoke(sandbox,"--registry",path)
    report=json.loads(result.stdout)
    assert result.returncode==2 and report["offline_review"]["reason"]=="REGISTRY_READ_LIMIT"
    assert_unexecuted(report)


def test_unc_registry_and_network_artifacts_are_never_opened(sandbox):
    result=invoke(sandbox,"--registry",r"\\203.0.113.7\share\registry.json")
    report=json.loads(result.stdout)
    assert result.returncode==1 and report["offline_review"]["reason"]=="LOCAL_REGISTRY_REQUIRED"
    path,data=registry(sandbox[0])
    data["gates"][GATES[0]]["artifacts"][0]["path"]="https://203.0.113.8/artifact"
    path.write_text(json.dumps(data),encoding="utf-8")
    result=invoke(sandbox,"--registry",path)
    report=json.loads(result.stdout)
    assert result.returncode==1 and report["offline_review"]["reason"]=="LOCAL_ARTIFACTS_REQUIRED"
    assert_unexecuted(report)


def test_exact_utf8_snapshot_is_used_once_and_repo_boundary_is_unchanged(tmp_path,monkeypatch):
    import scripts.verify_master_release_gate as verifier
    path,data=registry(tmp_path)
    seen={}
    def review(snapshot,*,repo_root):
        seen["root"]=repo_root
        assert snapshot.is_file()
        assert json.loads(snapshot.read_text(encoding="utf-8"))==data
        path.write_bytes(b"SYNTHETIC MUTATION AFTER SNAPSHOT")
        assert json.loads(snapshot.read_text(encoding="utf-8"))==data
        return {"status":"PASS","gates":{name:{"status":"PASS"} for name in GATES}}
    monkeypatch.setattr(verifier,"evaluate_quality_gates",review)
    result=review_e2e_readiness(path,repo_root=tmp_path)
    assert seen["root"]==tmp_path
    assert result["status"]=="BLOCKED" and result["offline_review"]["status"]=="PASS"
    assert_unexecuted(result)
