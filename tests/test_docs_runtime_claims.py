"""Test documentation claim rendering without building or publishing a site."""
import copy
import hashlib
import importlib.util
import json
from html import escape
from pathlib import Path

import pytest

from scripts import build_docs_landing
from scripts import verify_master_release_gate


def registry_fixture(root: Path, *, provenance="runtime") -> tuple[Path, dict]:
    artifact = root / "operator-output.txt"
    artifact.write_text("Offline test fixture, not a collected lab observation.\n", encoding="utf-8")
    entry = {
        "status": "PASS", "scope": "runtime", "provenance": provenance,
        "observed_at": "2026-01-01T00:00:00+00:00", "test_id": "TEST-DOCS-RENDER",
        "command": "fixture command declaration", "expected": "fixture expectation",
        "actual": "fixture declaration",
        "artifacts": [{"kind": "command_output", "path": artifact.name,
                       "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}],
    }
    data = {
        "schema_version": 1, "profile": verify_master_release_gate.APPROVED_PROFILE.copy(),
        "gates": {gate: copy.deepcopy(entry) for gate in verify_master_release_gate.GATE_IDS},
    }
    path = root / "runtime-gates.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path, data


def render(root: Path, registry: Path | None = None) -> str:
    return build_docs_landing.render_runtime_claims(
        build_docs_landing.HTML_TEMPLATE, repo_root=root, registry_path=registry,
    )


def test_import_does_not_build_a_site_review_gates_or_read_qa(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Import must not read/build/review runtime data")

    monkeypatch.setattr(Path, "write_text", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    monkeypatch.setattr(verify_master_release_gate, "evaluate_quality_gates", forbidden)
    spec = importlib.util.spec_from_file_location("docs_claim_import_fixture", build_docs_landing.__file__)
    module = importlib.util.module_from_spec(spec)

    spec.loader.exec_module(module)

    assert callable(module.render_runtime_claims)
    assert module.OUTPUT_FILE.name == "index.html"


def test_missing_registry_renders_blocked_without_creating_evidence(tmp_path):
    before = list(tmp_path.rglob("*"))

    output = render(tmp_path)

    assert "OFFLINE EVIDENCE REVIEW: BLOCKED" in output
    assert "GATE-NET-01 증거 선언 검토: BLOCKED" in output
    assert "NOT VERIFIED" in output
    assert 'data-review-scope="offline"' in output
    assert "독립 인증하지 않습니다" in output
    assert "__RUNTIME_GATE_SUMMARY__" not in output
    assert "__NETWORK_REVIEW_STATUS__" not in output
    assert list(tmp_path.rglob("*")) == before


def test_complete_declarations_render_only_offline_pass(tmp_path):
    path, _ = registry_fixture(tmp_path)

    output = render(tmp_path, path)

    assert "OFFLINE EVIDENCE REVIEW: PASS" in output
    assert "GATE-NET-01 증거 선언 검토: PASS" in output
    assert "실제 명령 실행, 패킷 가시성" in output
    assert "독립 인증하지 않습니다" in output
    assert "GATE-RELEASE-01: PASS" not in output
    assert "GATE-NET-01 PASS" not in output


def test_synthetic_declarations_cannot_render_current_runtime_pass(tmp_path):
    path, _ = registry_fixture(tmp_path, provenance="synthetic")

    output = render(tmp_path, path)

    assert "OFFLINE EVIDENCE REVIEW: BLOCKED" in output
    assert "GATE-NET-01 증거 선언 검토: BLOCKED" in output


def test_explicit_failure_is_preserved_in_rendered_summary(tmp_path):
    path, data = registry_fixture(tmp_path)
    data["gates"]["GATE-NET-01"] = {"status": "FAIL", "reason": "Flow absent from sensor capture"}
    path.write_text(json.dumps(data), encoding="utf-8")

    output = render(tmp_path, path)

    assert "OFFLINE EVIDENCE REVIEW: FAIL" in output
    assert "GATE-NET-01 증거 선언 검토: FAIL" in output
    assert "Flow absent from sensor capture" in output


@pytest.mark.parametrize("content", ["not JSON", '{"schema_version": 1, "gates": []}'])
def test_invalid_registry_does_not_fall_back_to_pass(tmp_path, content):
    path = tmp_path / "invalid-gates.json"
    path.write_text(content, encoding="utf-8")

    output = render(tmp_path, path)

    assert "OFFLINE EVIDENCE REVIEW: FAIL" in output
    assert "GATE-NET-01 증거 선언 검토: BLOCKED" in output


def test_hash_mismatch_is_not_rendered_as_success(tmp_path):
    path, _ = registry_fixture(tmp_path)
    (tmp_path / "operator-output.txt").write_text("Changed bytes", encoding="utf-8")

    output = render(tmp_path, path)

    assert "OFFLINE EVIDENCE REVIEW: FAIL" in output
    assert "SHA-256 mismatch" in output


def test_untrusted_gate_reason_is_escaped(monkeypatch, tmp_path):
    reason = '<script>alert("injected")</script><img src=x onerror="alert(1)"> & details'
    monkeypatch.setattr(verify_master_release_gate, "evaluate_quality_gates", lambda *args, **kwargs: {
        "status": "BLOCKED", "gates": {"GATE-NET-01": {"status": "BLOCKED", "reason": reason}},
    })

    output = render(tmp_path)

    assert reason not in output
    assert escape(reason) in output


def test_network_copy_uses_discovered_nic_and_separate_runtime_evidence(tmp_path):
    output = render(tmp_path)

    for unsupported_claim in (
        "GATE-NET-01 PASS", "GATE-RELEASE-01: PASS", "센서(eth1)",
        "100% 무손실 복제", "손실 없이 전송됨을 tcpdump로 입증", "전 단계 무결성 검증 완료",
        "Snort 3으로 오프라인 재생하여 100% 일치성 확인", "OpenSearch(9200)에 완벽 색인",
    ):
        assert unsupported_claim not in output
    assert "실제 모니터 NIC를 식별" in output
    assert "MGMT Internal / ATTACK·VICTIM Private" in output
    assert "현재 실환경 탐지 성능·안전성 측정 결과가 아닙니다" in output
    assert "SCREENSHOT REFERENCE" in output
