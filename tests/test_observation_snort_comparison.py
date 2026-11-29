"""Constructed work contexts over pinned public evidence; no replay/model/VM I/O."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_observation_intelligence import build, work

import dashboard.app as api
import dashboard.observation_snort_comparison as comparison
from analyzer.ai.observation_briefing import prepare_observation_briefing

BASE = "/api/console/investigation-work"
SSH_WORK, HTTP_WORK = comparison.WORK_BINDINGS


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    connect = socket.socket.connect
    fallback = getattr(socket, "_fallback_socketpair", None)
    fallback_code = getattr(fallback, "__code__", None)

    def forbidden(self, address):
        # Windows asyncio uses this stdlib loopback-only pair for its wakeup
        # pipe. Permit that direct caller, not arbitrary local/remote sockets.
        if fallback_code is not None and sys._getframe(1).f_code is fallback_code:
            return connect(self, address)
        raise AssertionError("Snort annotation tests may not connect sockets")

    monkeypatch.setattr(socket.socket, "connect", forbidden)


def selected(work_id=SSH_WORK):
    """Simulated WorkStore projection; matching labels are not new source proof."""
    value = work()
    binding = comparison.WORK_BINDINGS[work_id]
    value.update(work_id=work_id, source_binding_status="UNAVAILABLE")
    value["context"].update(subject_id=binding["observation_id"],
                            source_context_sha256=binding["source_context_sha256"],
                            evidence_refs=[binding["observation_id"]])
    value["context"]["native_facts"]["observation"].update(
        sid=str(binding["suricata_sid"]), rev=str(binding["suricata_rev"]),
        signature="SYNTHETIC retained volume observation",
    )
    return value


def summary():
    return json.loads((comparison.ROOT / comparison.SUMMARY_PATH).read_bytes())


@pytest.mark.parametrize("work_id", [SSH_WORK, HTTP_WORK])
def test_pinned_offline_reference_keeps_unverified_source_and_existing_ai_input(work_id):
    source = selected(work_id)
    before = deepcopy(source)
    intelligence = build(source)
    prepared_before = prepare_observation_briefing(intelligence, reviewed_knowledge=[])
    note = comparison.load_observation_snort_comparison(source)
    assert note["status"] == "AVAILABLE"
    assert note["binding_scope"] == "SAME_RULE_REVISION_OFFLINE_REFERENCE"
    assert note["source_context_sha256"] == source["context"]["source_context_sha256"]
    assert note["source_review"] == "NOT_VERIFIED" and note["counts_as_accepted_alert"] is False
    assert note["incident_verdict"] == "UNRESOLVED"
    assert note["model_coverage"] == "NOT_INCLUDED_IN_EXISTING_AI_INPUT_OR_OUTPUT"
    assert note["engine"] == {
        "name": "Snort", "version": "3.12.2.0", "daq_version": "3.0.27",
        "role": "SECONDARY_OFFLINE_VALIDATION",
    }
    assert [row["observed_alert_count"] for row in note["cases"]] == [0, 1]
    assert [row["total_alert_count"] for row in note["cases"]] == ([0, 1] if work_id == SSH_WORK else [1, 2])
    assert all(row["pcap_origin"] == "RETAINED_RUNTIME_PCAP_PREFIX" for row in note["cases"])
    assert all(row["other_alert_count"] == 0 and row["other_alert_scope"] == "OUTSIDE_9100040_AND_9100041"
               for row in note["cases"])
    assert note["actions_created"] == note["model_calls"] == 0
    assert note["approval_requests"] == [] and note["case_verdict_changed"] is False
    presented = {**intelligence, "offline_snort_comparison": note}
    assert prepare_observation_briefing(presented, reviewed_knowledge=[]) == prepared_before
    assert source == before and "offline_snort_comparison" not in intelligence


def test_unrelated_or_older_host_auth_work_does_not_read_evidence_or_change_report(monkeypatch):
    calls = []
    monkeypatch.setattr(comparison, "_read_summary", lambda: calls.append("unexpected"))
    source = work()
    source["work_id"] = "2e236805-04ad-450c-94fb-2759323cb68b"
    source["context"]["native_facts"]["observation"].update(rule_id="5760", sid=None, rev=None)
    assert comparison.load_observation_snort_comparison(source) is None
    original = "# 기존 호스트 인증 보고서\r\n이전 검토·FAIL 보존\r\n"
    assert comparison.append_observation_snort_markdown(original, None).encode() == original.encode()
    assert calls == []


@pytest.mark.parametrize("change", ["hash", "subject", "sid", "rev", "origin", "review", "accepted"])
def test_finite_work_source_mismatch_is_unavailable_without_reading_public_source(monkeypatch, change):
    source = selected()
    context, facts = source["context"], source["context"]["native_facts"]
    if change == "hash":
        context["source_context_sha256"] = "f" * 64
    elif change == "subject":
        context["subject_id"] = "obs-" + "f" * 64
    elif change == "sid":
        facts["observation"]["sid"] = "9020002"
    elif change == "rev":
        facts["observation"]["rev"] = "2"
    elif change == "origin":
        context["source_origin"] = "HISTORICAL_MEASURED"
    elif change == "review":
        facts["source_review"] = "VERIFIED"
    else:
        facts["counts_as_accepted_alert"] = True
    monkeypatch.setattr(comparison, "_read_summary", lambda: pytest.fail("must not read source on mismatch"))
    note = comparison.load_observation_snort_comparison(source)
    assert note["status"] == "UNAVAILABLE" and note["cases"] == []
    assert note["reason_codes"] == ["WORK_SOURCE_BINDING_MISMATCH"]


@pytest.mark.parametrize("failure", ["missing", "hash", "oversize", "duplicate_key"])
def test_bad_fixed_public_source_is_isolated_and_never_reported_as_zero(tmp_path, monkeypatch, failure):
    original = (comparison.ROOT / comparison.SUMMARY_PATH).read_bytes()
    path = tmp_path / comparison.SUMMARY_PATH
    path.parent.mkdir(parents=True)
    if failure == "hash":
        path.write_bytes(original + b" ")
    elif failure == "oversize":
        path.write_bytes(b" " * (comparison.MAX_SUMMARY_BYTES + 1))
    elif failure == "duplicate_key":
        raw = b'{"result":"PASS","result":"FAIL"}'
        path.write_bytes(raw)
        monkeypatch.setattr(comparison, "SUMMARY_SHA256", hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(comparison, "ROOT", tmp_path)
    note = comparison.load_observation_snort_comparison(selected())
    assert note["status"] == "UNAVAILABLE" and note["cases"] == []
    assert note["reason_codes"] == ["PINNED_OFFLINE_REFERENCE_UNAVAILABLE"]
    report = comparison.append_observation_snort_markdown("original\r\n", note)
    assert report.startswith("original\r\n")
    assert "0건이나 탐지 성공" in report


@pytest.mark.parametrize("change", ["version", "binding", "count", "bool_revision", "time", "cumulative_count"])
def test_published_semantics_cannot_be_relabelled_as_same_packet_or_engine_success(monkeypatch, change):
    value = summary()
    if change == "version":
        value["engine"]["version"] = "latest"
    elif change == "binding":
        value["comparison_binding"] = "SAME_PACKET_CONFIRMED"
    elif change == "count":
        value["cases"][1]["actual_selected_alerts"] = 0
    elif change == "bool_revision":
        value["cases"][1]["snort_rev"] = True
    elif change == "time":
        value["cases"][1]["executed_at_utc"] = "2026-11-29T03:59:38"
    else:
        value["cases"][1]["total_alerts"] = 0
    monkeypatch.setattr(comparison, "_read_summary", lambda: value)
    note = comparison.load_observation_snort_comparison(selected())
    assert note["status"] == "UNAVAILABLE" and note["cases"] == []


def test_http_prefix_report_separates_target_zero_from_cumulative_ssh_and_preserves_prefix():
    original = "# 전체 기존 보고서\r\n기존 질문·답변·AI 검토·업무 이력\r\n"
    note = comparison.load_observation_snort_comparison(selected(HTTP_WORK))
    assert note["cases"][0]["observed_alert_count"] == 0
    assert note["cases"][0]["total_alert_count"] == note["cases"][0]["other_compared_rule_alert_count"] == 1
    report = comparison.append_observation_snort_markdown(original, note)
    assert report.encode().startswith(original.encode())
    assert "선택 규칙 기대/실제" in report and "전체 경보" in report
    assert "| 임계값 미만 | 152 | 0/0 | 1 |" in report
    assert "인증 실패·브루트포스·침해 판정이 아닙니다" in report
    assert "기존 AI 입력·출력·검토에 포함되지 않으며" in report


@pytest.mark.parametrize("work_id", [SSH_WORK, HTTP_WORK])
def test_api_adds_only_a_late_optional_annotation_and_report_hook_keeps_original(monkeypatch, work_id):
    source = selected(work_id)
    intelligence = build(source)
    before = deepcopy(intelligence)
    monkeypatch.setattr(api, "_observation_work", lambda _id: source)
    monkeypatch.setattr(api, "_observation_intelligence", lambda _id: intelligence)
    monkeypatch.setattr(api, "_OBSERVATION_BRIEFINGS", SimpleNamespace(
        security_inspection=lambda _id: None, recorded_knowledge=lambda _id: None,
    ))
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 54000)) as client:
        response = client.get(BASE + "/" + work_id + "/intelligence")
        assert response.status_code == 200, response.text
        presented = response.json()
        assert presented.pop("offline_snort_comparison")["status"] == "AVAILABLE"
        assert presented == intelligence == before
        assert client.get(BASE + "/" + work_id + "/intelligence?path=untrusted").status_code == 400
    original = "# 이전 보고서\r\n"
    appended = api._observation_work_security_report(work_id, original)
    assert appended.startswith(original) and "Snort 오프라인 규칙 비교 참고" in appended


def test_api_keeps_core_intelligence_on_missing_evidence_and_old_host_report_exact(monkeypatch):
    source = selected()
    intelligence = build(source)
    monkeypatch.setattr(api, "_observation_work", lambda _id: source)
    monkeypatch.setattr(api, "_observation_intelligence", lambda _id: intelligence)
    monkeypatch.setattr(comparison, "SUMMARY_SHA256", "0" * 64)
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 54000)) as client:
        response = client.get(BASE + "/" + SSH_WORK + "/intelligence")
        assert response.status_code == 200
        assert response.json()["context_sha256"] == intelligence["context_sha256"]
        assert response.json()["offline_snort_comparison"]["status"] == "UNAVAILABLE"
    source["work_id"] = "2e236805-04ad-450c-94fb-2759323cb68b"
    monkeypatch.setattr(api, "_OBSERVATION_BRIEFINGS", SimpleNamespace(
        security_inspection=lambda _id: None, recorded_knowledge=lambda _id: None,
    ))
    original = "# 기존 host-auth 보고서\r\n"
    assert api._observation_work_security_report(source["work_id"], original).encode() == original.encode()
