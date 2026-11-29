"""Local procedural publication fixtures; no source, effect or approval proof."""
import hashlib
import runpy
from copy import deepcopy
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import dashboard.case_improvements as playbooks
import dashboard.investigation_followup as followup
from dashboard.case_feedback import FeedbackUnavailable

ROOT = Path(__file__).resolve().parents[1]
candidate_sample = runpy.run_path(str(ROOT / "tests/test_candidate_review_snapshot.py"))["sample"]


def sample():
    envelope, record = candidate_sample()
    envelope.update(scope="OBSERVATION_INVESTIGATION_FEEDBACK_ONLY", work_id=followup._PUBLISHED_WORK,
                    source_origin="NOT_VERIFIED")
    record.update(candidate_id=followup._PUBLISHED_CANDIDATE, work_id=followup._PUBLISHED_WORK)
    for question in record["questions"]:
        question.update(status="UNKNOWN", answer_evidence_refs=[])
    return envelope, record


def test_fixed_publication_keeps_candidate_and_source_authority_separate():
    envelope, _ = sample()
    before = deepcopy(envelope)
    result = followup.published_observation_followup(envelope)
    assert result is not None and envelope == before
    assert result["scope"] == "PUBLISHED_OBSERVATION_FOLLOWUP_PROCEDURE_ONLY"
    assert result["publication_status"] == "PUBLISHED_PROCEDURE_TEXT_ONLY"
    assert result["candidate_id"] == followup._PUBLISHED_CANDIDATE
    assert result["original_playbook"] == before["candidates"][0]["record"]["playbook"]
    assert result["published_playbook"]["path"] != result["original_playbook"]["path"]
    assert result["published_playbook"]["sha256"] == followup._PUBLISHED_SHA
    assert result["candidate_status"] == "PROPOSAL_ONLY" and result["candidate_applied"] is False
    assert result["source_origin"] == result["source_review"] == "NOT_VERIFIED"
    assert result["current_identity"] == result["effectiveness"] == "UNKNOWN"
    assert result["incident_verdict"] == "UNRESOLVED"
    assert result["review"] == {"reviewer": "Codex", "principal_trust": "LOCAL_SELF_REPORTED",
        "scope": "PROCEDURE_TEXT_REVIEW_AND_PUBLICATION_ONLY", "authenticated_approval": False}
    assert result["knowledge_promoted"] is result["rule_changes"] is result["new_evidence_created"] is False
    assert result["actions_created"] == result["model_calls"] == 0 and result["approval_requests"] == []


@pytest.mark.parametrize("binding", ["CURRENT", "STALE", "UNAVAILABLE"])
def test_static_publication_does_not_claim_current_candidate_or_source_review(binding):
    envelope, _ = sample()
    envelope["candidates"][0]["binding_status"] = binding
    value = followup.published_observation_followup(envelope)
    assert value["candidate_binding_status"] == binding
    assert value["source_review"] == "NOT_VERIFIED" and value["effectiveness"] == "UNKNOWN"


def test_new_appendix_preserves_every_existing_report_byte_and_candidate_snapshot_order(monkeypatch):
    envelope, _ = sample()
    original = "SYNTHETIC prefix\r\n" + "X" * 17504 + "  \n"
    result = followup.append_published_observation_followup(original, envelope)
    assert result.encode().startswith(original.encode())
    assert result.index("## 게시된 수동 조사 보충") >= len(original)
    assert "applied=false" in result and "인증된 사람/운영 승인 아님" in result
    assert followup._PUBLISHED_SHA in result and followup._SECTION_REFERENCE_SHA in result
    with monkeypatch.context() as patch:
        patch.setattr(followup, "append_published_observation_followup", lambda markdown, _: markdown)
        previous = followup.append_observation_feedback("EXISTING\n", envelope)
    complete = followup.append_observation_feedback("EXISTING\n", envelope)
    assert complete.encode().startswith(previous.encode())
    assert complete.index("## 후보 작성 당시 검토 대조") < complete.index("## 게시된 수동 조사 보충")


@pytest.mark.parametrize("change", ["candidate", "work", "route", "path", "original-sha", "current-sha",
                                    "kind", "applied", "origin", "actions", "answers", "duplicate"])
def test_only_the_exact_original_candidate_and_playbook_pin_get_a_publication(change):
    envelope, record = sample()
    if change == "candidate": record["candidate_id"] = "f" * 64
    elif change == "work": record["work_id"] = "988d42ce-a706-40ab-b80e-2d1f1d9d9105"
    elif change == "route": record["playbook"]["route_id"] = "03-web-attack"
    elif change == "path": record["playbook"]["path"] = "playbooks/03_web_attack_investigation.md"
    elif change == "original-sha": record["playbook"]["sha256"] = "f" * 64
    elif change == "current-sha": envelope["playbook"]["sha256"] = None
    elif change == "kind": record["kind"] = "DETECTION_TUNING"
    elif change == "applied": record["applied"] = True
    elif change == "origin": record["source_origin"] = "HISTORICAL_MEASURED"
    elif change == "actions": record["actions_created"] = 1
    elif change == "answers": record["questions"][0]["status"] = "EVIDENCE_RECORDED"
    else: envelope["candidates"].append(deepcopy(envelope["candidates"][0]))
    before = deepcopy(envelope)
    assert followup.published_observation_followup(envelope) is None
    assert followup.append_published_observation_followup("UNCHANGED\r\n", envelope) == "UNCHANGED\r\n"
    assert envelope == before


@pytest.mark.parametrize("failure", ["missing-new", "missing-old", "different-bytes", "different-sha"])
def test_missing_or_changed_fixed_document_never_supplies_a_publication(monkeypatch, failure):
    envelope, _ = sample()
    native_read = followup.read_playbook

    def read(path):
        if failure == "missing-old" and path == followup._PLAYBOOK_PATH:
            raise FeedbackUnavailable("PRIVATE_PATH_MUST_NOT_EXPORT")
        if path == followup._PUBLISHED_PATH:
            if failure == "missing-new":
                raise FeedbackUnavailable("PRIVATE_PATH_MUST_NOT_EXPORT")
            raw, digest = native_read(path)
            if failure == "different-bytes":
                return b"SYNTHETIC changed content", digest
            if failure == "different-sha":
                return raw, "f" * 64
            return raw, digest
        return native_read(path)

    monkeypatch.setattr(followup, "read_playbook", read)
    assert followup.published_observation_followup(envelope) is None
    assert followup.append_published_observation_followup("ORIGINAL", envelope) == "ORIGINAL"


def test_no_candidate_and_other_work_reports_stay_exact_without_reading_a_document(monkeypatch):
    def forbidden(_path):
        pytest.fail("Unrelated work must not read the publication")

    monkeypatch.setattr(followup, "read_playbook", forbidden)
    original = "UNCHANGED AUTH OR ASSET REPORT\n"
    assert followup.append_published_observation_followup(original, {"candidates": []}) == original
    envelope, _ = sample()
    envelope["work_id"] = "988d42ce-a706-40ab-b80e-2d1f1d9d9105"
    assert followup.append_published_observation_followup(original, envelope) == original


def test_existing_download_route_returns_same_fixed_bytes_and_rejects_wrong_pin():
    import dashboard.app as api

    path = playbooks.PLAYBOOK_ROUTES[followup._PUBLISHED_ROUTE]
    raw, digest = playbooks.read_playbook(path)
    assert digest == hashlib.sha256(raw).hexdigest() == followup._PUBLISHED_SHA
    assert path != followup._PLAYBOOK_PATH
    client = TestClient(api.app, base_url="http://127.0.0.1:8870", client=("127.0.0.1", 56000))
    try:
        response = client.get(f"/api/console/playbooks/{followup._PUBLISHED_ROUTE}?sha256={digest}")
        assert response.status_code == 200 and response.content == raw
        assert response.headers["x-evidence-sha256"] == digest
        wrong = client.get(f"/api/console/playbooks/{followup._PUBLISHED_ROUTE}?sha256={'f' * 64}")
        assert wrong.status_code == 409
    finally:
        client.close()
