"""Pure synthetic reviewed-note fixtures; no model, runtime source or gate result."""
import hashlib
import json
from copy import deepcopy

import pytest

from dashboard import reviewed_question_answers as module
from dashboard.investigation_checklist import admit_basis, apply_responses


@pytest.fixture
def bound(tmp_path, monkeypatch):
    question_payload = {"binding": {"case_id": module.CASE_ID, "source_sha256": "1" * 64,
                        "draft_sha256": "2" * 64, "input_sha256": "3" * 64, "runtime_proof_sha256": "4" * 64,
                        "review_id": "11111111-2222-4333-8444-555555555555", "review_entry_sha256": "5" * 64},
                        "questions": [{"question": "SYNTHETIC 비교 범위는 무엇인가요?", "reason": "원천 범위를 구분합니다.",
                                       "evidence_refs": ["E1", "R1"]},
                                      {"question": "SYNTHETIC 미확인 처리는 무엇인가요?", "reason": "침해를 추정하지 않습니다.",
                                       "evidence_refs": ["E1", "K1"]}]}
    basis = admit_basis(question_payload, "a" * 64, module.CASE_ID)
    checklist = apply_responses(basis, [{"question_id": item["question_id"], "status": "UNKNOWN",
                                       "answer": "SYNTHETIC 보존 자료만으로 현재 처리는 확인되지 않습니다.",
                                       "answer_evidence_refs": ["E1"]} for item in basis["items"]])
    work = {"work_id": "66666666-7777-4888-9999-aaaaaaaaaaaa", "revision": 4, "entry_sha256": "b" * 64,
            "source_binding_status": "CURRENT", "context": {"subject_type": "case", "subject_id": module.CASE_ID,
                "origin": "measured", "source_origin": "HISTORICAL_MEASURED", "source_context_sha256": "a" * 64},
            "investigation_checklist": checklist}
    detail = {"work": work, "history": [deepcopy(work)]}
    candidate = {"candidate_id": module.CANDIDATE_ID, "case_id": module.CASE_ID, "kind": "PLAYBOOK_UPDATE",
                 "scope": "REVIEWED_CASE_IMPROVEMENT_CANDIDATE", "origin": "HISTORICAL_MEASURED",
                 "status": "PROPOSAL_ONLY", "applied": False, "binding_status": "CURRENT",
                 "actions_created": 0, "case_verdict_changed": False,
                 "knowledge_promoted": False, "reviewer_trust": "LOCAL_SELF_REPORTED",
                 "playbook": {"path": module.ORIGINAL_PLAYBOOK_PATH, "sha256": module.ORIGINAL_PLAYBOOK_SHA256},
                 **{key: value for key, value in question_payload["binding"].items() if key != "case_id"}}
    envelope = {"case_id": module.CASE_ID, "source_status": "AVAILABLE", "candidates": [candidate],
                "basis": {"review_decision": "ACCEPT", "reviewer_trust": "LOCAL_SELF_REPORTED",
                          "draft_sha256": "2" * 64, "review_id": question_payload["binding"]["review_id"]}}
    manifest = {"schema_version": 1, "scope": "REVIEWED_INVESTIGATION_ANSWERS", "case_id": module.CASE_ID,
                "candidate_id": module.CANDIDATE_ID, "origin": "HISTORICAL_MEASURED",
                "source_context_sha256": "a" * 64, "basis_sha256": basis["basis_sha256"],
                "binding": deepcopy(question_payload["binding"]),
                "work": {key: work[key] for key in ("work_id", "revision", "entry_sha256")},
                "review": {"reviewer": "SYNTHETIC delegated local analyst", "principal_trust": "LOCAL_SELF_REPORTED",
                           "reviewed_at_utc": "2026-11-28T01:00:00Z", "reason": "SYNTHETIC retained evidence review"},
                "answers": [{**deepcopy(item), "verified_scope": ["보존 자료의 범위만 확인했습니다."],
                             "unknowns": ["현재 서버 실행 여부는 미확인입니다."], "evidence_ids": ["EV-INTEL-015"]}
                            for item in checklist["items"]],
                "playbook": {"route_id": module.PLAYBOOK_ROUTE, "path": module.PLAYBOOK_PATH, "sha256": "c" * 64},
                "source_artifacts": [{"id": "SYNTHETIC-unopened-artifact", "path": "evidence/fixture/nonexistent.json",
                                      "sha256": "d" * 64}],
                "actions_created": 0, "case_verdict_changed": False, "candidate_applied": False, "knowledge_promoted": False}
    path = tmp_path / "reviewed-answers.json"
    monkeypatch.setattr(module, "MANIFEST_FILE", path)
    reads = []

    def playbook(relative):
        reads.append(relative)
        return b"SYNTHETIC supplement", "c" * 64

    monkeypatch.setattr(module, "read_playbook", playbook)

    def publish(value=None, raw=None):
        payload = raw if raw is not None else (json.dumps(value or manifest, ensure_ascii=False) + "\n").encode()
        path.write_bytes(payload)
        monkeypatch.setattr(module, "MANIFEST_SHA256", hashlib.sha256(payload).hexdigest())

    publish()
    return envelope, question_payload, detail, manifest, path, publish, reads


def load(bound):
    return module.load_reviewed_answers(*bound[:3])


def test_pinned_note_loads_without_following_source_metadata_or_mutating_inputs(bound):
    envelope, questions, detail, manifest, path, _, reads = bound
    before = deepcopy((envelope, questions, detail, manifest))
    raw = path.read_bytes()
    note = load(bound)
    assert note == {**manifest, "status": "AVAILABLE"}
    assert reads == [module.PLAYBOOK_PATH]
    assert (envelope, questions, detail, manifest) == before and path.read_bytes() == raw
    note["answers"][0]["answer"] = "Changed caller copy"
    assert detail["work"]["investigation_checklist"]["items"][0]["answer"] != note["answers"][0]["answer"]


def test_later_normal_work_revision_with_unchanged_answers_keeps_reviewed_note(bound):
    detail = bound[2]
    detail["work"]["revision"] += 1
    detail["work"]["entry_sha256"] = "e" * 64
    detail["work"]["status"] = "WAITING"
    assert load(bound)["status"] == "AVAILABLE"


@pytest.mark.parametrize("changed", ["candidate_stale", "candidate_applied", "candidate_id", "candidate_review", "rejected",
                                     "question", "source_context", "work_answer", "history_hash", "history_answer", "work_unavailable"])
def test_any_changed_candidate_review_source_question_or_answer_hides_only_optional_note(bound, changed):
    envelope, questions, detail, _, path, _, _ = bound
    if changed == "candidate_stale":
        envelope["candidates"][0]["binding_status"] = "STALE"
    elif changed == "candidate_applied":
        envelope["candidates"][0]["applied"] = True
    elif changed == "candidate_id":
        envelope["candidates"][0]["candidate_id"] = "0" * 64
    elif changed == "candidate_review":
        envelope["candidates"][0]["review_entry_sha256"] = "0" * 64
    elif changed == "rejected":
        envelope["basis"]["review_decision"] = "REJECT"
    elif changed == "question":
        questions["questions"][0]["question"] = "SYNTHETIC 다른 질문인가요?"
    elif changed == "source_context":
        detail["work"]["context"]["source_context_sha256"] = "0" * 64
    elif changed == "work_answer":
        detail["work"]["investigation_checklist"]["items"][0]["answer"] = "SYNTHETIC 별도 수정 답입니다."
    elif changed == "history_hash":
        detail["history"][0]["entry_sha256"] = "0" * 64
    elif changed == "history_answer":
        detail["history"][0]["investigation_checklist"]["items"][0]["answer"] = "SYNTHETIC 이전에 없던 답입니다."
    else:
        detail["work"]["source_binding_status"] = "UNAVAILABLE"
    raw = path.read_bytes()
    before = deepcopy((envelope, questions, detail))
    assert load(bound) is None
    assert (envelope, questions, detail) == before and path.read_bytes() == raw


@pytest.mark.parametrize("changed", ["extra", "scope", "schema_bool", "authority", "binding", "basis", "answers", "route", "path", "artifact_path", "reviewer", "previous_evidence", "previous_route"])
def test_rehashed_but_unapproved_manifest_shape_or_authority_is_rejected(bound, changed):
    _, _, _, manifest, _, publish, _ = bound
    if changed == "extra":
        manifest["approved_action"] = True
    elif changed == "scope":
        manifest["scope"] = "OPERATIONAL_APPROVAL"
    elif changed == "schema_bool":
        manifest["schema_version"] = True
    elif changed == "authority":
        manifest["knowledge_promoted"] = True
    elif changed == "binding":
        manifest["binding"]["draft_sha256"] = "0" * 64
    elif changed == "basis":
        manifest["basis_sha256"] = "0" * 64
    elif changed == "answers":
        manifest["answers"][0]["answer_evidence_refs"] = ["K1"]
    elif changed == "route":
        manifest["playbook"]["route_id"] = "03-web-attack"
    elif changed == "path":
        manifest["playbook"]["path"] = module.ORIGINAL_PLAYBOOK_PATH
    elif changed == "artifact_path":
        manifest["source_artifacts"][0]["path"] = "../private-source.json"
    elif changed == "previous_evidence":
        manifest["answers"][0]["evidence_ids"] = ["EV-INTEL-014"]
    elif changed == "previous_route":
        manifest["playbook"]["route_id"] = "03-web-reviewed-questions"
    else:
        manifest["review"]["principal_trust"] = "AUTHENTICATED_HUMAN"
    publish()
    assert load(bound) is None


def test_sha_drift_pending_pin_missing_or_oversize_file_never_loads(bound, monkeypatch):
    _, _, _, _, path, publish, _ = bound
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    assert load(bound) is None
    publish()
    monkeypatch.setattr(module, "MANIFEST_SHA256", "PENDING_REVIEW")
    assert load(bound) is None
    publish(raw=b" " * 65537)
    assert load(bound) is None
    path.unlink()
    assert load(bound) is None


def test_duplicate_json_keys_are_rejected_even_if_expected_sha_matches(bound):
    publish = bound[5]
    publish(raw=b'{"schema_version":1,"schema_version":1}')
    assert load(bound) is None


def test_supplement_hash_drift_is_unavailable_not_applied_candidate(bound, monkeypatch):
    monkeypatch.setattr(module, "read_playbook", lambda _: (b"SYNTHETIC changed", "0" * 64))
    assert load(bound) is None
    assert bound[0]["candidates"][0]["applied"] is False


def test_markdown_preserves_exact_existing_prefix_and_exposes_separate_scope(bound):
    note = load(bound)
    original = "# 原 source report\n\nExisting native draft and FAIL history.\n\n"
    report = module.append_reviewed_answers_markdown(original, note)
    assert report.startswith(original)
    assert "검토한 조사 답과 플레이북 보충자료" in report
    assert "PROPOSAL_ONLY / applied=false" in report
    assert "미확인" in report and "새 탐지·현재 침해·운영 조치 승인" in report
    assert f"/api/console/playbooks/{module.PLAYBOOK_ROUTE}?sha256=" in report
    assert module.append_reviewed_answers_markdown(original, None) == original
