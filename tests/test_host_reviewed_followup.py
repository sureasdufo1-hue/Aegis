"""Synthetic end-to-end proposal contracts; no native model execution."""
from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace

import pytest
import test_observation_briefing as shared
from test_auth_observation_briefing import output as auth_output
from test_observation_intelligence import build, work

from dashboard.investigation_checklist import admit_basis, apply_responses, checklist_view
from dashboard.investigation_work_api import WorkConsole
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService
from dashboard.observation_improvements import (
    ObservationFeedbackStore,
    ObservationImprovementService,
)


@pytest.mark.parametrize("kind", ["auth", "web"])
def test_reviewed_host_answers_create_specific_proposal_without_reclassifying_or_applying(tmp_path, monkeypatch, kind):
    selected = work()
    selected.update(revision=5, status="WAITING", source_binding_status="UNAVAILABLE")
    native = {"source_scope": "MANAGER_WEB_ACCESS_METADATA_ONLY",
        "identity_basis": "MANAGER_EVENT_AND_SOURCE_IDENTITY", "manager_name": "soc-wazuh-manager",
        "manager_alert_id": "1795913999.1234", "agent_id": "002", "agent_name": "soc-victim",
        "agent_ip": "10.77.30.20", "rule_id": "100130", "native_level": 3,
        "location": "journald", "decoder": "soc-lab-python-http", "index": None, "document_id": None,
        "http_method": "HEAD", "http_status": 200, "src_ip": "10.77.20.20",
        "timestamp": None, "manager_timestamp": "2026-11-29T00:59:59Z",
        "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    if kind == "auth":
        native.update(source_scope="MANAGER_SSH_AUTH_METADATA_ONLY", rule_id="5760", native_level=5,
                      location="/var/log/auth.log", decoder="sshd", auth_outcome="FAILURE", user_ref=None,
                      outcome_authority="WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT")
        native.pop("http_method"); native.pop("http_status")
    selected["context"]["native_facts"]["observation"] = native
    reviews = tmp_path / "reviews"; reviews.mkdir()
    candidates = tmp_path / "candidates"; candidates.mkdir()
    original_output = shared.output
    def output(prepared):
        if kind != "auth":
            return original_output(prepared)
        value = auth_output(prepared)
        _, second = shared.model._choices(prepared["references"])
        value["questions"][1] = {"question": "R1 과거 사례와 O1 선택 관측의 시점 차이는 어떤 기록으로 구분하나요?",
            "reason": "과거 사례의 판정을 선택 관측의 사실로 옮기지 않기 위한 질문입니다.", "evidence_refs": second}
        return value
    monkeypatch.setattr(shared, "output", output)
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared",
                        lambda _self, _provider, prepared: shared.synthetic_result(prepared))
    load = lambda _wid: build(selected)
    controller = ObservationBriefingController(work_loader=lambda _wid: selected, intelligence_loader=load,
        review_directory=reviews, provider_session=lambda: nullcontext(object()))
    draft = controller.generate(selected["work_id"])["briefing_draft"]
    controller.review(selected["work_id"], SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT",
        reviewer="SYNTHETIC reviewer", reason="합성 계약 확인이며 원천 승인과 별개입니다.",
        corrected_summary=None, previous_review_id=None))
    basis = admit_basis(controller.accepted_questions(selected["work_id"]),
        selected["context"]["source_context_sha256"], selected["context"]["subject_id"])
    selected["investigation_checklist"] = apply_responses(basis, [
        {"question_id": q["question_id"], "status": "UNKNOWN", "answer": "사건 시점 연결 근거가 부족해 미확인입니다.",
         "answer_evidence_refs": []} for q in basis["items"]])
    def questions(_wid):
        current = admit_basis(controller.accepted_questions(selected["work_id"]),
            selected["context"]["source_context_sha256"], selected["context"]["subject_id"])
        return WorkConsole._questions_payload(selected, checklist_view(selected, current, retained_observation_current=True))
    store = ObservationFeedbackStore(candidates, allowed_observation_ids={selected["context"]["subject_id"]})
    service = ObservationImprovementService(lambda _wid: selected, load, controller.get, questions, store)
    before = deepcopy(selected); current = service.get(selected["work_id"])
    assert current["candidate_writable"] is True
    result = service.create(selected["work_id"], expected_revision=5, basis_sha256=current["basis_sha256"], kind="PLAYBOOK_UPDATE")
    record = result["candidates"][0]["record"]
    assert record["questions"] == selected["investigation_checklist"]["items"]
    if kind == "auth":
        assert "로그 빈도는 비밀번호 요청 횟수가 아니다" in record["lesson"]
        assert "FALSE_POSITIVE로 바꾸지 않는다" in record["proposed_change"]
        assert "계정 원문·암호를 복사하지" in record["expected_result"]
    else:
        assert "HTTP200은 실행·침해·차단 성공의 증거가 아니다" in record["lesson"]
        assert "다른 요청의 로그를 대신 인용하지" in record["proposed_change"]
        assert "과거 요청의 실행 증거로 소급하지" in record["expected_result"]
    assert record["status"] == "PROPOSAL_ONLY" and record["applied"] is False
    assert record["actions_created"] == 0 and record["approval_requests"] == []
    assert record["incident_verdict"] == "UNRESOLVED" and selected == before
    assert service.create(selected["work_id"], expected_revision=5, basis_sha256=current["basis_sha256"],
                          kind="PLAYBOOK_UPDATE")["candidates"] == result["candidates"]
    selected["revision"] += 1
    assert service.get(selected["work_id"])["candidates"][0]["binding_status"] == "STALE"
    assert store.list()[0] == record
