"""Synthetic policy/cache/feedback contracts; no native inference or live source."""

from __future__ import annotations

from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace

import pytest
import test_auth_briefing_summary_shell as auth_shell
import test_auth_observation_briefing as auth_fixture
import test_observation_improvements as feedback_fixture
import test_observation_source_grounding_shell as shell_fixture
from test_observation_briefing import synthetic_result
from test_observation_intelligence import asset, build, case, work

import analyzer.ai.observation_briefing as model
from dashboard.case_ai_review import canonical_draft_sha256
from dashboard.case_briefing import CaseBriefingError, append_briefing_markdown
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService

feedback_system = feedback_fixture.system


@pytest.fixture
def controller_factory(tmp_path, monkeypatch):
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))
    calls = []

    def generate(_self, _provider, prepared):
        calls.append(deepcopy(prepared))
        result = synthetic_result(prepared)
        if "auth_grounding" in prepared["context"]:
            result["briefing"] = auth_fixture.output(prepared)
        return result

    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", generate)
    selected = work()
    historical = [case("historical-one", "2026-11-26T10:53:43Z"),
                  case("historical-two", "2026-11-25T10:53:43Z"),
                  case("historical-three", "2026-11-24T10:53:43Z")]
    registered = asset()
    registered["soc_cases"] = [{"case_id": row["id"], "origin": "HISTORICAL_MEASURED"}
                               for row in historical]

    def create(*, authentication=False, directory=None, enabled=True):
        directory = directory or tmp_path / ("auth" if authentication else "observation")
        directory.mkdir(exist_ok=True)
        intelligence = auth_fixture.intelligence() if authentication else build(selected, details=[registered], cases=historical)
        provider = (lambda: nullcontext(object())) if enabled else None
        controller = ObservationBriefingController(
            work_loader=lambda _id: selected, intelligence_loader=lambda _id: deepcopy(intelligence),
            review_directory=directory, provider_session=provider,
        )
        return controller, selected, intelligence, calls, directory

    return create


def review(controller, selected, draft):
    return controller.review(selected["work_id"], SimpleNamespace(
        draft_sha256=draft["draft_sha256"], decision="ACCEPT", reviewer="Synthetic local reviewer",
        reason="합성 정책별 캐시 보존 시험의 로컬 검토입니다.", corrected_summary=None,
        previous_review_id=None,
    ))


def generate_with_policy(controller, selected, monkeypatch, policy):
    service, _ = controller._service(selected["work_id"])
    with monkeypatch.context() as patch:
        patch.setattr(service, "_new_generation_policy", lambda: policy)
        return controller.generate(selected["work_id"])


def test_new_explicit_non_auth_generation_uses_v2_and_preserves_full_prepared_references(controller_factory):
    controller, selected, intelligence, calls, _ = controller_factory()
    before = deepcopy(intelligence)
    # Read-only/no-head preparation remains the exact unselected legacy mode.
    service, _ = controller._service(selected["work_id"])
    legacy = model.prepare_observation_briefing(intelligence, reviewed_knowledge=[])
    assert service._prepare(selected["context"]["subject_id"]) == legacy
    envelope = controller.generate(selected["work_id"])
    draft = envelope["briefing_draft"]
    assert len(calls) == 1
    assert calls[0]["context"]["observation_grounding"]["policy"] == model.OBS_SOURCE_GROUNDING_V2
    assert draft["context_summary"]["grounding_policy"] == draft["model_info"]["grounding_policy"] == model.OBS_SOURCE_GROUNDING_V2
    expected = model.v2_input_reference_scope(draft["references"])
    assert draft["context_summary"]["input_reference_scope"] == draft["model_info"]["input_reference_scope"] == expected
    assert expected["omitted_reference_ids"] == ["R2", "R3"]
    assert expected["prepared_references_preserved"] is True
    assert draft["references"] == calls[0]["references"]
    assert intelligence == before
    assert draft["source_origin"] == "NOT_VERIFIED" and draft["actions_created"] == 0


@pytest.mark.parametrize("authentication", [False, True])
def test_old_v1_and_auth_cache_keep_exact_policy_hash_review_and_report_bytes(controller_factory, monkeypatch, authentication):
    controller, selected, _intel, _calls, directory = controller_factory(authentication=authentication)
    policy = None if authentication else model.OBS_SOURCE_GROUNDING_V1
    generated = generate_with_policy(controller, selected, monkeypatch, policy)
    accepted = review(controller, selected, generated["briefing_draft"])
    draft = accepted["briefing_draft"]
    files = {path.name: path.read_bytes() for path in directory.iterdir() if path.is_file()}
    report = append_briefing_markdown("# 원 보고서\r\n", accepted)
    restored, _, _, restored_calls, _ = controller_factory(authentication=authentication, directory=directory, enabled=False)
    loaded = restored.get(selected["work_id"])
    assert loaded["briefing_draft"]["draft_sha256"] == draft["draft_sha256"]
    assert loaded["briefing_draft"]["input_sha256"] == draft["input_sha256"]
    assert loaded["briefing_draft"]["review"] == draft["review"]
    assert loaded["briefing_draft"]["review_status"] == "ACCEPTED"
    assert append_briefing_markdown("# 원 보고서\r\n", loaded).encode() == report.encode()
    assert files == {path.name: path.read_bytes() for path in directory.iterdir() if path.is_file()}
    assert "input_reference_scope" not in loaded["briefing_draft"]["context_summary"]
    assert len(restored_calls) == 1
    if authentication:
        assert "grounding_policy" not in draft["context_summary"]
        assert "grounding_policy" not in draft["model_info"]
    else:
        assert draft["context_summary"]["grounding_policy"] == model.OBS_SOURCE_GROUNDING_V1


def test_v2_cache_reopens_in_v2_and_report_distinguishes_transmitted_from_retained(controller_factory):
    controller, selected, _intel, calls, directory = controller_factory()
    original = controller.generate(selected["work_id"])
    draft = original["briefing_draft"]
    restored, _, _, _, _ = controller_factory(directory=directory, enabled=False)
    loaded = restored.get(selected["work_id"])
    assert loaded["briefing_draft"]["input_sha256"] == draft["input_sha256"]
    assert loaded["briefing_draft"]["draft_sha256"] == draft["draft_sha256"]
    assert len(calls) == 1
    report = append_briefing_markdown("# 기존\r\n", loaded)
    assert "두 조사 질문은 모델이 작성" in report
    assert "보존한 전체 근거와 검토 참고 맥락" in report
    assert "이번 모델 전송에 포함한 근거 ID: O1, A1, R1" in report
    assert "이번 전송에서 생략한 근거 ID: R2, R3" in report
    assert "보존 맥락만 · 이번 전송 생략" in report


@pytest.mark.parametrize("change", ["mismatch", "unknown", "missing", "method", "scope"])
def test_canonical_resigned_cache_with_false_policy_markers_is_rejected(controller_factory, change):
    controller, selected, _intel, _calls, _directory = controller_factory()
    draft = deepcopy(controller.generate(selected["work_id"])["briefing_draft"])
    summary, info = draft["context_summary"], draft["model_info"]
    if change == "mismatch":
        summary["grounding_policy"] = model.OBS_SOURCE_GROUNDING_V1
    elif change == "unknown":
        summary["grounding_policy"] = info["grounding_policy"] = "OBS_SOURCE_GROUNDING_V99"
    elif change == "missing":
        del summary["grounding_policy"]
        del info["grounding_policy"]
    elif change == "method":
        summary["summary_method"] = "MODEL_FREE_FACT_ASSERTION"
    else:
        scope = deepcopy(summary["input_reference_scope"])
        scope["included_reference_ids"].append("R2")
        scope["omitted_reference_ids"].remove("R2")
        summary["input_reference_scope"] = info["input_reference_scope"] = scope
    draft["draft_sha256"] = canonical_draft_sha256(draft, allowed_case_ids={draft["case_id"]})
    service, _ = controller._service(selected["work_id"])
    service.cache = SimpleNamespace(load=lambda: draft)
    with pytest.raises(CaseBriefingError, match="OBSERVATION_CACHED_GROUNDING_POLICY_INVALID"):
        service._cached_grounding_policy()


def test_completed_v2_failure_cannot_fall_back_to_an_old_v1_accept(controller_factory, monkeypatch):
    controller, selected, _intel, _calls, directory = controller_factory()
    generated = generate_with_policy(controller, selected, monkeypatch, model.OBS_SOURCE_GROUNDING_V1)
    review(controller, selected, generated["briefing_draft"])
    preserved = {path.name: path.read_bytes() for path in directory.iterdir()
                 if path.name.endswith((".draft.json", "-reviews.json"))}

    def failed(_self, _provider, prepared):
        assert prepared["context"]["observation_grounding"]["policy"] == model.OBS_SOURCE_GROUNDING_V2
        raise model.BriefingUnavailable("SYNTHETIC_V2_COMPLETED_OUTPUT_REJECTED")

    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", failed)
    with pytest.raises(model.BriefingUnavailable):
        controller.generate(selected["work_id"])
    loaded = controller.get(selected["work_id"])
    assert loaded["briefing_draft"] is None and loaded["error"] == "OBSERVATION_PREVIOUS_GENERATION_FAILED"
    assert controller.accepted_questions(selected["work_id"]) is None
    assert preserved == {path.name: path.read_bytes() for path in directory.iterdir()
                         if path.name.endswith((".draft.json", "-reviews.json"))}
    service, _ = controller._service(selected["work_id"])
    assert service.cache._state()["status"] == "FAILED"


@pytest.fixture
def legacy_feedback(monkeypatch, request):
    original = ObservationBriefingService._new_generation_policy
    monkeypatch.setattr(ObservationBriefingService, "_new_generation_policy", lambda _self: model.OBS_SOURCE_GROUNDING_V1)
    system = request.getfixturevalue("feedback_system")
    monkeypatch.setattr(ObservationBriefingService, "_new_generation_policy", original)
    return system


def test_preexisting_v1_accepted_questions_still_support_the_same_feedback_basis(legacy_feedback):
    system = legacy_feedback
    draft = system.controller.get(system.work["work_id"])["briefing_draft"]
    assert draft["context_summary"]["grounding_policy"] == model.OBS_SOURCE_GROUNDING_V1
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "AVAILABLE" and current["candidate_writable"] is True
    candidate = feedback_fixture.create(system)["candidates"][0]["record"]
    assert candidate["draft_sha256"] == draft["draft_sha256"]
    assert candidate["input_sha256"] == draft["input_sha256"]
    assert candidate["status"] == "PROPOSAL_ONLY" and candidate["applied"] is False
    assert candidate["actions_created"] == 0 and candidate["incident_verdict"] == "UNRESOLVED"


def ui_v2():
    record, intelligence, envelope = shell_fixture.sample()
    draft = envelope["briefing_draft"]
    scope = model.v2_input_reference_scope(draft["references"])
    draft["context_summary"].update(grounding_policy=model.OBS_SOURCE_GROUNDING_V2,
                                    input_reference_scope=deepcopy(scope))
    draft["model_info"].update(grounding_policy=model.OBS_SOURCE_GROUNDING_V2,
                               input_reference_scope=deepcopy(scope))
    return record, intelligence, envelope


@pytest.mark.skipif(shell_fixture.BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")
def test_v2_ui_labels_actual_transmission_separately_from_retained_context():
    record, intelligence, envelope = ui_v2()
    result = shell_fixture.BASE["run"]("read", record=record, responses=[
        shell_fixture.BASE["ok"](intelligence), shell_fixture.BASE["ok"](envelope),
    ])
    content = shell_fixture.BASE["text"](result["panel"])
    assert result["view"]["ai"]["data"]["draft"] == envelope["briefing_draft"]
    assert "원천 필드로 정리한 관측 요약" in content and "모델이 작성한 두 조사 질문" in content
    assert "이번 전송 포함: O1 · A1 · R1 / 준비본에만 보존: K1" in content
    assert "준비본에 보존한 맥락 · 이번 모델 전송에서는 생략" in content
    assert model.OBS_SOURCE_GROUNDING_V2 in content


@pytest.mark.skipif(shell_fixture.BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")
@pytest.mark.parametrize("change", ["mismatched_policy", "false_scope", "scope_on_v1"])
def test_ui_does_not_display_mismatched_policy_or_false_transmission_claim(change):
    record, intelligence, envelope = ui_v2()
    draft = envelope["briefing_draft"]
    if change == "mismatched_policy":
        draft["model_info"]["grounding_policy"] = model.OBS_SOURCE_GROUNDING_V1
    elif change == "false_scope":
        for value in (draft["model_info"], draft["context_summary"]):
            value["input_reference_scope"]["included_reference_ids"].append("K1")
            value["input_reference_scope"]["omitted_reference_ids"] = []
    else:
        draft["model_info"]["grounding_policy"] = draft["context_summary"]["grounding_policy"] = model.OBS_SOURCE_GROUNDING_V1
    result = shell_fixture.BASE["run"]("read", record=record, responses=[
        shell_fixture.BASE["ok"](intelligence), shell_fixture.BASE["ok"](envelope),
    ])
    assert result["view"]["ai"]["data"] is None
    assert result["work"] == record["detail"]
    assert [request["method"] for request in result["requests"]] == ["GET", "GET"]


@pytest.mark.skipif(shell_fixture.BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")
@pytest.mark.parametrize("reason,valid", [("QUESTION_ENDING_INVALID", True), ("QUESTION_FOREIGN_SCRIPT_INVALID", True),
                                        ("REASON_SANITIZER_REJECTED", True), ("PRIVATE_DYNAMIC_DETAIL", False)])
def test_optional_question_diagnostic_uses_fixed_scope_and_never_reflects_model_text(reason, valid):
    record, intelligence, _ = shell_fixture.sample()
    failure = auth_shell.rejected_output()
    metadata = failure["body"]["generation_observation"]
    metadata["question_diagnostic"] = {
        "schema_version": 1, "scope": "OBSERVATION_QUESTION_VALIDATION_ONLY",
        "question_slot": "CONTEXT_QUESTION", "reason_code": reason,
    }
    metadata["reason_code"] = "OBSERVATION_V2_CONTEXT_QUESTION_" + reason
    result = shell_fixture.BASE["run"]("generate", record=record, responses=[
        shell_fixture.BASE["ok"](intelligence),
        shell_fixture.BASE["ok"](shell_fixture.BASE["briefing"](record, intelligence, draft=False)), failure,
    ])
    content = shell_fixture.BASE["text"](result["panel"])
    assert ("첫째 조사 질문의 형식·근거 역할을 확인하지 못했습니다" in content) is valid
    assert "PRIVATE_DYNAMIC_DETAIL" not in content and "PRIVATE_PAYLOAD_MUST_NOT_RENDER" not in content
    assert result["view"]["ai"]["data"] is None
    assert [request["method"] for request in result["requests"]] == ["GET", "GET", "POST"]
