"""Reviewed retained-observation answers -> immutable local proposals only.

The server selects every loader, storage scope and fixed playbook. A local
ACCEPT and saved answers never approve source provenance, an incident verdict,
knowledge publication, a detection change or an operational action. No model or
source service is called here; briefing_loader re-admits its existing draft.
"""
from __future__ import annotations

import json
import re
import threading
import uuid

from analyzer.ai.observation_briefing import (
    OBS_SOURCE_GROUNDING_V1,
    OBS_SOURCE_GROUNDING_V2,
    READ_ONLY_RECORD_INQUIRY_V1,
    prepare_observation_briefing,
    v2_input_reference_scope,
    validate_observation_briefing,
)
from analyzer.ai.plan_reason_basis import CONTRACT as GROUNDED_CONTRACT
from analyzer.ai.plan_reason_basis import METHOD as REASON_METHOD
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
)
from analyzer.ai.record_plan_selection import CHOICE_CONTRACT as PLAN_CHOICE_CONTRACT
from analyzer.ai.record_plan_selection import CONTRACT as PLAN_SELECTION_CONTRACT
from dashboard.case_ai_review import _digest, _encode, canonical_draft_sha256
from dashboard.case_feedback import (
    CaseFeedbackStore,
    FeedbackConflict,
    FeedbackUnavailable,
    _need,
    _review_binding,
    _safe_text,
    _sha,
)
from dashboard.case_improvements import read_playbook
from dashboard.investigation_checklist import admit_basis, validate_stored
from dashboard.investigation_work import STATUSES, _context, _work_id

PLAYBOOK_PATH = "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md"
PLAYBOOK_ROUTE = "04-observation-reviewed-followup"
SCOPE = "OBSERVATION_INVESTIGATION_FEEDBACK_ONLY"
_ANSWER_KEYS = {"question_id", "status", "answer", "answer_evidence_refs"}
_BASIS_KEYS = {
    "work_id", "work_revision", "observation_id", "source_context_sha256", "intelligence_context_sha256",
    "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_id", "review_entry_sha256", "reviewer",
    "reviewer_trust", "question_basis_sha256", "answers_sha256", "references_sha256", "questions", "playbook",
}
_BOUND_KEYS = _BASIS_KEYS | {
    "schema_version", "scope", "source_origin", "basis_sha256", "kind", "status", "applied", "lesson",
    "proposed_change", "expected_result", "actions_created", "approval_requests", "case_verdict_changed",
    "knowledge_promoted", "counts_as_accepted_alert", "incident_verdict",
}


def _clone(value):
    return json.loads(_encode(value))


def _scope(values):
    _need(type(values) in (tuple, list, set, frozenset) and 1 <= len(values) <= 128 and
          all(type(value) is str and re.fullmatch(r"obs-[a-f0-9]{64}", value) for value in values),
          "OBSERVATION_FEEDBACK_EXPLICIT_SCOPE_REQUIRED")
    result = frozenset(values)
    _need(len(result) == len(values), "OBSERVATION_FEEDBACK_EXPLICIT_SCOPE_REQUIRED")
    return result


def _answers_sha(items):
    return _digest([{key: item[key] for key in _ANSWER_KEYS} for item in items])


def _binding(value):
    return {"case_id": value["observation_id"], "source_sha256": value["source_context_sha256"],
            **{key: value[key] for key in ("draft_sha256", "input_sha256", "runtime_proof_sha256",
                                         "review_id", "review_entry_sha256")}}


def _saved_questions(value):
    """Reuse the checklist validator, including the exact native question IDs."""
    context = {"subject_type": "observation", "subject_id": value["observation_id"],
               "origin": "unverified", "source_origin": "NOT_VERIFIED",
               "source_context_sha256": value["source_context_sha256"],
               "evidence_refs": [value["observation_id"]], "signals": [],
               "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                                "incident_verdict": "UNRESOLVED"}}
    return validate_stored({"schema_version": 1, "source_context_sha256": value["source_context_sha256"],
                            "basis_sha256": value["question_basis_sha256"], "binding": _binding(value),
                            "items": value["questions"]}, context)


def _validate_bound(value, allowed_ids):
    """Exact new format; the inherited store retains its original FS checks."""
    try:
        _need(type(value) is dict and set(value) == _BOUND_KEYS and
              type(value["schema_version"]) is int and value["schema_version"] == 1 and
              value["scope"] == "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE" and
              value["source_origin"] == "NOT_VERIFIED" and value["observation_id"] in allowed_ids and
              value["kind"] == "PLAYBOOK_UPDATE" and value["status"] == "PROPOSAL_ONLY" and
              value["applied"] is False and value["case_verdict_changed"] is False and
              value["knowledge_promoted"] is False and value["counts_as_accepted_alert"] is False and
              value["incident_verdict"] == "UNRESOLVED" and
              type(value["actions_created"]) is int and value["actions_created"] == 0 and
              value["approval_requests"] == [] and value["reviewer_trust"] == "LOCAL_SELF_REPORTED")
        _work_id(value["work_id"])
        _need(type(value["work_revision"]) is int and 1 <= value["work_revision"] <= 2**31 - 1)
        for key in ("basis_sha256", "source_context_sha256", "intelligence_context_sha256", "draft_sha256",
                    "input_sha256", "runtime_proof_sha256", "review_entry_sha256", "question_basis_sha256",
                    "answers_sha256", "references_sha256"):
            _sha(value[key])
        parsed = uuid.UUID(value["review_id"])
        _need(parsed.version == 4 and str(parsed) == value["review_id"])
        for key, maximum in (("reviewer", 80), ("lesson", 2000), ("proposed_change", 2000), ("expected_result", 2000)):
            _need(_safe_text(value[key], maximum) == value[key])
        _need(type(value["playbook"]) is dict and set(value["playbook"]) == {"path", "sha256", "route_id"} and
              value["playbook"]["path"] == PLAYBOOK_PATH and value["playbook"]["route_id"] == PLAYBOOK_ROUTE)
        _sha(value["playbook"]["sha256"])
        items = _saved_questions(value)["items"]
        _need(len(items) == 2 and all(item["status"] in {"UNKNOWN", "EVIDENCE_RECORDED"} and item["answer"]
                                      for item in items), "OBSERVATION_FEEDBACK_RECORDED_ANSWERS_REQUIRED")
        _need(value["answers_sha256"] == _answers_sha(items) and
              value["basis_sha256"] == _digest({key: value[key] for key in _BASIS_KEYS}),
              "OBSERVATION_FEEDBACK_BINDING_CHANGED")
    except (KeyError, TypeError, ValueError, AttributeError):
        raise FeedbackUnavailable("OBSERVATION_FEEDBACK_RECORD_INVALID") from None


class ObservationFeedbackStore(CaseFeedbackStore):
    """Explicit observation scope using the same bounded create-only storage."""

    _bound_keys = _BOUND_KEYS

    def __init__(self, directory, *, allowed_observation_ids):
        super().__init__(directory, allowed_case_ids=allowed_observation_ids)

    def _admit_scope(self, value):
        return _scope(value)

    def _validate_payload(self, payload):
        _validate_bound(payload, self._case_ids)

    def _record_subject(self, record):
        return record["observation_id"]

    @property
    def allowed_observation_ids(self):
        return self._case_ids

    def list(self, observation_id=None):
        return super().list(observation_id)


class _BasisUnavailable(Exception):
    def __init__(self, status):
        self.status = status


def _require(value, status="STALE"):
    if not value:
        raise _BasisUnavailable(status)


class ObservationImprovementService:
    """Read current existing investigation contracts; create proposals explicitly."""

    def __init__(self, work_loader, intelligence_loader, briefing_loader, questions_loader, store=None):
        _need(all(callable(loader) for loader in (work_loader, intelligence_loader, briefing_loader, questions_loader)) and
              (store is None or type(store) is ObservationFeedbackStore), "OBSERVATION_FEEDBACK_SOURCES_REQUIRED")
        self.work_loader, self.intelligence_loader = work_loader, intelligence_loader
        self.briefing_loader, self.questions_loader, self.store = briefing_loader, questions_loader, store
        self._lock = threading.RLock()

    def _work(self, work_id):
        try:
            _work_id(work_id)
            work = _clone(self.work_loader(work_id))
            _need(type(work) is dict and work.get("work_id") == work_id and
                  type(work.get("revision")) is int and 1 <= work["revision"] <= 2**31 - 1 and
                  type(work.get("status")) is str and work["status"] in STATUSES and
                  type(work.get("actions_created")) is int and work["actions_created"] == 0 and
                  work.get("approval_requests") == [] and work.get("verdict_changed") is False and
                  work.get("case_verdict_changed") is False and work.get("knowledge_promoted") is False)
            context = _context(work["context"])
            _need(context["subject_type"] == "observation" and context["source_origin"] == "NOT_VERIFIED",
                  "OBSERVATION_FEEDBACK_WORK_REQUIRED")
            return work
        except Exception:  # noqa: BLE001 - Trusted loader failures never disclose local content.
            raise FeedbackUnavailable("OBSERVATION_FEEDBACK_WORK_UNAVAILABLE") from None

    def _basis(self, work, playbook):
        """No generation or provider entry: consume the current controller GET."""
        work_id, revision, context = work["work_id"], work["revision"], work["context"]
        oid, source = context["subject_id"], context["source_context_sha256"]
        intelligence, envelope = self.intelligence_loader(work_id), self.briefing_loader(work_id)
        _require(type(intelligence) is dict and intelligence.get("scope") == "OBSERVATION_INVESTIGATION_INTELLIGENCE_ONLY" and
                 intelligence.get("work_id") == work_id and intelligence.get("work_revision") == revision and
                 intelligence.get("observation_id") == oid and intelligence.get("observation_context_sha256") == source and
                 intelligence.get("source_review") == "NOT_VERIFIED" and intelligence.get("counts_as_accepted_alert") is False and
                 intelligence.get("incident_verdict") == "UNRESOLVED" and intelligence.get("model_calls") == 0 and
                 intelligence.get("actions_created") == 0 and intelligence.get("approval_requests") == [])
        _require(type(envelope) is dict and envelope.get("work_id") == work_id and envelope.get("work_revision") == revision and
                 envelope.get("source_context_sha256") == source and envelope.get("source_origin") == "NOT_VERIFIED" and
                 envelope.get("intelligence_context_sha256") == intelligence.get("context_sha256") and
                 envelope.get("actions_created") == 0 and envelope.get("approval_requests") == [])
        draft = envelope.get("briefing_draft")
        _require(type(draft) is dict and envelope.get("status") == "draft", "NOT_ACCEPTED")
        _require(draft.get("review_status") == "ACCEPTED" and type(draft.get("review")) is dict and
                 draft["review"].get("decision") == "ACCEPT", "NOT_ACCEPTED")
        _require(draft.get("kind") == "AI_OBSERVATION_INVESTIGATION_BRIEFING" and draft.get("work_id") == work_id and
                 draft.get("case_id") == oid and draft.get("source_origin") == "NOT_VERIFIED" and
                 draft.get("source_context_sha256") == source and draft.get("intelligence_context_sha256") == intelligence["context_sha256"] and
                 draft.get("model_executed") is True and draft.get("actions_created") == 0 and
                 draft.get("approval_requests") == [] and draft.get("global_gates") == "BLOCKED")
        _require(draft.get("draft_sha256") == canonical_draft_sha256(draft, allowed_case_ids={oid}))
        proof, info = draft["runtime_identity"], draft["model_info"]
        _require(type(proof) is dict and type(info) is dict and info.get("model_executed") is True and
                 info.get("is_mock") is False and info.get("runtime_identity") == proof and
                 info.get("input_sha256") == draft["input_sha256"] and all(proof.get(key) == value for key, value in {
                     "model_name": MODEL, "server_version": VERSION, "executable_sha256": EXE_SHA256,
                     "model_manifest_sha256": MANIFEST_SHA256, "approved_lock_sha256": APPROVED_LOCK_SHA256,
                     "model_identity_verified": True}.items()))
        _sha(proof["proof_sha256"])
        references = draft["references"]
        summary = draft.get("context_summary", {})
        _require(type(summary) is dict)
        context_policy, model_policy = summary.get("grounding_policy"), info.get("grounding_policy")
        options = {}
        if context_policy is not None or model_policy is not None:
            # The already canonical-verified, provider-bound draft chooses its
            # preparation contract; this never grants a new current review.
            _require(type(context_policy) is str and context_policy in {OBS_SOURCE_GROUNDING_V1, OBS_SOURCE_GROUNDING_V2} and model_policy == context_policy and
                     intelligence["observation"].get("source_scope") != "MANAGER_SSH_AUTH_METADATA_ONLY" and
                     summary.get("summary_method") == "SOURCE_DERIVED_SELECTION" and
                     summary.get("questions_method") == ("MODEL_SELECTED_PLANS_AND_REASON_BASIS" if summary.get("question_contract") == GROUNDED_CONTRACT else "MODEL_SELECTED_APPLICATION_QUESTIONS" if summary.get("question_contract") == PLAN_CHOICE_CONTRACT else "MODEL_GENERATED_READ_ONLY_QUESTIONS") and
                     "context_question_method" not in summary and
                     info.get("wire_format") == "COMPACT_SOURCE_IDS" and info.get("summary_mode") == "SOURCE_FACT_ID_SELECTION" and
                     info.get("questions_mode") == ("SELECTED_APP_PLAN_AND_BASIS" if summary.get("question_contract") == GROUNDED_CONTRACT else "SELECTED_APP_PLAN_MODEL_REASON" if summary.get("question_contract") == PLAN_CHOICE_CONTRACT else "GENERATED_READ_ONLY_QUESTIONS") and
                     info.get("output_adapter") == "SOURCE_ID_PROJECTION_NO_TEXT_REWRITE")
            options["grounding_policy"] = context_policy
            if context_policy == OBS_SOURCE_GROUNDING_V2:
                _require(summary.get("input_reference_scope") == info.get("input_reference_scope") ==
                         v2_input_reference_scope(references))
            else:
                _require("input_reference_scope" not in summary and "input_reference_scope" not in info)
        else:
            _require(info.get("wire_format") != "COMPACT_SOURCE_IDS" and
                     info.get("summary_mode") != "SOURCE_FACT_ID_SELECTION" and
                     summary.get("questions_method") != "MODEL_GENERATED_READ_ONLY_QUESTIONS" and
                     "input_reference_scope" not in summary and "input_reference_scope" not in info)
        if "question_contract" in summary or "question_contract" in info:
            _require(context_policy == OBS_SOURCE_GROUNDING_V2 and
                     summary.get("question_contract") == info.get("question_contract") and info["question_contract"] in {READ_ONLY_RECORD_INQUIRY_V1, PLAN_SELECTION_CONTRACT, PLAN_CHOICE_CONTRACT, GROUNDED_CONTRACT})
            if summary["question_contract"] == GROUNDED_CONTRACT:
                _require(summary.get("reason_rendering") == info.get("reason_rendering") == REASON_METHOD)
            options["question_contract"] = summary["question_contract"]
        prepared = prepare_observation_briefing(intelligence, reviewed_knowledge=[
            ref for ref in references if ref.get("kind") == "REVIEWED_KNOWLEDGE"], **options)
        _require(prepared["references"] == references and prepared["input_sha256"] == draft["input_sha256"])
        validate_observation_briefing(draft["briefing"], prepared)
        review = _review_binding(draft["review"], case_id=oid, draft_sha256=draft["draft_sha256"],
                                 input_sha256=draft["input_sha256"], runtime_proof_sha256=proof["proof_sha256"])
        native = {"binding": {"case_id": oid, "source_sha256": source, "draft_sha256": draft["draft_sha256"],
                              "input_sha256": draft["input_sha256"], "runtime_proof_sha256": proof["proof_sha256"],
                              "review_id": review["review_id"], "review_entry_sha256": review["review_entry_sha256"]},
                  "questions": draft["briefing"]["questions"]}
        admitted = admit_basis(native, source, oid)
        _require(type(work.get("investigation_checklist")) is dict)
        saved = validate_stored(work["investigation_checklist"], context)
        _require(saved["basis_sha256"] == admitted["basis_sha256"] and saved["binding"] == admitted["binding"])
        current = self.questions_loader(work_id)
        _require(type(current) is dict and current.get("scope") == "LOCAL_INVESTIGATION_WORK_ONLY" and
                 current.get("work_id") == work_id and current.get("work_revision") == revision and
                 current.get("source_context_sha256") == source)
        authority, checklist = current.get("authority"), current.get("checklist")
        _require(type(authority) is dict and authority.get("principal_trust") == "LOCAL_SELF_REPORTED" and
                 authority.get("scope") == "INVESTIGATION_WORK_ONLY" and authority.get("actions_created") == 0 and
                 authority.get("approval_requests") == [] and authority.get("case_verdict_changed") is False and
                 authority.get("knowledge_promoted") is False)
        _require(type(checklist) is dict and checklist.get("status") == "AVAILABLE" and
                 checklist.get("basis_sha256") == saved["basis_sha256"] and checklist.get("binding") == saved["binding"] and
                 checklist.get("items") == saved["items"])
        items = saved["items"]
        _require(len(items) == 2 and all(item["status"] in {"UNKNOWN", "EVIDENCE_RECORDED"} and item["answer"] for item in items))
        basis = {"work_id": work_id, "work_revision": revision, "observation_id": oid,
                 "source_context_sha256": source, "intelligence_context_sha256": intelligence["context_sha256"],
                 "draft_sha256": draft["draft_sha256"], "input_sha256": draft["input_sha256"],
                 "runtime_proof_sha256": proof["proof_sha256"], **review,
                 "question_basis_sha256": saved["basis_sha256"], "answers_sha256": _answers_sha(items),
                 "references_sha256": _digest(references), "questions": items, "playbook": playbook}
        return {**basis, "basis_sha256": _digest(basis)}

    def get(self, work_id):
        work = self._work(work_id)
        context = work["context"]
        questions, basis, rows, status = [], None, [], "UNAVAILABLE"
        playbook = {"path": PLAYBOOK_PATH, "route_id": PLAYBOOK_ROUTE, "sha256": None}
        try:
            if work.get("investigation_checklist") is not None:
                questions = validate_stored(work["investigation_checklist"], context)["items"]
            _, playbook["sha256"] = read_playbook(PLAYBOOK_PATH)
            basis = self._basis(work, playbook)
            status = "AVAILABLE" if self.store is not None else "NOT_CONFIGURED"
        except _BasisUnavailable as error:
            status = error.status
        except Exception:  # noqa: BLE001 - Optional current sources fail closed with a fixed status.
            status = "UNAVAILABLE"
        try:
            latest = self._work(work_id)
            if (latest["revision"] != work["revision"] or latest["context"] != context or
                    latest.get("investigation_checklist") != work.get("investigation_checklist") or
                    latest["status"] != work["status"]):
                basis, status = None, "STALE"
        except FeedbackUnavailable:
            basis, status = None, "UNAVAILABLE"
        if self.store is not None:
            try:
                rows = [row for row in self.store.list(context["subject_id"]) if row["work_id"] == work_id]
            except FeedbackUnavailable:
                status = "UNAVAILABLE"
        candidates = []
        for record in rows:
            current = basis is not None and record["basis_sha256"] == basis["basis_sha256"] and all(
                record[key] == basis[key] for key in _BASIS_KEYS)
            binding_status = "CURRENT" if current else "UNAVAILABLE" if status == "UNAVAILABLE" else "STALE"
            candidates.append({"record": record, "binding_status": binding_status})
        writable = status == "AVAILABLE" and work["status"] != "CLOSED"
        return _clone({"schema_version": 1, "scope": SCOPE, "work_id": work_id, "work_revision": work["revision"],
                       "observation_id": context["subject_id"], "source_context_sha256": context["source_context_sha256"],
                       "source_origin": "NOT_VERIFIED", "basis_status": status,
                       "basis_sha256": basis["basis_sha256"] if basis is not None else None,
                       "candidate_writable": writable, "allowed_kinds": ["PLAYBOOK_UPDATE"] if writable else [],
                       "candidates": candidates, "questions": questions, "playbook": playbook,
                       "actions_created": 0, "approval_requests": []})

    def create(self, work_id, *, expected_revision, basis_sha256, kind):
        _need(type(expected_revision) is int and 1 <= expected_revision <= 2**31 - 1 and kind == "PLAYBOOK_UPDATE",
              "OBSERVATION_FEEDBACK_REQUEST_INVALID")
        _sha(basis_sha256)
        with self._lock:
            before = self.get(work_id)
            if before["work_revision"] != expected_revision or before["basis_sha256"] != basis_sha256:
                raise FeedbackConflict("OBSERVATION_FEEDBACK_CURRENT_BASIS_CHANGED")
            _need(before["candidate_writable"] and self.store is not None, "OBSERVATION_FEEDBACK_NOT_WRITABLE")
            work = self._work(work_id)
            try:
                _, playbook_sha = read_playbook(PLAYBOOK_PATH)
                basis = self._basis(work, {"path": PLAYBOOK_PATH, "route_id": PLAYBOOK_ROUTE, "sha256": playbook_sha})
            except Exception:  # noqa: BLE001 - A concurrent source failure cannot authorize a write.
                raise FeedbackConflict("OBSERVATION_FEEDBACK_CURRENT_BASIS_CHANGED") from None
            if work["revision"] != expected_revision or work["status"] == "CLOSED" or basis["basis_sha256"] != basis_sha256:
                raise FeedbackConflict("OBSERVATION_FEEDBACK_CURRENT_BASIS_CHANGED")
            latest = self._work(work_id)
            if (latest["revision"] != work["revision"] or latest["context"] != work["context"] or
                    latest.get("investigation_checklist") != work.get("investigation_checklist") or
                    latest["status"] == "CLOSED"):
                raise FeedbackConflict("OBSERVATION_FEEDBACK_CURRENT_BASIS_CHANGED")
            payload = {"schema_version": 1, "scope": "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE",
                       "source_origin": "NOT_VERIFIED", **basis, "kind": "PLAYBOOK_UPDATE", "status": "PROPOSAL_ONLY",
                       "applied": False, "lesson": "보존된 미검토 수신 관측의 조사 답과 자산 신원·영향의 미확인을 구분한다.",
                       "proposed_change": "고정 조사 보충 절차에 이 업무의 채택된 질문 2개와 실제 저장 답·기존 근거 인용을 연결한다. "
                                          "미확인 답은 미확인으로 보존하며 새 원천 실측·침해 판정·탐지 변경·조치 승인으로 전환하지 않는다.",
                       "expected_result": "후속 조사에서 관측 시각·명시적 자산 신원·제품/버전·영향 근거를 각각 대조하고, "
                                          "부족한 항목은 미확인으로 남긴다. 이는 향후 기준이며 개선 성공이나 운영 적용의 실측 결과가 아니다.",
                       "actions_created": 0, "approval_requests": [], "case_verdict_changed": False,
                       "knowledge_promoted": False, "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
            if work["context"]["native_facts"].get("canary_sha256") is not None:
                payload.update(
                    lesson="요청별 합성 Canary 출력 경계의 검사 분류와 실제 비밀 유출·서비스 침해의 근거를 구분한다.",
                    proposed_change="고정 조사 보충 절차에 이 업무의 채택 질문·저장 답·O1 인용을 연결한다. "
                        "Canary 해시·Manager 기록·모델 실행 감사 주장의 범위를 설명하고, 별도 HTTP 응답·실행 영수증·실제 영향 근거가 없으면 미확인으로 남긴다.",
                    expected_result="후속 조사에서 같은 요청의 출력 경계 검사와 실제 비밀 노출 여부를 별도로 판단한다. "
                        "자산·주소·제품/버전을 추정하지 않는다. 문서 개선 제안이며 탐지 변경·지식 승격·운영 적용·재시험 성공이 아니다.")
            elif work["context"]["native_facts"].get("observation", {}).get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY":
                payload.update(
                    lesson="유효한 SSH 인증 성공·실패 분류와 활동 의도·계정 탈취 판정을 구분한다. 상관 경보의 로그 빈도는 비밀번호 요청 횟수가 아니다.",
                    proposed_change="고정 조사 보충 절차에 채택된 질문 2개·저장 답·각 답의 기존 근거 인용을 연결한다. "
                        "동일 Manager ID·Agent·auth.log·sshd PID/메시지와 명시 실행 기록을 대조하고, 수집 사본·원천 메시지·독립 요청을 구분한다. "
                        "허가 시험의 BENIGN을 이유로 정확한 인증 실패를 FALSE_POSITIVE로 바꾸지 않는다. 근거 없는 답은 미확인으로 보존한다.",
                    expected_result="향후 같은 설정·고정 버전에서 정상 허용·단일 실패·반복 상관을 구분해 확인한다. "
                        "독립 실행 기록 없이는 시도 임계값·계정 탈취·현재 자산 신원을 확정하지 않는다. "
                        "계정 원문·암호를 복사하지 않으며 실제 변경 후 정상 오분류 감소와 필요한 탐지 유지의 결과는 별도 기록한다. "
                        "문서 개선 제안이며 운영 적용·조치 승인·재시험 성공이 아니다.")
            elif work["context"]["native_facts"].get("observation", {}).get("source_scope") == "MANAGER_WEB_ACCESS_METADATA_ONLY":
                payload.update(
                    lesson="정보성 HTTP 요청·응답 관측과 SQL 실행·서비스 침해의 판정을 구분한다. HTTP200은 실행·침해·차단 성공의 증거가 아니다.",
                    proposed_change="고정 조사 보충 절차에 채택된 질문 2개·저장 답·각 답의 기존 근거 인용을 연결한다. "
                        "동일 Manager ID·Agent·journald·명시 요청을 대조하며 실행 영향은 그 요청에 연결된 access/request ID·애플리케이션/DB 감사·프로세스 근거로 검토한다. "
                        "다른 요청의 로그를 대신 인용하지 않고 자료가 없으면 미확인으로 남긴다. 유효한 정보성 기록을 오탐으로 바꾸지 않는다.",
                    expected_result="향후 같은 method·응답 코드·서비스 설정의 무해 대조와 필요한 탐지 사례를 각각 비교한다. "
                        "미수집 PCAP/SID·원천 시각을 채우거나 새 시험을 과거 요청의 실행 증거로 소급하지 않는다. "
                        "문서 개선 제안이며 탐지 변경·운영 적용·조치 승인·재시험 성공이 아니다.")
            self.store.create(payload)
            after = self.get(work_id)
            if (after["work_revision"] != expected_revision or after["basis_sha256"] != basis_sha256 or
                    not after["candidate_writable"]):
                # Immutable history remains, visibly stale on the next GET.
                raise FeedbackConflict("OBSERVATION_FEEDBACK_CURRENT_BASIS_CHANGED")
            return after
