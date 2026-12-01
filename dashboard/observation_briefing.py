"""Observation AI over the existing draft/review contract and private local cache.

Only the CLI provides a running provider and an existing protected directory.
HTTP cannot start a model or choose a path. Cached proof is historical, never
evidence of a currently running model or reviewed source provenance.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import uuid
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from analyzer.ai.observation_briefing import (
    OBS_SOURCE_GROUNDING_V1,
    OBS_SOURCE_GROUNDING_V2,
    READ_ONLY_RECORD_INQUIRY_V1,
    generate_observation_briefing,
    preflight_observation_briefing_input,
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
from analyzer.ai.providers.ollama_provider import _strict_json
from analyzer.ai.rag.observation_publication import (
    DOCUMENT_ID,
    PUBLICATION_ID,
    PUBLICATION_SHA256,
    select_observation_publication,
)
from analyzer.ai.record_plan_selection import CHOICE_CONTRACT as PLAN_CHOICE_CONTRACT
from analyzer.ai.record_plan_selection import CONTRACT as PLAN_SELECTION_CONTRACT
from dashboard.case_ai_review import (
    CaseAIReviewStore,
    _identity,
    _plain,
    _same_named_fd,
    canonical_draft_sha256,
)
from dashboard.case_briefing import (
    CaseBriefingBusy,
    CaseBriefingChanged,
    CaseBriefingError,
    CaseBriefingService,
    _need,
)

MAX_CACHE_BYTES = 256 * 1024
# Durable ordering is not a lifetime model budget. Explicit CLI-owned request
# budgets remain authoritative across regenerations of changed inputs.
MAX_CACHE_SEQUENCE = 2**53 - 1
_UNSET = object()
KNOWLEDGE_SCOPE = "EXPLICIT_OBSERVATION_KNOWLEDGE_SELECTION_ONLY"


class _DraftCache:
    def __init__(self, directory, work_id, review_store):
        self.directory, self.work_id, self.guard = directory, work_id, review_store
        self.state = directory / (work_id + "-state.json")

    def _read(self, path):
        self.guard._check_parents()
        before = path.lstat()
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              0 < before.st_size <= MAX_CACHE_BYTES, "OBSERVATION_CACHE_FILE_INVALID")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno()); raw = stream.read(MAX_CACHE_BYTES + 1)
            after = os.fstat(stream.fileno())
        _need(_same_named_fd(before, opened) and _identity(opened) == _identity(after) and
              _same_named_fd(path.lstat(), after) and len(raw) == after.st_size, "OBSERVATION_CACHE_CHANGED")
        return _strict_json(raw.decode("utf8")), _identity(before)

    def _write(self, path, value, *, immutable=False, expected=_UNSET):
        self.guard._check_parents()
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        _need(len(raw) <= MAX_CACHE_BYTES, "OBSERVATION_CACHE_LIMIT")
        lock = path.with_name(path.name + ".lock")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock, flags, 0o600)
        except FileExistsError:
            raise CaseBriefingError("OBSERVATION_CACHE_BUSY") from None
        lock_info = os.fstat(fd); temporary = None; temporary_identity = None
        try:
            try:
                previous, prior_identity = self._read(path)
            except FileNotFoundError:
                previous, prior_identity = None, None
            if expected is not _UNSET and previous != expected:
                raise CaseBriefingChanged("OBSERVATION_KNOWLEDGE_SELECTION_CHANGED")
            if immutable and previous is not None:
                _need(previous == value, "OBSERVATION_CACHE_IMMUTABLE_COLLISION")
                return
            temporary = path.with_name(".obs-" + uuid.uuid4().hex + ".tmp")
            with os.fdopen(os.open(temporary, flags, 0o600), "wb") as stream:
                opened = os.fstat(stream.fileno()); temporary_identity = (opened.st_dev, opened.st_ino)
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            self.guard._check_parents()
            try:
                _, current = self._read(path)
            except FileNotFoundError:
                current = None
            _need(current == prior_identity, "OBSERVATION_CACHE_WRITE_RACE")
            info = temporary.lstat()
            _need(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                  (info.st_dev, info.st_ino) == temporary_identity, "OBSERVATION_CACHE_TEMP_CHANGED")
            os.replace(temporary, path)
        finally:
            os.close(fd)
            if temporary is not None and temporary_identity is not None:
                try:
                    info = temporary.lstat()
                    if _plain(info) and (info.st_dev, info.st_ino) == temporary_identity:
                        temporary.unlink()
                except FileNotFoundError:
                    pass
            try:
                if _same_named_fd(lock.lstat(), lock_info):
                    lock.unlink()
            except FileNotFoundError:
                pass

    def _state(self):
        try:
            state, _ = self._read(self.state)
        except FileNotFoundError:
            return None
        _need(type(state) is dict and set(state) == {"schema_version", "work_id", "sequence", "status", "draft_sha256"} and
              type(state["schema_version"]) is int and state["schema_version"] == 1 and state["work_id"] == self.work_id and
              type(state["sequence"]) is int and 1 <= state["sequence"] <= MAX_CACHE_SEQUENCE and
              state["status"] in {"GENERATING", "FAILED", "DRAFT"} and
              (state["status"] == "DRAFT" or state["draft_sha256"] is None), "OBSERVATION_CACHE_STATE_INVALID")
        return state

    def begin(self):
        state = self._state()
        sequence = state["sequence"] + 1 if state is not None else 1
        _need(type(sequence) is int and 1 <= sequence <= MAX_CACHE_SEQUENCE, "OBSERVATION_CACHE_SEQUENCE_LIMIT")
        value = {"schema_version": 1, "work_id": self.work_id, "sequence": sequence, "status": "GENERATING", "draft_sha256": None}
        self._write(self.state, value)
        return value

    def finish(self, attempt, draft):
        snapshot = self.directory / (self.work_id + "-" + draft["draft_sha256"][:16] + ".draft.json")
        self._write(snapshot, draft, immutable=True)
        self._write(self.state, {**attempt, "status": "DRAFT", "draft_sha256": draft["draft_sha256"]})

    def fail(self, attempt):
        self._write(self.state, {**attempt, "status": "FAILED", "draft_sha256": None})

    def load(self):
        state = self._state()
        if state is None:
            return None
        if state["status"] != "DRAFT":
            return None
        digest = state["draft_sha256"]
        _need(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest), "OBSERVATION_CACHE_DIGEST_INVALID")
        draft, _ = self._read(self.directory / (self.work_id + "-" + digest[:16] + ".draft.json"))
        _need(draft.get("draft_sha256") == digest, "OBSERVATION_CACHE_DIGEST_DIFFERS")
        return draft


class ObservationBriefingService(CaseBriefingService):
    def __init__(self, *, work_id, observation_id, intelligence_loader, review_directory=None, provider_session=None,
                 knowledge_selector=None, inspection_audit=None, inspection_audit_required=False):
        _need(knowledge_selector is None or callable(knowledge_selector), "OBSERVATION_KNOWLEDGE_SELECTOR_INVALID")
        self.work_id, self._intelligence_loader = work_id, intelligence_loader
        self._knowledge_selector = knowledge_selector
        store = (CaseAIReviewStore(review_directory / (work_id + "-reviews.json"), allowed_case_ids={observation_id})
                 if review_directory is not None else None)
        super().__init__(source_loader=intelligence_loader, allowed_case_ids={observation_id},
                         review_store=store, provider_session=provider_session,
                         inspection_audit=inspection_audit, inspection_audit_required=inspection_audit_required)
        self.cache = _DraftCache(review_directory, work_id, store) if store is not None else None
        self._preparation_policy = threading.local()
        self._cache_generation_owner = None

    def _inspection_binding(self, observation_id):
        _need(observation_id in self.case_ids, "OBSERVATION_WORK_REQUIRED")
        return {"subject_type": "observation", "subject_id": observation_id, "work_id": self.work_id}

    def _cached_preparation_options(self):
        draft = self.cache.load() if self.cache is not None else None
        if draft is None:
            return {}
        _need(draft.get("kind") == "AI_OBSERVATION_INVESTIGATION_BRIEFING" and draft.get("work_id") == self.work_id and
              draft.get("case_id") in self.case_ids and draft.get("source_origin") == "NOT_VERIFIED" and
              draft.get("draft_sha256") == canonical_draft_sha256(draft, allowed_case_ids=self.case_ids),
              "OBSERVATION_CACHED_DRAFT_CHANGED")
        summary, info = draft.get("context_summary", {}), draft.get("model_info", {})
        _need(type(summary) is dict and type(info) is dict, "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
        if "question_contract" in summary or "question_contract" in info:
            _need(summary.get("question_contract") == info.get("question_contract") and
                  info.get("question_contract") in {READ_ONLY_RECORD_INQUIRY_V1, PLAN_SELECTION_CONTRACT, PLAN_CHOICE_CONTRACT, GROUNDED_CONTRACT},
                  "OBSERVATION_CACHED_QUESTION_CONTRACT_INVALID")
        context_policy, model_policy = summary.get("grounding_policy"), info.get("grounding_policy")
        if context_policy is None and model_policy is None:
            _need(info.get("wire_format") != "COMPACT_SOURCE_IDS" and
                  info.get("summary_mode") != "SOURCE_FACT_ID_SELECTION" and
                  summary.get("questions_method") != "MODEL_GENERATED_READ_ONLY_QUESTIONS" and
                  "input_reference_scope" not in summary and "input_reference_scope" not in info,
                  "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
            _need("question_contract" not in summary and "question_contract" not in info,
                  "OBSERVATION_CACHED_QUESTION_CONTRACT_INVALID")
            return {}
        _need(type(context_policy) is str and context_policy in {OBS_SOURCE_GROUNDING_V1, OBS_SOURCE_GROUNDING_V2} and model_policy == context_policy and
              summary.get("summary_method") == "SOURCE_DERIVED_SELECTION" and
              summary.get("questions_method") == ("MODEL_SELECTED_PLANS_AND_REASON_BASIS" if summary.get("question_contract") == GROUNDED_CONTRACT else "MODEL_SELECTED_APPLICATION_QUESTIONS" if summary.get("question_contract") == PLAN_CHOICE_CONTRACT else "MODEL_GENERATED_READ_ONLY_QUESTIONS") and
              "context_question_method" not in summary and
              info.get("wire_format") == "COMPACT_SOURCE_IDS" and
              info.get("summary_mode") == "SOURCE_FACT_ID_SELECTION" and
              info.get("questions_mode") == ("SELECTED_APP_PLAN_AND_BASIS" if summary.get("question_contract") == GROUNDED_CONTRACT else "SELECTED_APP_PLAN_MODEL_REASON" if summary.get("question_contract") == PLAN_CHOICE_CONTRACT else "GENERATED_READ_ONLY_QUESTIONS") and
              info.get("output_adapter") == "SOURCE_ID_PROJECTION_NO_TEXT_REWRITE",
              "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
        if context_policy == OBS_SOURCE_GROUNDING_V2:
            _need(summary.get("input_reference_scope") == info.get("input_reference_scope") ==
                  v2_input_reference_scope(draft["references"]), "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
        else:
            _need("input_reference_scope" not in summary and "input_reference_scope" not in info,
                  "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
        options = {"grounding_policy": context_policy}
        if "question_contract" in summary or "question_contract" in info:
            _need(context_policy == OBS_SOURCE_GROUNDING_V2 and
                  summary.get("question_contract") == info.get("question_contract") and info["question_contract"] in {READ_ONLY_RECORD_INQUIRY_V1, PLAN_SELECTION_CONTRACT, PLAN_CHOICE_CONTRACT, GROUNDED_CONTRACT},
                  "OBSERVATION_CACHED_QUESTION_CONTRACT_INVALID")
            if summary["question_contract"] == GROUNDED_CONTRACT:
                _need(summary.get("reason_rendering") == info.get("reason_rendering") == REASON_METHOD,
                      "OBSERVATION_CACHED_REASON_RENDERING_INVALID")
            options["question_contract"] = summary["question_contract"]
        return options

    def _cached_grounding_policy(self):
        """Retain the historical policy-only hook; options keep new markers."""
        return self._cached_preparation_options().get("grounding_policy")

    def _new_generation_policy(self):
        observation = self._intelligence_loader()["observation"]
        return None if observation.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY" else OBS_SOURCE_GROUNDING_V2

    def _new_generation_options(self):
        policy = self._new_generation_policy()
        options = {"grounding_policy": policy} if policy is not None else {}
        if policy == OBS_SOURCE_GROUNDING_V2 and self._intelligence_loader()["observation"].get("source_scope") == "ELK_WAZUH_ALERT_METADATA_ONLY":
            options["question_contract"] = GROUNDED_CONTRACT
        return options

    def _prepare(self, case_id):
        _need(case_id in self.case_ids)
        intelligence = self._intelligence_loader()
        knowledge = (self._knowledge_selector(self.work_id, deepcopy(intelligence["observation"]))
                     if self._knowledge_selector is not None else None)
        options = (dict(self._preparation_policy.value) if hasattr(self._preparation_policy, "value")
                   else self._cached_preparation_options())
        if intelligence["observation"].get("source_scope") == "RETAINED_GATEWAY_CANARY_METADATA_ONLY":
            options = {"grounding_policy": OBS_SOURCE_GROUNDING_V2}
        if intelligence["observation"].get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY":
            options = {}
        if type(knowledge) is dict and knowledge.get("status") == "AVAILABLE" and knowledge.get("references"):
            _need(type(knowledge["references"]) is list, "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
            prepared = prepare_observation_briefing(intelligence, reviewed_knowledge=knowledge["references"], **options)
        else:
            prepared = prepare_observation_briefing(intelligence, **options)
        _need(prepared["case_id"] == case_id and prepared["work_id"] == self.work_id)
        return prepared

    def _generate_prepared(self, provider, prepared):
        return generate_observation_briefing(provider, prepared)

    def _inspect_generation_input(self, prepared):
        return preflight_observation_briefing_input(prepared)

    def _draft_metadata(self, prepared, result):
        summary = {"knowledge_status": prepared["knowledge_status"]}
        if prepared["context"].get("auth_grounding", {}).get("summary_method") == "SOURCE_DERIVED_SELECTION":
            summary["summary_method"] = "SOURCE_DERIVED_SELECTION"
        if prepared["context"].get("auth_grounding", {}).get("context_question_method") == "SOURCE_ROLE_SELECTION":
            summary["context_question_method"] = "SOURCE_ROLE_SELECTION"
        policy = prepared["context"].get("observation_grounding", {}).get("policy")
        if policy in {OBS_SOURCE_GROUNDING_V1, OBS_SOURCE_GROUNDING_V2}:
            summary.update(summary_method="SOURCE_DERIVED_SELECTION", grounding_policy=policy,
                           questions_method="MODEL_GENERATED_READ_ONLY_QUESTIONS")
        if policy == OBS_SOURCE_GROUNDING_V2:
            summary["input_reference_scope"] = v2_input_reference_scope(prepared["references"])
        if "question_contract" in prepared["context"]:
            contract = prepared["context"]["question_contract"]
            _need(contract == result.get("model_info", {}).get("question_contract") and contract in {READ_ONLY_RECORD_INQUIRY_V1, PLAN_SELECTION_CONTRACT, PLAN_CHOICE_CONTRACT, GROUNDED_CONTRACT},
                  "OBSERVATION_MODEL_QUESTION_CONTRACT_DIFFERS")
            summary["question_contract"] = contract
            if contract == GROUNDED_CONTRACT:
                _need(result["model_info"].get("reason_rendering") == REASON_METHOD, "PLAN_REASON_METHOD_INVALID")
                summary["questions_method"] = "MODEL_SELECTED_PLANS_AND_REASON_BASIS"
                summary["reason_rendering"] = REASON_METHOD
            if contract == PLAN_CHOICE_CONTRACT:
                summary["questions_method"] = "MODEL_SELECTED_APPLICATION_QUESTIONS"
        else:
            _need("question_contract" not in result.get("model_info", {}), "OBSERVATION_MODEL_QUESTION_CONTRACT_DIFFERS")
        if result.get("model_info", {}).get("question_input_scope") == "TARGET_ROLES_NO_ADDRESS_OR_CASE_ID_TEXT":
            summary["question_input_scope"] = "TARGET_ROLES_NO_ADDRESS_OR_CASE_ID_TEXT"
        return {"kind": "AI_OBSERVATION_INVESTIGATION_BRIEFING", "source_origin": "NOT_VERIFIED",
                "work_id": self.work_id, "source_context_sha256": prepared["source_context_sha256"],
                "intelligence_context_sha256": prepared["intelligence_context_sha256"],
                "context_summary": summary}

    def _current(self, case_id, prepared):
        if self.cache is not None:
            # A different CLI process may have replaced the persistent head.
            # Never retain a prior accepted draft after a new/failed attempt.
            self._drafts.pop(case_id, None)
            draft = self.cache.load()
            if draft is not None:
                _need(draft.get("kind") == "AI_OBSERVATION_INVESTIGATION_BRIEFING" and
                      draft.get("source_origin") == "NOT_VERIFIED" and draft.get("work_id") == self.work_id and
                      draft.get("case_id") == case_id and
                      draft.get("draft_sha256") == canonical_draft_sha256(draft, allowed_case_ids=self.case_ids),
                      "OBSERVATION_CACHED_DRAFT_CHANGED")
                info, proof = draft["model_info"], draft["runtime_identity"]
                _need(info["model_executed"] is True and info["is_mock"] is False and
                      draft.get("model_executed") is True and draft.get("actions_created") == 0 and
                      draft.get("approval_requests") == [] and info["input_sha256"] == draft["input_sha256"] and
                      info["runtime_identity"] == proof and all(proof.get(k) == v for k, v in {
                          "model_name": MODEL, "server_version": VERSION, "executable_sha256": EXE_SHA256,
                          "model_manifest_sha256": MANIFEST_SHA256, "approved_lock_sha256": APPROVED_LOCK_SHA256,
                          "model_identity_verified": True}.items()), "OBSERVATION_CACHED_MODEL_PROOF_DIFFERS")
                if any(draft.get(key) != prepared[key] for key in (
                        "input_sha256", "references", "source_context_sha256", "intelligence_context_sha256")):
                    # Preserve the old immutable draft/review. A changed input
                    # can be explicitly regenerated, never relabelled current.
                    raise CaseBriefingChanged("OBSERVATION_CACHED_INPUT_CHANGED")
                validate_observation_briefing(draft["briefing"], prepared)
                self._drafts[case_id] = draft
        return super()._current(case_id, prepared)

    def generate(self, case_id):
        _need(self._provider_session is not None and self.cache is not None, "OBSERVATION_BRIEFING_NOT_CONFIGURED")
        with self._lock:
            if self._inflight or self._cache_generation_owner is not None:
                raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
            self._preparation_policy.value = self._new_generation_options()
        try:
            prepared = self._preflight_generation(case_id)
            with self._lock:
                if self._inflight or self._cache_generation_owner is not None:
                    raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
                attempt = self.cache.begin()
                self._claim_generation(case_id)
                self._cache_generation_owner = threading.get_ident()
            try:
                result = self._generate_admitted(case_id, prepared)
                self.cache.finish(attempt, self._drafts[case_id])
                return result
            except BaseException:
                self._drafts.pop(case_id, None)
                self.cache.fail(attempt)
                raise
        finally:
            with self._lock:
                del self._preparation_policy.value
                if self._cache_generation_owner == threading.get_ident():
                    self._cache_generation_owner = None


class ObservationBriefingController:
    def __init__(self, *, work_loader, intelligence_loader, review_directory=None, provider_session=None,
                 knowledge_selector=None, inspection_audit=None, inspection_audit_required=False):
        _need(knowledge_selector is None or callable(knowledge_selector), "OBSERVATION_KNOWLEDGE_SELECTOR_INVALID")
        self.work_loader, self.intelligence_loader = work_loader, intelligence_loader
        self.knowledge_selector = knowledge_selector
        self.directory, self.provider_session = review_directory, provider_session
        self._services, self._lock = {}, threading.RLock()
        self.inspection_audit, self.inspection_audit_required = inspection_audit, inspection_audit_required
        if review_directory is not None:
            _need(isinstance(review_directory, Path) and review_directory.is_absolute() and review_directory.is_dir())

    def configure_provider(self, provider_session):
        with self._lock:
            self.provider_session = provider_session
            for service in self._services.values():
                service._provider_session = provider_session

    def configure_inspection_audit(self, audit, *, required=False):
        with self._lock:
            self.inspection_audit, self.inspection_audit_required = audit, required
            for service in self._services.values():
                service.configure_inspection_audit(audit, required=required)

    def inspection_history(self, work_id):
        service, work = self._service(work_id)
        return service.inspection_history(work["context"]["subject_id"])

    def security_inspection(self, work_id):
        """Read only this process's audit; never prepare sources for an appendix."""
        with self._lock:
            service = self._services.get(work_id)
            if service is None:
                return None
            return service.security_inspection(next(iter(service.case_ids)))

    def remaining(self):
        if self.provider_session is None:
            return 0
        read = getattr(self.provider_session, "remaining_generate_requests", None)
        value = read() if callable(read) else None
        _need(value is None or type(value) is int and 0 <= value <= 32, "OBSERVATION_MODEL_BUDGET_INVALID")
        return value

    def _service(self, work_id):
        work = self.work_loader(work_id)
        context = work["context"]
        _need(context["subject_type"] == "observation" and context["source_origin"] == "NOT_VERIFIED" and
              context["native_facts"]["counts_as_accepted_alert"] is False, "OBSERVATION_WORK_REQUIRED")
        with self._lock:
            if work_id not in self._services:
                _need(len(self._services) < 256, "OBSERVATION_BRIEFING_LIMIT")
                self._services[work_id] = ObservationBriefingService(work_id=work_id,
                    observation_id=context["subject_id"], intelligence_loader=lambda: self.intelligence_loader(work_id),
                    review_directory=self.directory, provider_session=self.provider_session,
                    knowledge_selector=self._selected_knowledge, inspection_audit=self.inspection_audit,
                    inspection_audit_required=self.inspection_audit_required)
            return self._services[work_id], work

    @staticmethod
    def _selection_path(service):
        return service.cache.directory / (service.work_id + "-knowledge.json")

    def _selection_state(self, service, work):
        value = None
        if service.cache is not None:
            try:
                value, _identity = service.cache._read(self._selection_path(service))
            except FileNotFoundError:
                pass
        if value is not None:
            keys = {"schema_version", "work_id", "source_context_sha256", "selection_revision", "publication_id",
                    "publication_sha256", "document_sha256", "selected_at_utc"}
            _need(type(value) is dict and set(value) == keys and type(value["schema_version"]) is int and value["schema_version"] == 1 and
                  value["work_id"] == work["work_id"] and type(value["selection_revision"]) is int and
                  1 <= value["selection_revision"] <= 128 and
                  type(value["source_context_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", value["source_context_sha256"]) and
                  value["publication_id"] in {None, PUBLICATION_ID}, "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
            for key in ("publication_sha256", "document_sha256"):
                _need((value[key] is None if value["publication_id"] is None else
                       type(value[key]) is str and re.fullmatch(r"[a-f0-9]{64}", value[key])), "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
            stamp = datetime.fromisoformat(value["selected_at_utc"])
            _need(stamp.tzinfo is not None and stamp.utcoffset() is not None, "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
        basis = value if value is not None else {"schema_version": 1, "work_id": work["work_id"],
            "source_context_sha256": work["context"]["source_context_sha256"], "selection_revision": 0,
            "publication_id": None, "publication_sha256": None, "document_sha256": None, "selected_at_utc": None}
        digest = hashlib.sha256(json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return value, digest

    def _publication(self, work, observation):
        return select_observation_publication(work["work_id"], observation, allowed_work_ids=(work["work_id"],))

    def _selected_knowledge(self, work_id, observation):
        service = self._services[work_id]
        work = self.work_loader(work_id)
        state, _digest = self._selection_state(service, work)
        if state is None or state["publication_id"] is None:
            return self.knowledge_selector(work_id, observation) if self.knowledge_selector is not None else None
        publication = self._publication(work, observation)
        if (state["source_context_sha256"] != work["context"]["source_context_sha256"] or
                state["publication_sha256"] != PUBLICATION_SHA256 or
                publication["document_sha256"] != state["document_sha256"] or publication["status"] != "AVAILABLE"):
            raise CaseBriefingChanged("OBSERVATION_SELECTED_KNOWLEDGE_UNAVAILABLE")
        return publication

    def _knowledge_view(self, service, work):
        state, digest = self._selection_state(service, work)
        observation = self.intelligence_loader(work["work_id"])["observation"]
        publication = self._publication(work, observation)
        selected = state is not None and state["publication_id"] is not None
        stale = selected and (state["source_context_sha256"] != work["context"]["source_context_sha256"] or
            state["publication_sha256"] != PUBLICATION_SHA256 or state["document_sha256"] != publication["document_sha256"])
        return {"schema_version": 1, "scope": KNOWLEDGE_SCOPE, "work_id": work["work_id"], "work_revision": work["revision"],
            "source_context_sha256": work["context"]["source_context_sha256"], "selection_sha256": digest,
            "selected_publication_id": PUBLICATION_ID if selected else None,
            "selection_status": "STALE" if stale else "SELECTED" if selected else "NOT_SELECTED",
            "publication_id": PUBLICATION_ID, "publication_status": publication["status"],
            "document_id": DOCUMENT_ID, "document_sha256": publication["document_sha256"],
            "review": publication["review"], "validity": publication["validity"],
            "writable": service.cache is not None and work["status"] != "CLOSED" and not service._inflight and service._cache_generation_owner is None and
                        observation.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY" and observation.get("rule_id") == "5760",
            "authenticated_approval": False, "model_calls": 0, "actions_created": 0, "approval_requests": []}

    def knowledge(self, work_id):
        service, work = self._service(work_id)
        with service._lock:
            return self._knowledge_view(service, work)

    def recorded_knowledge(self, work_id):
        """No default lookup or report annotation before a saved explicit choice."""
        service = self._services.get(work_id)
        if service is None:
            return None
        work = self.work_loader(work_id)
        state, _digest = self._selection_state(service, work)
        return None if state is None else self._knowledge_view(service, work)

    def select_knowledge(self, work_id, *, expected_revision, expected_selection_sha256, publication_id):
        service, work = self._service(work_id)
        with service._lock:
            if service._inflight or service._cache_generation_owner is not None or work["status"] == "CLOSED" or work["revision"] != expected_revision:
                raise CaseBriefingChanged("OBSERVATION_KNOWLEDGE_SELECTION_CHANGED")
            _need(service.cache is not None and publication_id in {None, PUBLICATION_ID}, "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
            before, digest = self._selection_state(service, work)
            if digest != expected_selection_sha256:
                raise CaseBriefingChanged("OBSERVATION_KNOWLEDGE_SELECTION_CHANGED")
            view = self._knowledge_view(service, work)
            _need(view["writable"], "OBSERVATION_KNOWLEDGE_SELECTION_NOT_WRITABLE")
            if publication_id is not None and view["publication_status"] != "AVAILABLE":
                raise CaseBriefingChanged("OBSERVATION_SELECTED_KNOWLEDGE_UNAVAILABLE")
            if (before is not None and before["publication_id"] == publication_id and
                    before["source_context_sha256"] == work["context"]["source_context_sha256"] and
                    (publication_id is None or before["publication_sha256"] == PUBLICATION_SHA256 and
                     before["document_sha256"] == view["document_sha256"])):
                service.cache._write(self._selection_path(service), before, immutable=True, expected=before)
                return view
            if self.work_loader(work_id)["revision"] != expected_revision:
                raise CaseBriefingChanged("OBSERVATION_KNOWLEDGE_SELECTION_CHANGED")
            value = {"schema_version": 1, "work_id": work_id, "source_context_sha256": work["context"]["source_context_sha256"],
                "selection_revision": before["selection_revision"] + 1 if before is not None else 1,
                "publication_id": publication_id, "publication_sha256": PUBLICATION_SHA256 if publication_id is not None else None,
                "document_sha256": view["document_sha256"] if publication_id is not None else None,
                "selected_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z")}
            _need(value["selection_revision"] <= 128, "OBSERVATION_KNOWLEDGE_SELECTION_LIMIT")
            service.cache._write(self._selection_path(service), value, expected=before)
            return self._knowledge_view(service, self.work_loader(work_id))

    def _present(self, envelope, work):
        intelligence = self.intelligence_loader(work["work_id"])
        draft = envelope.get("briefing_draft")
        if draft is not None:
            _need(draft["intelligence_context_sha256"] == intelligence["context_sha256"] and
                  draft["source_context_sha256"] == work["context"]["source_context_sha256"],
                  "OBSERVATION_BRIEFING_CONTEXT_CHANGED")
        remaining = self.remaining()
        result = {**envelope, "work_id": work["work_id"], "work_revision": work["revision"],
                "source_context_sha256": work["context"]["source_context_sha256"],
                "intelligence_context_sha256": intelligence["context_sha256"],
                "generation_available": self.provider_session is not None and self.directory is not None and remaining != 0,
                "remaining_generate_requests": remaining, "source_origin": "NOT_VERIFIED",
                "actions_created": 0, "approval_requests": []}
        service = self._services[work["work_id"]]
        result["security_inspection_history"] = service.inspection_history(work["context"]["subject_id"])
        if result["security_inspection_history"]["status"] == "UNAVAILABLE":
            result["generation_available"] = False
        state, _digest = self._selection_state(service, work)
        if state is not None:
            knowledge = self._knowledge_view(service, work)
            result["knowledge_selection"] = knowledge
            if knowledge["selected_publication_id"] is not None and (
                    knowledge["publication_status"] != "AVAILABLE" or knowledge["selection_status"] == "STALE"):
                _need(draft is None, "OBSERVATION_SELECTED_KNOWLEDGE_UNAVAILABLE")
                result["generation_available"] = False
        return result

    def get(self, work_id):
        service, work = self._service(work_id)
        try:
            envelope = service.get(work["context"]["subject_id"])
            if envelope["briefing_draft"] is None and service.cache is not None:
                cache_state = service.cache._state()
                if cache_state is not None and cache_state["status"] == "FAILED":
                    envelope["status"] = "unavailable"
                    envelope["error"] = "OBSERVATION_PREVIOUS_GENERATION_FAILED"
        except CaseBriefingChanged as error:
            if str(error) not in {"OBSERVATION_CACHED_INPUT_CHANGED", "OBSERVATION_SELECTED_KNOWLEDGE_UNAVAILABLE"}:
                raise
            envelope = {"status": "unavailable", "case_id": work["context"]["subject_id"],
                        "briefing_draft": None, "review_writable": service._review_store is not None,
                        "generation_available": False, "error": str(error)}
        audit = service.security_inspection(work["context"]["subject_id"])
        if audit is not None:
            envelope = {**envelope, "security_inspection": audit}
        return self._present(envelope, work)

    def generate(self, work_id):
        _need(self.remaining() != 0 and self.provider_session is not None, "OBSERVATION_MODEL_UNAVAILABLE_OR_EXHAUSTED")
        service, work = self._service(work_id)
        return self._present(service.generate(work["context"]["subject_id"]), work)

    def review(self, work_id, body):
        service, work = self._service(work_id)
        service.get(work["context"]["subject_id"])
        return self._present(service.review(work["context"]["subject_id"], body), work)

    def accepted_questions(self, work_id):
        draft = self.get(work_id).get("briefing_draft")
        if draft is None or draft.get("review_status") != "ACCEPTED" or draft.get("review", {}).get("decision") != "ACCEPT":
            return None
        review = draft["review"]
        return {"binding": {"case_id": draft["case_id"], "source_sha256": draft["source_context_sha256"],
                            "draft_sha256": draft["draft_sha256"], "input_sha256": draft["input_sha256"],
                            "runtime_proof_sha256": draft["runtime_identity"]["proof_sha256"],
                            "review_id": review["review_id"], "review_entry_sha256": review["entry_sha256"]},
                "questions": draft["briefing"]["questions"]}


def append_observation_knowledge_markdown(markdown, selection):
    if selection is None:
        return markdown
    _need(selection["scope"] == KNOWLEDGE_SCOPE and selection["publication_id"] == PUBLICATION_ID,
          "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
    selected = selection["selected_publication_id"] is not None
    lines = ["", "## 검토된 인증 교훈의 명시 선택 — 별도 앱 기록", "",
        "참고 교훈: SSH 인증 관측의 분류·시각·신원 경계",
        "현재 선택: " + ("선택됨" if selected else "해제됨"),
        "선택 연결 상태: " + selection["selection_status"], "등록 자료 상태: " + selection["publication_status"],
        "선택 변경만으로 모델을 호출하거나 기존 초안·검토를 수정하지 않습니다. 입력이 달라진 이전 초안의 ACCEPT는 현재 입력의 검토가 아닙니다.",
        "LOCAL_SELF_REPORTED 문안 검토·참고 선택은 원천 승인·침해/안전 판정·운영 조치 승인이 아닙니다."]
    validity = selection.get("validity")
    if validity is not None:
        lines.append("등록 유효기간: " + str(validity["valid_from"]) + " ~ " + str(validity["valid_until"]))
    if selection.get("document_sha256") is not None:
        lines.append("참고 문서 SHA-256: " + selection["document_sha256"])
    return markdown + "\n".join(lines) + "\n"
