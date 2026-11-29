"""Observation AI over the existing draft/review contract and private local cache.

Only the CLI provides a running provider and an existing protected directory.
HTTP cannot start a model or choose a path. Cached proof is historical, never
evidence of a currently running model or reviewed source provenance.
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import uuid
from copy import deepcopy
from pathlib import Path

from analyzer.ai.observation_briefing import (
    generate_observation_briefing,
    preflight_observation_briefing_input,
    prepare_observation_briefing,
    validate_observation_briefing,
)
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
)
from analyzer.ai.providers.ollama_provider import _strict_json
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

    def _write(self, path, value, *, immutable=False):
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
              type(state["sequence"]) is int and 1 <= state["sequence"] <= 8 and
              state["status"] in {"GENERATING", "FAILED", "DRAFT"} and
              (state["status"] == "DRAFT" or state["draft_sha256"] is None), "OBSERVATION_CACHE_STATE_INVALID")
        return state

    def begin(self):
        state = self._state()
        sequence = state["sequence"] + 1 if state is not None else 1
        _need(type(sequence) is int and 1 <= sequence <= 8, "OBSERVATION_CACHE_ATTEMPT_LIMIT")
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
                 knowledge_selector=None):
        _need(knowledge_selector is None or callable(knowledge_selector), "OBSERVATION_KNOWLEDGE_SELECTOR_INVALID")
        self.work_id, self._intelligence_loader = work_id, intelligence_loader
        self._knowledge_selector = knowledge_selector
        store = (CaseAIReviewStore(review_directory / (work_id + "-reviews.json"), allowed_case_ids={observation_id})
                 if review_directory is not None else None)
        super().__init__(source_loader=intelligence_loader, allowed_case_ids={observation_id},
                         review_store=store, provider_session=provider_session)
        self.cache = _DraftCache(review_directory, work_id, store) if store is not None else None

    def _prepare(self, case_id):
        _need(case_id in self.case_ids)
        intelligence = self._intelligence_loader()
        knowledge = (self._knowledge_selector(self.work_id, deepcopy(intelligence["observation"]))
                     if self._knowledge_selector is not None else None)
        if type(knowledge) is dict and knowledge.get("status") == "AVAILABLE" and knowledge.get("references"):
            _need(type(knowledge["references"]) is list, "OBSERVATION_KNOWLEDGE_SELECTION_INVALID")
            prepared = prepare_observation_briefing(intelligence, reviewed_knowledge=knowledge["references"])
        else:
            prepared = prepare_observation_briefing(intelligence)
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
        prepared = self._preflight_generation(case_id)
        with self._lock:
            if self._inflight:
                raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
            attempt = self.cache.begin()
            self._claim_generation(case_id)
        try:
            result = self._generate_admitted(case_id, prepared)
            self.cache.finish(attempt, self._drafts[case_id])
            return result
        except BaseException:
            self._drafts.pop(case_id, None)
            self.cache.fail(attempt)
            raise


class ObservationBriefingController:
    def __init__(self, *, work_loader, intelligence_loader, review_directory=None, provider_session=None,
                 knowledge_selector=None):
        _need(knowledge_selector is None or callable(knowledge_selector), "OBSERVATION_KNOWLEDGE_SELECTOR_INVALID")
        self.work_loader, self.intelligence_loader = work_loader, intelligence_loader
        self.knowledge_selector = knowledge_selector
        self.directory, self.provider_session = review_directory, provider_session
        self._services, self._lock = {}, threading.RLock()
        if review_directory is not None:
            _need(isinstance(review_directory, Path) and review_directory.is_absolute() and review_directory.is_dir())

    def configure_provider(self, provider_session):
        with self._lock:
            self.provider_session = provider_session
            for service in self._services.values():
                service._provider_session = provider_session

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
                    knowledge_selector=self.knowledge_selector)
            return self._services[work_id], work

    def _present(self, envelope, work):
        intelligence = self.intelligence_loader(work["work_id"])
        draft = envelope.get("briefing_draft")
        if draft is not None:
            _need(draft["intelligence_context_sha256"] == intelligence["context_sha256"] and
                  draft["source_context_sha256"] == work["context"]["source_context_sha256"],
                  "OBSERVATION_BRIEFING_CONTEXT_CHANGED")
        remaining = self.remaining()
        return {**envelope, "work_id": work["work_id"], "work_revision": work["revision"],
                "source_context_sha256": work["context"]["source_context_sha256"],
                "intelligence_context_sha256": intelligence["context_sha256"],
                "generation_available": self.provider_session is not None and self.directory is not None and remaining != 0,
                "remaining_generate_requests": remaining, "source_origin": "NOT_VERIFIED",
                "actions_created": 0, "approval_requests": []}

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
            if str(error) != "OBSERVATION_CACHED_INPUT_CHANGED":
                raise
            envelope = {"status": "unavailable", "case_id": work["context"]["subject_id"],
                        "briefing_draft": None, "review_writable": service._review_store is not None,
                        "generation_available": False, "error": "OBSERVATION_CACHED_INPUT_CHANGED"}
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
