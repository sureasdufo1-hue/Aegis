"""Local analyst workflow over existing registered sources, separate from verdicts.

Only the trusted launcher selects the journal. HTTP selects an already registered
case/asset/received observation and supplies analyst notes, never source facts,
model settings or paths.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable
from ipaddress import ip_address
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from analyzer.investigation import _md
from dashboard.investigation_checklist import (
    ChecklistInvalid,
    admit_basis,
    apply_responses,
    checklist_markdown,
    checklist_view,
)
from dashboard.investigation_handoff import build_handoff, handoff_markdown
from dashboard.investigation_timeline import (
    TimelineInvalid,
    append_timeline_markdown,
    timeline_view,
)
from dashboard.investigation_work import (
    WorkConflict,
    WorkNotFound,
    WorkStore,
    WorkUnavailable,
)
from dashboard.investigation_work import (
    _context as validate_work_context,
)
from dashboard.record_investigation import (
    RecordInvestigationInvalid,
    record_checks_markdown,
    record_checks_view,
)
from dashboard.record_investigation import (
    apply_responses as apply_record_responses,
)
from dashboard.record_investigation import (
    fresh_checklist as fresh_record_checklist,
)

SCOPE = "LOCAL_INVESTIGATION_WORK_ONLY"
HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
AUTHORITY = {"principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_WORK_ONLY",
             "actions_created": 0, "approval_requests": [], "case_verdict_changed": False,
             "knowledge_promoted": False}
Origin = Literal["measured", "unverified", "synthetic"]
Criticality = Literal["UNKNOWN", "STANDARD", "IMPORTANT", "CRITICAL"]
Exposure = Literal["UNKNOWN", "INTERNAL", "EXTERNAL"]
WorkStatus = Literal["NEW", "IN_PROGRESS", "WAITING", "CLOSED"]
_ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,239}\Z")


class WorkCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    subject_type: Literal["case", "asset", "observation"]
    subject_id: StrictStr = Field(pattern=r"^[a-z][a-z0-9-]{0,79}$")
    origin: Origin
    actor: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    assignee: StrictStr | None = Field(default=None, max_length=80)
    next_action: StrictStr | None = Field(default=None, max_length=1000)
    manual_criticality: Criticality = "UNKNOWN"
    exposure: Exposure = "UNKNOWN"
    context_reason: StrictStr | None = Field(default=None, max_length=2000)


class WorkUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    expected_revision: StrictInt = Field(gt=0)
    actor: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    status: WorkStatus | None = None
    assignee: StrictStr | None = Field(default=None, max_length=80)
    next_action: StrictStr | None = Field(default=None, max_length=1000)
    closure_summary: StrictStr | None = Field(default=None, max_length=2000)
    manual_criticality: Criticality | None = None
    exposure: Exposure | None = None
    context_reason: StrictStr | None = Field(default=None, max_length=2000)


class QuestionResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    question_id: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    status: Literal["NOT_STARTED", "IN_PROGRESS", "EVIDENCE_RECORDED", "UNKNOWN"]
    answer: StrictStr | None = Field(default=None, max_length=2000)
    answer_evidence_refs: list[StrictStr] = Field(default_factory=list, max_length=16)


class WorkQuestionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    expected_revision: StrictInt = Field(gt=0)
    basis_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    actor: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    responses: list[QuestionResponseRequest] = Field(min_length=1, max_length=8)


class WorkRecordChecksRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    expected_revision: StrictInt = Field(gt=0)
    topic: StrictStr = Field(pattern=r"^[a-z][a-z0-9_]{0,47}$")
    basis_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    actor: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    responses: list[QuestionResponseRequest] = Field(min_length=3, max_length=6)


class TimelineSelectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    work_id: StrictStr = Field(min_length=36, max_length=36)
    expected_revision: StrictInt = Field(gt=0)
    note: StrictStr | None = Field(default=None, max_length=1000)


class TimelineAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"]
    reason: StrictStr = Field(min_length=1, max_length=2000)
    evidence_work_ids: list[StrictStr] = Field(min_length=1, max_length=9)


class WorkTimelineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    expected_revision: StrictInt = Field(gt=0)
    actor: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    selected: list[TimelineSelectionRequest] = Field(max_length=8)
    analyst_assessment: TimelineAssessmentRequest


def _digest(value: dict) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _pick(row, keys):
    return {key: row[key] for key in keys if key in row}


def _refs(values):
    return list(dict.fromkeys(value for value in values if type(value) is str and _REF.fullmatch(value)))[:64]


def _read_guard(request: Request, query_keys=()) -> None:
    try:
        local = (request.client is not None and ip_address(request.client.host).is_loopback
                 and ip_address(request.url.hostname).is_loopback)
    except (ValueError, TypeError):
        local = False
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if (not local or request.headers.get("origin", expected) != expected or
            request.headers.get("sec-fetch-site", "same-origin") not in {"same-origin", "none"}):
        raise HTTPException(403, "LOCAL_SAME_ORIGIN_WORK_REQUIRED", headers=HEADERS)
    if any(key not in query_keys or len(request.query_params.getlist(key)) != 1 for key in request.query_params):
        raise HTTPException(400, "INVESTIGATION_WORK_QUERY_INVALID", headers=HEADERS)


def _write_guard(request: Request) -> None:
    _read_guard(request)
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if (request.headers.get("origin") != expected or request.headers.get("x-aegis-review") != "local" or
            request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json"):
        raise HTTPException(403, "LOCAL_SAME_ORIGIN_REVIEW_REQUIRED", headers=HEADERS)


class WorkConsole:
    """Thin API adapter; callbacks keep source admission in the existing app."""

    def __init__(self, *, case_source: Callable, asset_source: Callable,
                 case_report: Callable, asset_report: Callable, case_handoff: Callable | None = None,
                 case_questions: Callable | None = None, observation_source: Callable | None = None,
                 observation_report: Callable | None = None, observation_questions: Callable | None = None,
                 observation_report_final: Callable | None = None):
        self.case_source, self.asset_source = case_source, asset_source
        self.case_report, self.asset_report = case_report, asset_report
        self.case_handoff = case_handoff
        self.case_questions = case_questions
        self.observation_source = observation_source
        self.observation_report, self.observation_questions = observation_report, observation_questions
        self.observation_report_final = observation_report_final
        self.store: WorkStore | None = None
        self.router = APIRouter(prefix="/api/console/investigation-work")
        self.router.add_api_route("", self.list_work, methods=["GET"])
        self.router.add_api_route("/context", self.source_context, methods=["GET"])
        self.router.add_api_route("/handover", self.shift_handover, methods=["GET"])
        self.router.add_api_route("/improvement-queue", self.improvement_queue, methods=["GET"])
        self.router.add_api_route("", self.create_work, methods=["POST"])
        self.router.add_api_route("/{work_id}", self.get_work, methods=["GET"])
        self.router.add_api_route("/{work_id}", self.update_work, methods=["POST"])
        self.router.add_api_route("/{work_id}/report", self.report, methods=["GET"])
        self.router.add_api_route("/{work_id}/handoff", self.get_handoff, methods=["GET"])
        self.router.add_api_route("/{work_id}/questions", self.get_questions, methods=["GET"])
        self.router.add_api_route("/{work_id}/questions", self.save_questions, methods=["POST"])
        self.router.add_api_route("/{work_id}/record-checks", self.get_record_checks, methods=["GET"])
        self.router.add_api_route("/{work_id}/record-checks", self.save_record_checks, methods=["POST"])
        self.router.add_api_route("/{work_id}/timeline", self.get_timeline, methods=["GET"])
        self.router.add_api_route("/{work_id}/timeline", self.save_timeline, methods=["POST"])

    def configure(self, store: WorkStore | None) -> None:
        if store is not None and type(store) is not WorkStore:
            raise ValueError("EXPLICIT_INVESTIGATION_WORK_STORE_REQUIRED")
        self.store = store

    def _store(self) -> WorkStore:
        if self.store is None:
            raise HTTPException(503, "INVESTIGATION_WORK_NOT_CONFIGURED", headers=HEADERS)
        return self.store

    @staticmethod
    def _error(error):
        if isinstance(error, WorkNotFound):
            return HTTPException(404, "INVESTIGATION_WORK_NOT_FOUND", headers=HEADERS)
        if isinstance(error, WorkConflict):
            return HTTPException(409, "INVESTIGATION_WORK_CONFLICT", headers=HEADERS)
        if isinstance(error, WorkUnavailable) and str(error) in {
                "WORK_CLOSURE_REQUIRED", "WORK_CLOSURE_STATUS_REQUIRED", "WORK_CONTEXT_REASON_REQUIRED",
                "WORK_BUSINESS_CONTEXT_INVALID", "WORK_STATUS_INVALID", "WORK_TEXT_REJECTED", "WORK_ID_REQUIRED"}:
            return HTTPException(422, "INVESTIGATION_WORK_INPUT_INVALID", headers=HEADERS)
        if isinstance(error, ChecklistInvalid) or isinstance(error, WorkUnavailable) and str(error) == "WORK_QUESTIONS_INVALID":
            return HTTPException(422, "INVESTIGATION_WORK_QUESTIONS_INVALID", headers=HEADERS)
        if isinstance(error, TimelineInvalid) or isinstance(error, WorkUnavailable) and str(error) == "WORK_TIMELINE_INVALID":
            return HTTPException(422, "INVESTIGATION_WORK_TIMELINE_INVALID", headers=HEADERS)
        return HTTPException(503, "INVESTIGATION_WORK_UNAVAILABLE", headers=HEADERS)

    def context(self, subject_type: str, subject_id: str, origin: str) -> dict:
        if (subject_type not in {"case", "asset", "observation"} or not _ID.fullmatch(subject_id) or
                origin not in {"measured", "unverified", "synthetic"} or
                subject_type == "case" and origin != "measured" or
                subject_type == "observation" and (origin != "unverified" or
                                                   not re.fullmatch(r"obs-[a-f0-9]{64}", subject_id))):
            raise HTTPException(400, "INVESTIGATION_WORK_SUBJECT_INVALID", headers=HEADERS)
        if subject_type == "observation":
            if self.observation_source is None:
                raise WorkUnavailable("WORK_SOURCE_NOT_ADMITTED")
            source = validate_work_context(self.observation_source(subject_id))
            if (source["subject_type"], source["subject_id"], source["origin"], source["source_origin"]) != (
                    "observation", subject_id, "unverified", "NOT_VERIFIED"):
                raise WorkUnavailable("WORK_SOURCE_NOT_ADMITTED")
            return source
        signals: dict[str, list[str]] = {}

        def signal(kind, refs):
            signals.setdefault(kind, []).extend(_refs(refs))

        if subject_type == "case":
            detail = self.case_source(subject_id)
            case, alerts, evidence = detail["case"], detail["alerts"], detail.get("evidence", [])
            if case.get("id") != subject_id or case.get("origin") != "HISTORICAL_MEASURED":
                raise WorkUnavailable("WORK_SOURCE_NOT_ADMITTED")
            ref_ids = _refs([subject_id, case.get("evidence_id"), *[row.get("id") for row in alerts],
                             *[row.get("id") for row in evidence]])
            basis = {"case": _pick(case, ("id", "title", "origin", "evidence_id", "observed_at", "verdict",
                                          "classification_verdict", "reasoning", "alert_count")),
                     "alerts": [_pick(row, ("id", "case_id", "timestamp", "origin", "engine", "sid", "rev",
                                            "signature", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
                                            "raw_event_ref")) for row in alerts],
                     "evidence": [_pick(row, ("id", "kind", "sha256", "bytes")) for row in evidence]}
            if case.get("verdict") == "TRUE_POSITIVE":
                signal("CONFIRMED_INCIDENT", [subject_id])
            if case.get("verdict") == "UNRESOLVED":
                signal("UNRESOLVED_INCIDENT", [subject_id])
            if case.get("classification_verdict") == "FALSE_POSITIVE":
                signal("CLASSIFICATION_REVIEW", [subject_id])
            facts = {"incident_verdict": case.get("verdict"),
                     "classification_verdict": case.get("classification_verdict"),
                     "observed_rules": list(dict.fromkeys(f"{row['engine']}:{row['sid']}:{row['rev']}" for row in alerts))[:32]}
            source_origin, title, source_sha = case["origin"], case["title"], _digest(basis)
            observed = case.get("observed_at")
        else:
            detail = self.asset_source(subject_id, origin)
            if detail["asset"]["id"] != subject_id or not detail.get("references") or not any(
                    row.get("status") == "AVAILABLE" for row in detail.get("source_status", [])):
                raise WorkUnavailable("WORK_SOURCE_NOT_ADMITTED")
            source_origin, title, source_sha = detail["origin"], detail["asset"]["label"], detail["context_sha256"]
            if source_origin != {"measured": "HISTORICAL_MEASURED", "unverified": "NOT_VERIFIED", "synthetic": "SYNTHETIC"}[origin]:
                raise WorkUnavailable("WORK_SOURCE_NOT_ADMITTED")
            native_refs = _refs([subject_id, *[row.get("id") for row in detail["references"]]])
            for case in detail.get("soc_cases", []):
                if case.get("incident_verdict") == "TRUE_POSITIVE":
                    signal("CONFIRMED_INCIDENT", [case["case_id"], *case.get("reference_ids", [])])
                if case.get("incident_verdict") == "UNRESOLVED":
                    signal("UNRESOLVED_INCIDENT", [case["case_id"], *case.get("reference_ids", [])])
                if case.get("classification_verdict") == "FALSE_POSITIVE":
                    signal("CLASSIFICATION_REVIEW", [case["case_id"], *case.get("reference_ids", [])])
            for finding in detail.get("vulnerability_findings", []):
                refs = [finding["finding_id"], *finding.get("reference_ids", [])]
                verdict, manual = finding.get("vulnerability_verdict"), finding.get("manual_verdict")
                # An opposing manual result cannot be silently replaced by an automatic result.
                unopposed = manual in {None, "NOT VERIFIED", "NOT_VERIFIED", "affected_confirmed"}
                if verdict == "affected_confirmed" and unopposed:
                    signal("CONFIRMED_VULNERABILITY", refs)
                elif verdict in {"needs_confirmation", "undetermined", "affected_confirmed"}:
                    signal("VULNERABILITY_REVIEW", refs)
            ref_ids = _refs([subject_id, *[refs[0] for refs in signals.values() if refs],
                             *native_refs, *[ref for refs in signals.values() for ref in refs]])
            facts = {"counts": _pick(detail["counts"], ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments")),
                     "soc_verdict_counts": dict(Counter(row.get("incident_verdict") or "NOT_VERIFIED" for row in detail.get("soc_cases", []))),
                     "finding_verdict_counts": dict(Counter(row.get("vulnerability_verdict") or "NOT_VERIFIED" for row in detail.get("vulnerability_findings", []))),
                     "finding_manual_verdict_counts": [{"value": value, "count": count} for value, count in
                         sorted(Counter(row.get("manual_verdict") or "NOT_VERIFIED" for row in detail.get("vulnerability_findings", [])).items())],
                     "response_phases": sorted({row["response_phase"] for row in detail.get("response_cases", [])}),
                     "vulnerability_verdicts": sorted({row["vulnerability_verdict"] for row in detail.get("response_cases", [])}),
                     "product_verdict_counts": dict(Counter(row["vulnerability_verdict"] for row in detail.get("product_assessments", [])))}
            # Product-level VEX for a candidate image is never a current deployment/incident signal.
            observed = None
        projected = [{"kind": kind, "refs": [ref for ref in _refs(refs) if ref in ref_ids]}
                     for kind, refs in sorted(signals.items())]
        return {"subject_type": subject_type, "subject_id": subject_id, "origin": origin,
                "source_origin": source_origin, "title": title, "source_context_sha256": source_sha,
                "evidence_refs": ref_ids, "native_facts": facts,
                "signals": [row for row in projected if row["refs"]], "observed_at": observed}

    def _view(self, row: dict, cache: dict | None = None) -> dict:
        context = row["context"]
        try:
            key = (context["subject_type"], context["subject_id"], context["origin"])
            if cache is None or key not in cache:
                current = self.context(*key)
                if cache is not None:
                    cache[key] = current
            else:
                current = cache[key]
            digest = current["source_context_sha256"] if current is not None else None
            status = "UNAVAILABLE" if digest is None else "CURRENT" if digest == context["source_context_sha256"] else "STALE"
        except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
            status, digest = "UNAVAILABLE", None
            if cache is not None:
                cache[key] = None
        priority = row["priority"]
        if status != "CURRENT":
            priority = {"version": "WORK_PRIORITY_V1", "level": "SOURCE_REVIEW",
                        "reasons": [{"code": "SOURCE_BINDING_" + status,
                                     "text": "등록 당시 원천과 현재 조회의 일치를 확인해야 합니다. 이전 권고는 이력에 보존됩니다.",
                                     "evidence_refs": context["evidence_refs"]}],
                        "missing_criteria": ["CURRENT_SOURCE_BINDING"], "context_authority": "LOCAL_SELF_REPORTED"}
        return {**row, "updated_at_utc": row["recorded_at_utc"], "source_binding_status": status,
                "current_context_sha256": digest, "recorded_priority": row["priority"], "priority": priority}

    def _detail(self, work_id):
        stored = self._store().get(work_id)
        return {"scope": SCOPE, "store_status": "AVAILABLE", "writable": True,
                "work": self._view(stored["latest"]), "history": stored["history"], "authority": AUTHORITY}

    def list_work(self, request: Request):
        _read_guard(request)
        try:
            source_cache = {}
            rows = [self._view(row, source_cache) for row in self._store().list()]
            priority_order = {"URGENT": 0, "HIGH": 1, "SOURCE_REVIEW": 2,
                              "CONTEXT_REVIEW": 3, "NORMAL": 4, "ROUTINE": 5}
            rows.sort(key=lambda row: (row["updated_at_utc"], row["work_id"]), reverse=True)
            rows.sort(key=lambda row: (row["status"] == "CLOSED", priority_order[row["priority"]["level"]]))
            counts = Counter(row["status"] for row in rows)
            body = {"scope": SCOPE, "store_status": "AVAILABLE", "writable": True, "works": rows,
                                 "counts": {"total": len(rows), "new": counts["NEW"], "in_progress": counts["IN_PROGRESS"],
                                            "waiting": counts["WAITING"], "closed": counts["CLOSED"]},
                                 "priority_policy_version": "WORK_PRIORITY_V1", "authority": AUTHORITY}
            followup = getattr(self, "followup_summary", None)
            if callable(followup):
                body["followup_summary"] = followup(rows)
            return JSONResponse(body, headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def shift_handover(self, request: Request, include_synthetic: Literal["false", "true"] = "false"):
        _read_guard(request, ("include_synthetic",))
        from dashboard.shift_handover import build_handover
        try:
            # One validated journal read. No current-source, reader or AI callback.
            body = build_handover(self._store().list(), include_synthetic=include_synthetic == "true")
            return JSONResponse({**body, "authority": AUTHORITY}, headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def improvement_queue(self, request: Request):
        _read_guard(request)
        from dashboard.improvement_queue import build_improvement_queue
        try:
            works = self._store().list()
            reader = getattr(self, "saved_candidate_sources", None)
            try:
                sources = reader() if callable(reader) else []
            except Exception:  # noqa: BLE001 - Optional store failure is not an empty queue.
                sources = [{"name": "registered", "status": "UNAVAILABLE", "records": []}]
            return JSONResponse({**build_improvement_queue(works, sources), "authority": AUTHORITY}, headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None
        except (ValueError, TypeError, KeyError):
            raise HTTPException(503, "SAVED_IMPROVEMENT_QUEUE_UNAVAILABLE", headers=HEADERS) from None

    def source_context(self, request: Request, subject_type: str, subject_id: str, origin: str = "measured"):
        _read_guard(request, ("subject_type", "subject_id", "origin"))
        try:
            source = self.context(subject_type, subject_id, origin)
            existing, available = None, self.store is not None
            if self.store is not None:
                try:
                    keys = ("subject_type", "subject_id", "origin", "source_context_sha256")
                    existing = next((row["work_id"] for row in self.store.list()
                                     if all(row["context"][key] == source[key] for key in keys)), None)
                except (WorkUnavailable, OSError):
                    available = False
            return JSONResponse({"scope": SCOPE, "source": source, "existing_work_id": existing,
                                 "store_status": "AVAILABLE" if available else "UNAVAILABLE", "writable": available,
                                 "authority": AUTHORITY}, headers=HEADERS)
        except (WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
            raise HTTPException(503, "INVESTIGATION_WORK_SOURCE_UNAVAILABLE", headers=HEADERS) from None

    def get_work(self, work_id: str, request: Request):
        _read_guard(request)
        try:
            return JSONResponse(self._detail(work_id), headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def create_work(self, body: WorkCreateRequest, request: Request):
        _write_guard(request)
        try:
            fields = body.model_dump()
            context = self.context(fields.pop("subject_type"), fields.pop("subject_id"), fields.pop("origin"))
            row = self._store().create(context, **fields)
            return JSONResponse(self._detail(row["work_id"]), headers=HEADERS)
        except (WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
            raise self._error(error) from None

    def update_work(self, work_id: str, body: WorkUpdateRequest, request: Request):
        _write_guard(request)
        try:
            fields = body.model_dump(exclude_unset=True)
            if any(fields.get(key, "omitted") is None for key in ("status", "manual_criticality", "exposure")):
                raise HTTPException(422, "INVESTIGATION_WORK_INPUT_INVALID", headers=HEADERS)
            self._store().update(work_id, **fields)
            return JSONResponse(self._detail(work_id), headers=HEADERS)
        except (WorkUnavailable, OSError, ValueError, TypeError, KeyError) as error:
            raise self._error(error) from None

    def _prepare_handoff(self, work):
        """Read one exact subject only; a planning failure never hides the work."""
        case_payload, asset_detail = None, None
        if (work["source_binding_status"] == "CURRENT" and
                work["context"]["source_origin"] == "HISTORICAL_MEASURED"):
            context = work["context"]
            try:
                if context["subject_type"] == "case" and self.case_handoff is not None:
                    case_payload = self.case_handoff(context["subject_id"])
                elif context["subject_type"] == "asset":
                    asset_detail = self.asset_source(context["subject_id"], context["origin"])
            except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
                case_payload, asset_detail = None, None
            # The source can change while an optional proposal/review callback runs.
            # Re-admit the binding without adding any fields to the stored journal.
            work = self._view(work)
        return work, build_handoff(work, case_payload=case_payload, asset_detail=asset_detail)

    def get_handoff(self, work_id: str, request: Request):
        _read_guard(request)
        try:
            work, handoff = self._prepare_handoff(self._detail(work_id)["work"])
            return JSONResponse({"scope": SCOPE, "work_id": work["work_id"],
                                 "work_revision": work["revision"],
                                 "source_context_sha256": work["context"]["source_context_sha256"],
                                 "source_binding_status": work["source_binding_status"],
                                 "handoff": handoff, "authority": AUTHORITY}, headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def _record_checks(self, work, topic=None):
        stored = work.get("record_investigation")
        if stored is not None and topic is not None and topic != stored["basis"]["topic"]:
            raise WorkConflict("WORK_RECORD_CHECKS_TOPIC_CHANGED")
        return record_checks_view(work, topic)

    def get_record_checks(self, work_id: str, request: Request, topic: str | None = None):
        _read_guard(request, ("topic",))
        try:
            work = self._detail(work_id)["work"]
            checks = self._record_checks(work, topic)
            return JSONResponse({"scope": SCOPE, "work_id": work_id, "work_revision": work["revision"],
                                 "source_context_sha256": work["context"]["source_context_sha256"],
                                 "source_binding_status": work["source_binding_status"], "authority": AUTHORITY,
                                 "record_checks": checks}, headers=HEADERS)
        except RecordInvestigationInvalid:
            raise HTTPException(422, "WORK_RECORD_CHECKS_INVALID", headers=HEADERS) from None
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def save_record_checks(self, work_id: str, body: WorkRecordChecksRequest, request: Request):
        _write_guard(request)
        try:
            work = self._detail(work_id)["work"]
            if work["revision"] != body.expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            checks = self._record_checks(work, body.topic)
            if not checks["writable"] or body.basis_sha256 != checks["basis_sha256"]:
                raise WorkConflict("WORK_RECORD_CHECKS_STALE_OR_CLOSED")
            admitted = apply_record_responses(fresh_record_checklist(checks["basis"]),
                                               [row.model_dump() for row in body.responses])
            row = self._store().save_record_checks(work_id, expected_revision=body.expected_revision,
                actor=body.actor, reason=body.reason, record_checks=admitted)
            return JSONResponse(self._detail(row["work_id"]), headers=HEADERS)
        except RecordInvestigationInvalid:
            raise HTTPException(422, "WORK_RECORD_CHECKS_INVALID", headers=HEADERS) from None
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def _questions(self, work):
        """Optional callbacks run before journal mutation and never under its lock."""
        basis, unavailable = None, False
        context = work["context"]
        if (work["source_binding_status"] == "CURRENT" and context["subject_type"] == "case" and
                context["source_origin"] == "HISTORICAL_MEASURED"):
            if self.case_questions is None:
                unavailable = True
            else:
                try:
                    payload = self.case_questions(context["subject_id"])
                    if payload is not None:
                        basis = admit_basis(payload, context["source_context_sha256"], context["subject_id"])
                except (HTTPException, WorkUnavailable, ChecklistInvalid, OSError, ValueError, TypeError,
                        KeyError, RuntimeError):
                    unavailable = True
            # A callback may take time. Re-admit the same work's current source.
            work = self._view(work)
        retained_observation_current = False
        if context["subject_type"] == "observation" and self.observation_questions is not None:
            try:
                payload = self.observation_questions(work["work_id"])
                if payload is not None:
                    basis = admit_basis(payload, context["source_context_sha256"], context["subject_id"])
                    retained_observation_current = True
            except (HTTPException, WorkUnavailable, ChecklistInvalid, OSError, ValueError, TypeError, KeyError, RuntimeError):
                unavailable = True
        checklist = checklist_view(work, basis, unavailable=unavailable,
                                   retained_observation_current=retained_observation_current)
        return work, checklist, basis

    @staticmethod
    def _questions_payload(work, checklist):
        return {"scope": SCOPE, "work_id": work["work_id"], "work_revision": work["revision"],
                "source_context_sha256": work["context"]["source_context_sha256"],
                "source_binding_status": work["source_binding_status"], "authority": AUTHORITY,
                "checklist": checklist,
                "basis_scope": "RETAINED_OBSERVATION_AI_REVIEW_ONLY" if work["context"]["subject_type"] == "observation"
                               else "REVIEWED_RETAINED_CASE_AI_QUESTIONS"}

    def get_questions(self, work_id: str, request: Request):
        _read_guard(request)
        try:
            work, checklist, _ = self._questions(self._detail(work_id)["work"])
            return JSONResponse(self._questions_payload(work, checklist), headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None

    def save_questions(self, work_id: str, body: WorkQuestionsRequest, request: Request):
        _write_guard(request)
        try:
            work, checklist, basis = self._questions(self._detail(work_id)["work"])
            if work["revision"] != body.expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            if work["status"] == "CLOSED" or checklist["status"] == "STALE":
                raise WorkConflict("WORK_QUESTIONS_STALE_OR_CLOSED")
            if not checklist["writable"] or basis is None:
                raise WorkUnavailable("WORK_QUESTIONS_UNAVAILABLE")
            if body.basis_sha256 != basis["basis_sha256"]:
                raise WorkConflict("WORK_QUESTIONS_STALE")
            admitted = apply_responses(basis, [item.model_dump() for item in body.responses])
            # Verify source/review twice, without nesting the callback and store locks.
            _, current_checklist, current_basis = self._questions(work)
            if (not current_checklist["writable"] or current_basis is None or
                    current_basis["basis_sha256"] != basis["basis_sha256"]):
                raise WorkConflict("WORK_QUESTIONS_STALE")
            row = self._store().save_checklist(work_id, expected_revision=body.expected_revision,
                                              actor=body.actor, reason=body.reason, checklist=admitted)
            return JSONResponse(self._detail(row["work_id"]), headers=HEADERS)
        except (WorkUnavailable, ChecklistInvalid, OSError, ValueError, TypeError, KeyError) as error:
            raise self._error(error) from None

    def _timeline(self, work_id):
        # The candidate list comes only from registered journal contexts. Source
        # callbacks are limited to the anchor and at most eight saved selections,
        # outside WorkStore locks; they never discover or register new sources.
        works = self._store().list()
        latest = {row["work_id"]: row for row in works}
        anchor = latest.get(work_id)
        if anchor is None:
            raise WorkNotFound("WORK_NOT_FOUND")
        identities = [work_id, *[row["work_id"] for row in
                               anchor.get("investigation_timeline", {}).get("selected", [])]]
        cache, bindings = {}, {}
        for identity in identities:
            row = latest.get(identity)
            bindings[identity] = self._view(row, cache)["source_binding_status"] if row else "UNAVAILABLE"
        return {**timeline_view(anchor, works, bindings), "authority": AUTHORITY}

    def get_timeline(self, work_id: str, request: Request):
        _read_guard(request)
        try:
            # Validate the UUID even if no registered work has that literal ID.
            self._store().get(work_id)
            return JSONResponse(self._timeline(work_id), headers=HEADERS)
        except (WorkUnavailable, TimelineInvalid, OSError, ValueError, TypeError, KeyError) as error:
            raise self._error(error) from None

    def save_timeline(self, work_id: str, body: WorkTimelineRequest, request: Request):
        _write_guard(request)
        try:
            self._store().save_timeline(work_id, expected_revision=body.expected_revision,
                                       actor=body.actor, reason=body.reason,
                                       selected=[row.model_dump() for row in body.selected],
                                       analyst_assessment=body.analyst_assessment.model_dump())
            return JSONResponse(self._detail(work_id), headers=HEADERS)
        except (WorkUnavailable, TimelineInvalid, OSError, ValueError, TypeError, KeyError) as error:
            raise self._error(error) from None

    def report(self, work_id: str, request: Request):
        _read_guard(request)
        try:
            detail = self._detail(work_id)
            work, handoff = self._prepare_handoff(detail["work"])
            work, checklist, _ = self._questions(work)
            history = detail["history"]
            context = work["context"]
            base, base_sha = "", None
            if work["source_binding_status"] == "CURRENT" and context["subject_type"] in {"case", "asset"}:
                try:
                    base = (self.case_report(context["subject_id"]) if context["subject_type"] == "case" else
                            self.asset_report(context["subject_id"], context["origin"]))
                    if type(base) is not str or len(base.encode("utf-8")) > 512 * 1024:
                        base = ""
                    if base:
                        base_sha = hashlib.sha256(base.encode("utf-8")).hexdigest()
                except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError):
                    base = ""
            lines = ["# 조사 업무 이력 보고서", "", "로컬 자기 신고 업무 기록이며 원 판정·AI 검토·운영 승인을 변경하지 않습니다.",
                     "", f"- 업무: {_md(work_id)} / revision {work['revision']}",
                     f"- 대상: {_md(context['subject_type'])} / {_md(context['subject_id'])} / {_md(context['origin'])}",
                     f"- 출처: {_md(context['source_origin'])} / binding {_md(work['source_binding_status'])}",
                     f"- 등록 근거 SHA-256: {_md(context['source_context_sha256'])}",
                     f"- 조사 상태: {_md(work['status'])}", f"- 현재 조사 권고: {_md(work['priority']['level'])}",
                     f"- 분석가 제공 문맥: {_md(work['manual_criticality'])} / {_md(work['exposure'])}",
                     f"- 담당 표시: {_md(work['assignee'] or '미지정')}",
                     f"- 문맥 사유: {_md(work['context_reason'] or '미기록')}",
                     f"- 권고 정책: {_md(work['priority']['version'])}", "", "## 현재 조사 권고 사유", ""]
            for item in work["priority"]["reasons"]:
                lines.append(f"- {_md(item['code'])}: {_md(item['text'])} / 근거: {_md(', '.join(item['evidence_refs']) or '문맥 미확인')}")
            lines.append(f"- 미확인 기준: {_md(', '.join(work['priority']['missing_criteria']) or '현재 권고 기준의 누락 없음')}")
            if context["subject_type"] == "observation":
                lines.extend(["", "## 접수 당시 관측 자료", "",
                              "원천 미검토(NOT_VERIFIED) 자료입니다. 실제 침해 여부는 미확인이고 승인된 경보·사건 판정이 아닙니다.",
                              "아래 신원·수신 시각은 접수 당시 서버가 선택한 메타데이터이며 현재 원천의 가용성을 보증하지 않습니다.",
                              f"- 접수 관측 시각: {_md(context['native_facts']['observed_at_utc'])}",
                              f"- 원 로그 시각: {_md(context.get('observed_at') or '미확인')}",
                              f"- 메타데이터: {_md(json.dumps(context['native_facts'], ensure_ascii=False, sort_keys=True))}",
                              "- AI 검토·조치 승인: 생성하지 않음", ""])
            lines.extend(["", "## 변경 이력", ""])
            for row in history:
                lines.extend([f"### revision {row['revision']} · {_md(row['status'])}",
                              f"- 기록 시각: {_md(row['recorded_at_utc'])}", f"- 기록자: {_md(row['actor'])} (LOCAL_SELF_REPORTED)",
                              f"- 사유: {_md(row['reason'])}", f"- 다음 작업: {_md(row['next_action'] or '미기록')}",
                              f"- 종료 요약: {_md(row['closure_summary'] or '미기록')}", ""])
            lines.extend([handoff_markdown(handoff), "", checklist_markdown(checklist), ""])
            if "record_investigation" in work:
                lines.extend([record_checks_markdown(record_checks_view(work)), ""])
            if base:
                lines.extend(["## 별도로 보존된 원 조사·AI 보고서", "",
                              f"원 보고서 UTF-8 SHA-256: {base_sha}", "원문을 아래에 포함하며 업무 이력과 별개인 판정/검토 기록입니다.", "", base])
            elif context["subject_type"] == "observation":
                lines.extend(["## 원 보고서 범위", "", "미검토 관측은 원 사건·AI 보고서가 없습니다. 접수 당시 자료와 로컬 업무 이력을 내보냈습니다."])
            else:
                lines.extend(["## 원 보고서 범위", "", "현재 원천 연결 또는 원 보고서를 확인하지 못해 업무 이력만 내보냈습니다."])
            markdown = ("\n".join(lines[:-1]).rstrip() + "\n\n" + base if base else
                        "\n".join(lines).rstrip() + "\n")
            if context["subject_type"] == "observation" and self.observation_report is not None:
                try:
                    appended = self.observation_report(work_id, markdown)
                    if type(appended) is str and appended.startswith(markdown.rstrip()) and len(appended.encode()) <= 512 * 1024:
                        markdown = appended
                except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
                    markdown += "\n## 관측 인텔리전스·AI 부록\n\n현재 참고 자료를 확인하지 못해 보존 업무 기록만 내보냈습니다.\n"
            if "investigation_timeline" in work:
                try:
                    comparison = self._timeline(work_id)
                    if (comparison["work_revision"] != work["revision"] or
                            comparison["source_context_sha256"] != context["source_context_sha256"]):
                        raise WorkUnavailable("WORK_TIMELINE_REPORT_CHANGED")
                    markdown = append_timeline_markdown(markdown, comparison)
                except (WorkUnavailable, TimelineInvalid, OSError, ValueError, TypeError, KeyError, RuntimeError):
                    markdown += "\n## 등록 업무의 관측 비교\n\n보존 비교 자료를 확인하지 못했습니다. 원 업무/보고서의 판정과 승인 범위는 유지합니다.\n"
            if context["subject_type"] == "observation" and self.observation_report_final is not None:
                try:
                    appended = self.observation_report_final(work_id, markdown)
                    if type(appended) is str and appended.startswith(markdown) and len(appended.encode()) <= 512 * 1024:
                        markdown = appended
                except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
                    markdown += "\n## AI 보안 검사 주석\n\n현재 검사 주석을 확인하지 못했습니다. 기존 조사와 원 판정은 별도로 유지됩니다.\n"
            return JSONResponse({"scope": SCOPE, "work_id": work_id, "report_markdown": markdown,
                                 "report_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
                                 "base_report_sha256": base_sha, "source_binding_status": work["source_binding_status"],
                                 "authority": AUTHORITY}, headers=HEADERS)
        except (WorkUnavailable, OSError) as error:
            raise self._error(error) from None
