import asyncio
from contextlib import asynccontextmanager
import json
import logging
import hashlib
import os
import re
import time
import threading
from collections import Counter
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from starlette.middleware.trustedhost import TrustedHostMiddleware

from dashboard.pcap_carver import PcapIntegrityError, pcap_carver_engine
from dashboard.xai_engine import EvidenceUnavailable, xai_engine
from dashboard.hypothesis_engine import hypothesis_engine
from dashboard.quarantine_manager import (
    quarantine_manager,
    QuarantineApplyRequest,
    QuarantineRollbackRequest,
)
from dashboard.mitre_matrix import mitre_matrix_engine
from dashboard.incident_report_generator import incident_report_engine
from dashboard.console_data import (
    CASE_IDS as CONSOLE_BASE_CASE_IDS,
    ConsoleAssetNotFound,
    ConsoleCaseNotFound,
    ConsoleEvidenceError,
    get_console_asset,
    get_console_case,
    get_console_snapshot,
)
from dashboard.console_live import ConsoleLiveError, EventCommitment, LiveConsoleAdapter
from dashboard.current_correlation import empty_current_correlation
from dashboard.received_observations import observation_context, received_snapshot
from dashboard.observation_briefing import ObservationBriefingController, append_observation_knowledge_markdown
from dashboard.observation_intelligence import build_observation_intelligence
from dashboard.observation_report import append_observation_intelligence
from dashboard.observation_snort_comparison import (
    append_observation_snort_markdown, load_observation_snort_comparison,
)
from dashboard.retained_cases import ReviewedRetainedCases, RetainedCaseError, RetainedCaseNotFound
from dashboard.case_intelligence import append_intelligence_markdown, build_case_intelligence
from dashboard.case_relations import (
    CaseRelationError,
    CaseRelationNotFound,
    CaseRelationQueryError,
    build_case_relations,
)
from dashboard.case_ai_review import (
    CaseAIReviewStore, ReviewConflict, ReviewUnavailable as CaseAIReviewError,
    canonical_draft_sha256,
)
from dashboard.case_briefing import (
    CaseBriefingBusy, CaseBriefingChanged, CaseBriefingError, CaseBriefingService,
    append_briefing_markdown, append_security_inspection_markdown, inspection_history_envelope,
    security_inspection_annotation,
)
from dashboard.audit import InspectionAuditLog
from analyzer.ai.dispatch_security import SecurityInspectionRejected
from analyzer.ai.investigation_briefing import BriefingUnavailable
from dashboard.integrated_assets import IntegratedAssetError, IntegratedAssetRegistry, validate_asset_id
from dashboard.asset_briefing import AssetBriefingService, attach_asset_kev_briefing
from dashboard.asset_kev import append_asset_kev_markdown, build_asset_kev
from dashboard.asset_runtime_observation import AssetRuntimeObservationSource, append_asset_runtime_report
from dashboard.asset_impact import (
    append_asset_impact_markdown, attach_asset_impact, build_asset_impact, load_impact_reference,
)
from dashboard.asset_evidence_comparison import (
    append_asset_evidence_comparison_markdown, build_asset_evidence_comparison,
)
from analyzer.ai.asset_briefing import AssetBriefingUnavailable
from dashboard.case_feedback import CaseFeedbackStore, FeedbackConflict, FeedbackUnavailable
from dashboard.investigation_work import WorkStore as InvestigationWorkStore, WorkUnavailable
from dashboard.investigation_work_api import WorkConsole, _read_guard as _local_collection_read_guard
from dashboard.collection_logs import FixedDockerWazuhLogReader
from dashboard.service_observations import service_observation_context
from dashboard.auth_observations import authentication_observation_context
from dashboard.reader_operations import build_reader_operations
from dashboard.case_improvements import (
    CaseImprovementService, PLAYBOOK_ROUTES, append_feedback_markdown, read_playbook,
)
from dashboard.briefing_improvements import BriefingImprovementService
from dashboard.observation_improvements import ObservationFeedbackStore, ObservationImprovementService
from dashboard.investigation_followup import append_observation_feedback, published_observation_followup, summarize_saved_followup
from dashboard.reviewed_question_answers import load_reviewed_answers, append_reviewed_answers_markdown
from dashboard.service_boundary import SafeWriteBoundary
from dashboard.service_readiness import build_service_readiness
from analyzer.kev_catalog import CatalogQueryError, CatalogUnavailable, KnownExploitedCatalog
from dashboard.reviewed_ai_archive import ArchivedAIUnavailable, ReviewedAIArchive
from analyzer.parsers.coordinates import parse_source_timestamp
from dashboard.wazuh_reader_profile import QueryWindow
from dashboard.attack_simulator import attack_simulator_engine, LaunchRequest
from dashboard.cti_engine import cti_engine




from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals.repository import ApprovalRepository, ApprovalRepositoryError
from analyzer.ai.localization import (
    ACTION_TYPE_MAP,
    APPROVAL_STATUS_MAP,
    ATTACK_STAGE_MAP,
    COMMON_UI_KO,
    ENGINE_MAP,
    EXECUTION_MODE_MAP,
    MITRE_TECHNIQUE_MAP,
    POLICY_VERDICT_MAP,
    SEVERITY_MAP,
    SIGNATURE_MAP,
    SecurityEventInterpreter,
)
from analyzer.ai.approvals.dual_control import DualApprovalStatus, DualControlManager, DualControlUnavailable, UserRole
from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.providers.activation import RuntimeActivationUnavailable, activate_locked_provider
from analyzer.ai.rag.retriever import KnowledgeRetriever
from analyzer.ai.rag.reviewed_registry import ReviewedKnowledgeUnavailable, build_reviewed_retriever
from analyzer.ai.policy.protected_assets import PROTECTED_IPS, PROTECTED_NETWORKS
from analyzer.ai.schemas.actions import (
    ActionType,
    ApprovalStatus,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)
from analyzer.alerting.dispatcher import NotificationDispatcher
from analyzer.detection.correlation_engine import CorrelationEngine, Incident
from analyzer.models import DataProvenance, NormalizedAlert, Severity
from analyzer.investigation import build_investigation_report
from analyzer.parsers.eve_parser import stream_eve_log
from analyzer.parsers.snort_parser import stream_snort_log
from dashboard.audit import get_audit_logs, record_audit_log
from dashboard.telemetry import (
    get_asset_detail_telemetry,
    get_assets_telemetry,
    get_dashboard_summary_telemetry,
    get_network_interfaces_telemetry,
    get_security_policies_telemetry,
    get_sensors_telemetry,
    get_threats_countries_data,
    get_traffic_analysis_data,
    load_normalized_alerts,
)
from dashboard.rules_manager import get_all_detection_rules
from dashboard.elk_client import (
    get_elk_observation_context,
    get_elk_cluster_health,
    get_elk_events,
    get_elk_stats,
    get_elk_timeline,
)
from dashboard.elk_observations import append_elk_observation_markdown
from dashboard.elk_runtime import get_elk_runtime
from dashboard.websocket_manager import ws_manager


# Background Broadcaster Task
async def background_telemetry_broadcaster():
    while True:
        try:
            await asyncio.sleep(3.0)
            if any(len(conns) > 0 for conns in ws_manager.active_connections.values()):
                summary = get_dashboard_summary_telemetry()
                await ws_manager.broadcast({
                    "type": "TICK",
                    "timestamp": datetime.now(UTC).isoformat(),
                    "kpis": summary["kpis"],
                    "system": summary["system_telemetry"],
                }, "stream")
        except asyncio.CancelledError:
            break
        except (RuntimeError, OSError):
            await asyncio.sleep(1.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(background_telemetry_broadcaster())
    yield
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(
    title="SOC Lab - Suricata, Snort & AI Copilot Monitoring Center",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Same-origin console only; reject untrusted Host headers (DNS rebinding) and retired writes.
app.add_middleware(SafeWriteBoundary)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"],
)


@app.exception_handler(ApprovalRepositoryError)
@app.exception_handler(DualControlUnavailable)
async def approval_store_unavailable(_request: Request, _error):
    return JSONResponse(status_code=503, content={"detail": "LOCAL_APPROVAL_STORE_UNAVAILABLE"},
                        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.exception_handler(RequestValidationError)
async def case_review_validation_error(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/api/console/investigation-work"):
        return JSONResponse(status_code=422, content={"detail": "INVESTIGATION_WORK_INPUT_INVALID"},
                            headers=CONSOLE_HEADERS)
    if re.fullmatch(
        r"/api/console/(?:cases/[^/]+/(?:ai-analysis/review|ai-briefing(?:/review)?|improvements)"
        r"|integrated-assets/[^/]+/ai-briefing(?:/review)?)", request.url.path
    ):
        return JSONResponse(status_code=422, content={"detail": "AI_REVIEW_INPUT_INVALID"},
                            headers=CONSOLE_HEADERS)
    return await request_validation_exception_handler(request, exc)

STATIC_DIR = Path(__file__).parent / "static"


class ConsoleStaticFiles(StaticFiles):
    """Publish the new operational shell assets; retain old files privately."""

    async def get_response(self, path: str, scope):
        if path.replace("\\", "/") not in {"console.css", "console.js", "workspace.js", "investigation-work.js", "shift-handover.js",
                        "canary-work-summary.js", "canary-work-summary.css",
                        "operations-overview.js", "operations-overview.css",
                        "security-audit-intel.js", "security-audit-intel.css",
                        "soc-pillars.js",
                        "firewall-terminal.js", "firewall-terminal.css",
                        "vendor/tabler-icons/activity.svg", "vendor/tabler-icons/terminal-2.svg",
                        "vendor/tabler-icons/world-www.svg", "vendor/tabler-icons/clipboard-list.svg",
                        "vendor/tabler-icons/database.svg"}:
            raise HTTPException(status_code=404, detail="CONSOLE_STATIC_ASSET_NOT_FOUND")
        response = await super().get_response(path, scope)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"
        return response


if STATIC_DIR.exists():
    app.mount("/static", ConsoleStaticFiles(directory=str(STATIC_DIR)), name="static")

SURICATA_LOG = Path(os.getenv("SURICATA_EVE_PATH", "logs/suricata/eve.json"))
SNORT_LOG = Path(os.getenv("SNORT_ALERT_PATH", "logs/snort/alert_json.txt"))

from analyzer.ai.providers.mock_provider import MockLLMProvider
from analyzer.ai.providers.ollama_provider import (
    ModelAnalysisUnavailable,
    OllamaProvider,
    preflight_incident_input,
)

# Core AI Components
approval_repo = ApprovalRepository()
action_executor = ActionExecutor(mode=ExecutionMode.DRY_RUN)
notification_dispatcher = NotificationDispatcher()
dual_control_manager = DualControlManager()

llm_provider_env = os.getenv("LLM_PROVIDER", "").strip().lower()
initial_provider = None
if llm_provider_env in ("ollama", "live", "real"):
    try:
        # Configuration is not model/runtime acceptance; startup never probes it.
        initial_provider = OllamaProvider(
            endpoint=os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434"),
            model=os.getenv("LLM_MODEL"),
            timeout_seconds=float(os.getenv("LLM_TIMEOUT", "240.0")),
            enable_fallback=False,
        )
    except (TypeError, ValueError):
        logging.getLogger(__name__).warning("AI provider configuration invalid; Core remains available.")
elif llm_provider_env == "mock":
    # Explicit synthetic fixture mode, never an implicit operational fallback.
    initial_provider = MockLLMProvider()

try:
    initial_retriever = build_reviewed_retriever()
except ReviewedKnowledgeUnavailable:
    logging.getLogger(__name__).warning("Reviewed knowledge unavailable; Core remains available.")
    initial_retriever = KnowledgeRetriever()
orchestrator = AIOrchestrator(provider=initial_provider, retriever=initial_retriever,
                              approval_repo=approval_repo)
interpreter = SecurityEventInterpreter()
incident_ai_analyses: dict[str, dict[str, Any]] = {}
incident_ai_sources: dict[str, tuple[int, str]] = {}
case_ai_drafts: dict[str, dict[str, Any]] = {}
case_ai_bindings: dict[str, tuple[int, str, str]] = {}
case_ai_review_store: CaseAIReviewStore | None = None
case_improvements: CaseImprovementService | None = None
briefing_case_improvements: BriefingImprovementService | None = None
BRIEFING_IMPROVEMENT_CASE = "web-sql-20261126-01"
IMPROVEMENT_CASE_IDS = frozenset({"web-sql-20261125", "diagnostic-20261124", BRIEFING_IMPROVEMENT_CASE})
case_ai_lock = threading.RLock()
case_ai_inflight: set[str] = set()


class CaseAIDraftReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    draft_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    decision: Literal["ACCEPT", "REJECT"]
    reviewer: StrictStr = Field(min_length=1, max_length=80)
    reason: StrictStr = Field(min_length=1, max_length=2000)
    corrected_summary: StrictStr | None = Field(default=None, max_length=1000)
    previous_review_id: StrictStr | None = Field(default=None, max_length=64)


class CaseImprovementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    draft_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    review_id: StrictStr = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    kind: Literal["PLAYBOOK_UPDATE", "DETECTION_TUNING"]


def configure_case_improvements(archive: ReviewedAIArchive | None, store: CaseFeedbackStore | None) -> None:
    """Explicit trusted local launcher; never discover files or activate a model."""
    global case_improvements
    if (archive is None) != (store is None):
        raise ValueError("EXPLICIT_CASE_FEEDBACK_SOURCES_REQUIRED")
    with case_ai_lock:
        case_improvements = CaseImprovementService(archive, store) if archive is not None else None


def configure_briefing_improvements(service: CaseBriefingService | None, store: CaseFeedbackStore | None) -> None:
    """Bind this registered native briefing; HTTP cannot expand the scope."""
    global briefing_case_improvements
    with case_ai_lock:
        if ((service is None) != (store is None) or
                service is not None and (type(service) is not CaseBriefingService or service is not _CASE_BRIEFINGS)):
            raise ValueError("EXPLICIT_CURRENT_BRIEFING_FEEDBACK_REQUIRED")
        briefing_case_improvements = BriefingImprovementService(service, store) if service is not None else None


def _briefing_improvement_source(case_id: str):
    if case_id != BRIEFING_IMPROVEMENT_CASE:
        raise FeedbackUnavailable("CASE_FEEDBACK_CASE_REQUIRED")
    return _console_case_detail(case_id)["intelligence"], {}


def _improvement_binding(case_id: str):
    return ((briefing_case_improvements, _briefing_improvement_source) if case_id == BRIEFING_IMPROVEMENT_CASE else
            (case_improvements, _case_ai_source))


def _accepted_case_questions(case_id: str):
    """Trusted, exact native-review source for the local work checklist only."""
    with case_ai_lock:
        if (case_id != BRIEFING_IMPROVEMENT_CASE or
                type(briefing_case_improvements) is not BriefingImprovementService or
                briefing_case_improvements.service is not _CASE_BRIEFINGS):
            raise FeedbackUnavailable("ACCEPTED_CASE_QUESTIONS_UNAVAILABLE")
        return briefing_case_improvements.accepted_questions(case_id, _briefing_improvement_source)


def _with_reviewed_question_answers(envelope: dict):
    """A separate review appendix, never part of the native input/source card."""
    if envelope.get("case_id") != BRIEFING_IMPROVEMENT_CASE:
        return envelope
    notes = None
    try:
        questions = _accepted_case_questions(BRIEFING_IMPROVEMENT_CASE)
        work = _WORK_CONSOLE._detail("cf22b265-d06c-4a0c-b1e1-6308073f2005")
        notes = load_reviewed_answers(envelope, questions, work)
    except (HTTPException, FeedbackUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        pass
    return {**envelope, "reviewed_answer_notes": notes}


def configure_case_ai_reviews(store: CaseAIReviewStore | None) -> None:
    """Trusted local launcher only; an HTTP caller cannot select a journal path."""
    global case_ai_review_store
    if store is not None and type(store) is not CaseAIReviewStore:
        raise ValueError("EXPLICIT_LOCAL_REVIEW_STORE_REQUIRED")
    with case_ai_lock:
        case_ai_review_store = store


class ReviewActionRequest(BaseModel):
    reviewer: str = Field(default="soc-analyst", description="Username or ID of reviewing analyst")
    notes: str | None = Field(default=None, description="Analyst review notes or justification")
    auto_execute: bool = Field(default=False, description="Explicitly request separate approved execution")


class InterpretRequest(BaseModel):
    target_type: str = Field(default="alert", description="'alert' or 'incident'")
    signature: str | None = None
    category: str | None = None
    severity: str | None = None
    mitre_id: str | None = None
    incident_id: str | None = None


@app.get("/api/health")
@app.get("/health")
def health_check():
    now = datetime.now(UTC)
    with _CONSOLE_LIVE_LOCK:
        reader, expires = _CONSOLE_LIVE_ADAPTER, _CONSOLE_REVIEW_EXPIRES
    cached = None
    if reader is not None:
        cached = {"collection": {"status": "NOT_VERIFIED"}, "meta": {"live_connected": False}}
        acquired = False
        try:
            acquired = reader._lock.acquire(blocking=False)
            if acquired:
                cached = reader.snapshot(now=now)  # Existing cache only; no refresh or remote probe.
        except (ConsoleLiveError, OSError, ValueError, TypeError, AttributeError, RuntimeError):
            cached = {"collection": {"status": "QUERY_FAILED"}, "meta": {"live_connected": False}}
        finally:
            if acquired:
                reader._lock.release()
    with case_ai_lock:
        provider, case_service = orchestrator.provider, _CASE_BRIEFINGS
    with _INTEGRATED_ASSETS_LOCK:
        asset_service = _ASSET_BRIEFINGS
    readiness = build_service_readiness(now=now, reader_snapshot=cached, reader_review_expires=expires,
                                       provider=provider, case_briefings=case_service, asset_briefings=asset_service)
    return {
        "status": "healthy",
        "scope": "application_liveness",
        "runtime_verified": False,
        "pipeline_status": "NOT VERIFIED",
        "service": "soc-dashboard",
        "timestamp": now.isoformat(),
        "eve_log_exists": SURICATA_LOG.exists(),
        "snort_log_exists": SNORT_LOG.exists(),
        **readiness,
        "readiness_scope": "CONFIGURATION_AND_CACHE_ONLY",
        "legacy_writes_enabled": False,
    }


def get_all_alerts(include_synthetic: bool = False) -> list[NormalizedAlert]:
    alerts: list[NormalizedAlert] = []
    sources = [(SURICATA_LOG, stream_eve_log, False), (SNORT_LOG, stream_snort_log, False)]
    if include_synthetic:
        synthetic_dir = Path("logs/synthetic")
        sources.extend([
            (synthetic_dir / "suricata/eve.json", stream_eve_log, True),
            (synthetic_dir / "snort/alert_json.txt", stream_snort_log, True),
        ])
    seen_paths: set[Path] = set()
    for path, stream, synthetic in sources:
        resolved = path.resolve()
        if resolved in seen_paths or not path.exists():
            continue
        seen_paths.add(resolved)
        for index, alert in enumerate(stream(path)):
            if synthetic or resolved.is_relative_to(Path("logs/synthetic").resolve()):
                alert.data_provenance = DataProvenance.SYNTHETIC
            if not include_synthetic and alert.data_provenance == DataProvenance.SYNTHETIC:
                continue
            source_record = json.dumps(alert.raw_data, sort_keys=True, ensure_ascii=False)
            key = f"{resolved}:{index}:{source_record}"
            engine = "suri" if alert.engine.value == "SURICATA" else "snort"
            alert.id = f"EV-{engine}-{hashlib.sha256(key.encode()).hexdigest()[:16]}"
            alert.source_path = str(path)
            alerts.append(alert)
    alerts.sort(key=lambda x: x.timestamp, reverse=True)
    return alerts


def _get_logs_signature() -> tuple:
    s_mtime = SURICATA_LOG.stat().st_mtime if SURICATA_LOG.exists() else 0.0
    s_size = SURICATA_LOG.stat().st_size if SURICATA_LOG.exists() else 0
    sn_mtime = SNORT_LOG.stat().st_mtime if SNORT_LOG.exists() else 0.0
    sn_size = SNORT_LOG.stat().st_size if SNORT_LOG.exists() else 0
    return (str(SURICATA_LOG), s_mtime, s_size, str(SNORT_LOG), sn_mtime, sn_size)


_cached_signature: tuple | None = None
_cached_incidents: list[Incident] | None = None
_cached_incidents_time: float = 0.0
_cached_incidents_serialized: list[dict] | None = None
_cached_incidents_serialized_time: float = 0.0


def get_current_incidents(include_synthetic: bool = False) -> list[Incident]:
    global _cached_signature, _cached_incidents, _cached_incidents_time, _cached_incidents_serialized
    now = time.time()
    sig = _get_logs_signature()
    if not include_synthetic and _cached_incidents is not None and sig == _cached_signature and (now - _cached_incidents_time) < 15.0:
        return _cached_incidents

    alerts = get_all_alerts(include_synthetic=include_synthetic)
    engines: dict[DataProvenance, CorrelationEngine] = {}
    incidents_by_id: dict[str, Incident] = {}
    for a in reversed(alerts):
        engine = engines.setdefault(a.data_provenance, CorrelationEngine())
        inc = engine.process_alert(a)
        if inc:
            if a.data_provenance == DataProvenance.SYNTHETIC:
                inc.incident_id = f"SYNTHETIC-{inc.incident_id}"
            incidents_by_id[inc.incident_id] = inc
    if include_synthetic:
        return list(incidents_by_id.values())
    _cached_incidents = list(incidents_by_id.values())
    _cached_incidents_time = now
    _cached_signature = sig
    _cached_incidents_serialized = None
    return _cached_incidents


@app.get("/api/stats")
def get_stats(include_synthetic: bool = False):
    alerts = get_all_alerts(include_synthetic=include_synthetic)
    total = len(alerts)
    critical = sum(1 for a in alerts if a.severity == Severity.CRITICAL)
    high = sum(1 for a in alerts if a.severity == Severity.HIGH)
    medium = sum(1 for a in alerts if a.severity == Severity.MEDIUM)
    low_info = total - (critical + high + medium)

    engine_counts = Counter(a.engine.value for a in alerts)
    category_counts = Counter(a.category for a in alerts)
    top_src_ips = Counter(a.src_ip for a in alerts).most_common(5)
    top_dst_ports = Counter(str(a.dst_port) for a in alerts if a.dst_port).most_common(5)

    incidents = get_current_incidents(include_synthetic=include_synthetic)
    pending_approvals = sum(1 for r in approval_repo.list_all()
                            if r.authorization is None and r.status == ApprovalStatus.PENDING)

    return {
        "include_synthetic": include_synthetic,
        "provenance_counts": dict(Counter(a.data_provenance.value for a in alerts)),
        "runtime_verified": False,
        "total_alerts": total,
        "critical_alerts": critical,
        "high_alerts": high,
        "medium_alerts": medium,
        "low_info_alerts": low_info,
        "engine_distribution": dict(engine_counts),
        "category_distribution": dict(category_counts),
        "top_attackers": top_src_ips,
        "top_targeted_ports": top_dst_ports,
        "incident_count": len(incidents),
        "pending_approvals": pending_approvals,
    }


@app.get("/api/alerts")
def get_alerts(limit: int = 50, severity: str | None = None, include_synthetic: bool = False):
    alerts = get_all_alerts(include_synthetic=include_synthetic)
    if severity:
        alerts = [a for a in alerts if a.severity.value == severity.upper()]
    return [a.model_dump() for a in alerts[:limit]]


@app.get("/api/incidents")
def get_incidents(include_synthetic: bool = False):
    global _cached_incidents_serialized, _cached_incidents_serialized_time
    now = time.time()
    incidents = get_current_incidents(include_synthetic=include_synthetic)
    if not include_synthetic and _cached_incidents_serialized is not None and (now - _cached_incidents_serialized_time) < 15.0:
        return _cached_incidents_serialized

    results = []
    for inc in incidents:
        d = inc.model_dump()
        d["provenance_counts"] = dict(Counter(a.data_provenance.value for a in inc.alerts))
        d["runtime_verified"] = False
        for a in d.get("alerts", []):
            a.pop("raw_data", None)
            a.pop("payload_printable", None)
        results.append(d)
    if not include_synthetic:
        _cached_incidents_serialized = results
        _cached_incidents_serialized_time = now
    return results


# -------------------------------------------------------------
# SOAR Tier-1 Real-Time Alert Dispatcher API Endpoints
# -------------------------------------------------------------

@app.get("/api/notifications/config")
def get_notification_config():
    return notification_dispatcher.get_masked_config()


@app.get("/api/notifications/history")
def get_notification_history(limit: int = 50):
    records = notification_dispatcher.history
    return [r.model_dump() for r in records[-limit:]]


class NotificationTestRequest(BaseModel):
    channel: str | None = Field(default=None, description="Optional channel filter: 'slack', 'discord', 'webhook'")


@app.post("/api/notifications/test")
async def send_test_notification_endpoint(req: NotificationTestRequest | None = None):
    channel = req.channel if req else None
    result = await notification_dispatcher.send_test_notification(channel=channel)
    return result


class ManualDispatchRequest(BaseModel):
    incident_id: str
    force: bool = Field(default=True, description="Bypass cooldown throttling")


@app.post("/api/notifications/dispatch")
async def manual_dispatch_incident(req: ManualDispatchRequest):
    incidents = get_current_incidents()
    target_inc = next((i for i in incidents if i.incident_id == req.incident_id), None)
    if not target_inc:
        raise HTTPException(status_code=404, detail=f"Incident '{req.incident_id}' not found")
    result = await notification_dispatcher.dispatch_incident(target_inc, force=req.force)
    return result


# -------------------------------------------------------------
# PCAP Evidence, Session Carving & Forensic API Endpoints
# -------------------------------------------------------------

@app.get("/api/pcap/list")
def list_pcap_scenarios():
    """List verified attack scenario PCAP files with SHA-256 integrity."""
    return pcap_carver_engine.list_scenarios()


@app.get("/api/pcap/download/{filename}")
def download_pcap_file(filename: str):
    """Download verified PCAP file with strict Path Traversal guard and X-PCAP-SHA256 header."""
    try:
        content, metadata = pcap_carver_engine.get_verified_capture(filename)
        return Response(
            content=content,
            media_type="application/vnd.tcpdump.pcap",
            headers={
                "X-PCAP-SHA256": metadata["sha256"],
                "X-Data-Provenance": metadata.get("data_provenance", "UNKNOWN"),
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"PCAP file '{filename}' not found.")
    except PcapIntegrityError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/pcap/inspect/{filename}")
def inspect_pcap_file(filename: str, max_packets: int = 50):
    """Parse packet headers and frame summaries with Wireshark-compatible hex dumps."""
    try:
        return pcap_carver_engine.inspect_pcap(filename, max_packets=max_packets)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"PCAP file '{filename}' not found.")
    except PcapIntegrityError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


class PcapCarveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str | None = None
    scenario: str | None = None
    query: str | None = None
    signature: str | None = None
    sid: StrictInt | StrictStr | None = None
    src_ip: str | None = None
    src_port: StrictInt | StrictStr | None = None
    dest_ip: str | None = None
    dest_port: StrictInt | StrictStr | None = None
    dst_ip: str | None = None
    dst_port: StrictInt | StrictStr | None = None
    port: StrictInt | StrictStr | None = None
    protocol: StrictStr | StrictInt | None = None
    proto: StrictStr | StrictInt | None = None
    bidirectional: StrictBool = False


@app.post("/api/pcap/carve")
def carve_pcap_session(req: PcapCarveRequest):
    """Carve session packet evidence based on 5-Tuple, signature, or scenario."""
    try:
        return pcap_carver_engine.carve_by_query(req.model_dump(exclude_none=True))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except PcapIntegrityError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# -------------------------------------------------------------
# AI Copilot, Localization & HITL Approval API Endpoints
# -------------------------------------------------------------

@app.get("/api/localization/dictionary")
def get_localization_dictionary():
    return {
        "common_ui": COMMON_UI_KO,
        "severities": SEVERITY_MAP,
        "engines": ENGINE_MAP,
        "attack_stages": ATTACK_STAGE_MAP,
        "signatures": SIGNATURE_MAP,
        "mitre_techniques": MITRE_TECHNIQUE_MAP,
        "policy_verdicts": POLICY_VERDICT_MAP,
        "approval_statuses": APPROVAL_STATUS_MAP,
        "action_types": ACTION_TYPE_MAP,
        "execution_modes": EXECUTION_MODE_MAP,
    }


@app.post("/api/ai/xai/explain")
@app.post("/api/xai/explain")
def get_xai_explanation(req: Request):
    """Unavailable until verified evidence and measured features are wired."""
    # While unavailable, do not parse/reflect any body or client proof assertion.
    try:
        return xai_engine.explain_threat({})
    except EvidenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=exc.response()) from None


@app.get("/api/ai/xai/default/{scenario}")
def get_default_xai_scenario(scenario: str):
    """Scenario labels cannot supply evidence for an unavailable capability."""
    try:
        return xai_engine.explain_threat({"scenario": scenario})
    except EvidenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=exc.response()) from None


@app.get("/api/ai/hypotheses/{incident_id}")
def get_incident_hypotheses(
    incident_id: str,
    attacker_ip: str = "10.77.20.20",
    target_ip: str = "10.77.30.20",
    scenario: str | None = None,
):
    """No incident label or address establishes verified hypothesis evidence."""
    try:
        report = hypothesis_engine.evaluate_incident(
            incident_id=incident_id,
            attacker_ip=attacker_ip,
            target_ip=target_ip,
            scenario=scenario,
        )
        return report.model_dump()
    except EvidenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=exc.response()) from None


@app.post("/api/ai/hypotheses/evaluate")
def evaluate_security_hypotheses(req: Request):
    """Fail closed without parsing client-asserted evidence or credentials."""
    try:
        report = hypothesis_engine.evaluate_custom({})
        return report.model_dump()
    except EvidenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=exc.response()) from None


# =============================================================================
# SOAR Active Quarantine & 1-Click Rollback Safeguard API
# =============================================================================
@app.get("/api/soar/quarantine/list")
def get_quarantine_list(include_historical: bool = True):
    """List active and historical SOAR quarantine records with real-time remaining TTL."""
    records = quarantine_manager.list_quarantines(include_historical=include_historical)
    return [r.model_dump() for r in records]


@app.get("/api/soar/quarantine/stats")
def get_quarantine_stats():
    """Get active, expired, rolled-back quarantine statistics."""
    stats = quarantine_manager.get_stats()
    return stats.model_dump()


@app.post("/api/soar/quarantine/apply")
def apply_ip_quarantine(req: QuarantineApplyRequest):
    """Apply active quarantine with designated TTL to Gateway firewall."""
    record = quarantine_manager.quarantine_ip(
        ip=req.ip,
        reason=req.reason,
        ttl_seconds=req.ttl_seconds,
        operator=req.operator,
        rule_override=req.rule_override,
    )
    return {"status": "success", "record": record.model_dump()}


@app.post("/api/soar/quarantine/{quarantine_id}/rollback")
def rollback_ip_quarantine(quarantine_id: str, req: QuarantineRollbackRequest):
    """Instantly rollback a quarantine record to restore firewall connectivity."""
    ok, rec_or_err = quarantine_manager.rollback_quarantine(
        quarantine_id=quarantine_id,
        operator=req.operator,
        reason=req.reason,
    )
    if not ok:
        return JSONResponse(status_code=400, content={"error": rec_or_err})
    return {"status": "success", "record": rec_or_err.model_dump() if hasattr(rec_or_err, "model_dump") else rec_or_err}


# =============================================================================
# MITRE ATT&CK 14-Tactics Matrix & Dynamic Heatmap API
# =============================================================================
@app.get("/api/threats/mitre/matrix")
def get_mitre_matrix():
    """Read repository catalogue/declarations; runtime coverage is unmeasured."""
    report = mitre_matrix_engine.get_matrix_report()
    return report.model_dump()


@app.get("/api/threats/mitre/techniques/{technique_id}")
def get_mitre_technique_detail(technique_id: str):
    """Retrieve detailed metadata, mapped SIDs, and mitigation guidance for a specific ATT&CK technique."""
    tech = mitre_matrix_engine.get_technique(technique_id)
    if not tech:
        return JSONResponse(status_code=404, content={"detail": "TECHNIQUE_NOT_FOUND", "error": "TECHNIQUE_NOT_FOUND"})
    return tech.model_dump()


@app.post("/api/ai/interpret")

def interpret_event(req: InterpretRequest):
    if req.target_type == "incident" and req.incident_id:
        incidents = get_current_incidents()
        matched = _unique_incident(incidents, req.incident_id)
        return interpreter.interpret_incident(matched.model_dump())
    elif req.signature:
        return interpreter.interpret_alert(
            signature=req.signature,
            category=req.category or "",
            severity=req.severity or "MEDIUM",
            mitre_id=req.mitre_id
        )
    else:
        return JSONResponse(status_code=400, content={"error": "Either signature or incident_id must be provided."})


@app.get("/api/ai/health")
def get_ai_health():
    try:
        records = [r for r in approval_repo.list_all() if r.authorization is None]
    except ApprovalRepositoryError:
        records = None
    provider = orchestrator.provider
    is_mock = isinstance(provider, MockLLMProvider)
    knowledge_chunks = orchestrator.retriever.store.chunks
    knowledge_documents = {chunk.file_path for chunk in knowledge_chunks}
    return {
        "status": "configured" if provider is not None else "not_configured",
        "configured": provider is not None,
        "ready": False,
        "runtime_status": "NOT VERIFIED",
        "model_executed": False,
        "analysis_scope": "ANALYSIS_ONLY",
        "automatic_actions_enabled": False,
        "provider": provider.provider_name if provider is not None else None,
        "provider_model": provider.model_name if provider is not None else None,
        "is_mock_provider": is_mock,
        "provider_status_label": ("합성 시험용 Mock · 실제 모델 미실행" if is_mock else
                                  "로컬 provider 설정됨 · 추론 미검증" if provider is not None else
                                  "AI provider 미설정 · 모델 미실행"),
        "tools_available": len(orchestrator.tools.list_tools()),
        "tools": orchestrator.tools.list_tools(),
        "rag_documents_loaded": len(knowledge_documents),
        "rag_chunks_loaded": len(knowledge_chunks),
        "reviewed_knowledge": {
            "loaded_documents": len(knowledge_documents),
            "content_origin": "REVIEWED_DERIVED_KNOWLEDGE",
            "scope": "RETAINED_CASE_REFERENCE_ONLY",
            "registration_status": "REGISTERED_CURRENT" if len(knowledge_documents) == 2 else "UNAVAILABLE",
        },
        "approval_store_status": "UNAVAILABLE" if records is None else "AVAILABLE",
        "approval_stats_scope": "LOCAL_SELF_REPORTED_LEGACY_TICKETS_ONLY",
        "approval_stats": None if records is None else {
            "total": len(records),
            "pending": sum(1 for r in records if r.status == ApprovalStatus.PENDING),
            "approved": sum(1 for r in records if r.status == ApprovalStatus.APPROVED),
            "rejected": sum(1 for r in records if r.status == ApprovalStatus.REJECTED),
            "executed": sum(1 for r in records if r.status == ApprovalStatus.EXECUTED),
            "expired": sum(1 for r in records if r.status == ApprovalStatus.EXPIRED),
        },
        "protected_assets_count": len(PROTECTED_IPS) + len(PROTECTED_NETWORKS),
    }


class ProviderSelectRequest(BaseModel):
    provider: str | None = Field(default=None, description="Explicit provider: ollama, mock or disabled")
    provider_type: str | None = Field(default=None, description="Alias for provider")
    model: str | None = Field(default=None, description="Explicit operator-selected model; no implicit model")
    model_name: str | None = Field(default=None, description="Alias for model")
    timeout_seconds: float = Field(default=180.0, gt=0, le=300, allow_inf_nan=False)


@app.post("/api/ai/provider/select")
def select_ai_provider(req: ProviderSelectRequest):
    prov = (req.provider_type or req.provider or "").strip().lower()
    mod = req.model_name or req.model
    if prov in ("ollama", "live", "real"):
        if not mod or not mod.strip():
            return JSONResponse(status_code=400, content={"error": "AI_MODEL_SELECTION_REQUIRED"})
        try:
            new_provider = activate_locked_provider(model=mod, timeout_seconds=req.timeout_seconds)
        except (RuntimeActivationUnavailable, RuntimeError, ValueError, TypeError, OSError):
            return JSONResponse(status_code=503, content={"error": "AI_RUNTIME_ACTIVATION_UNAVAILABLE"})
    elif prov == "mock":
        new_provider = MockLLMProvider()
    elif prov == "disabled":
        new_provider = None
    else:
        return JSONResponse(status_code=400, content={"error": "AI_PROVIDER_SELECTION_INVALID"})

    with case_ai_lock:
        orchestrator.provider = new_provider
        incident_ai_analyses.clear()
        incident_ai_sources.clear()
        case_ai_drafts.clear()
        case_ai_bindings.clear()
    is_mock = isinstance(new_provider, MockLLMProvider)
    return {
        "status": "success",
        "provider": new_provider.provider_name if new_provider is not None else None,
        "provider_model": new_provider.model_name if new_provider is not None else None,
        "is_mock_provider": is_mock,
        "model_executed": False,
        "runtime_status": "NOT VERIFIED",
        "provider_status_label": ("합성 시험용 Mock · 실제 모델 미실행" if is_mock else
                                  "로컬 provider 선택됨 · 추론 미검증" if new_provider is not None else
                                  "AI provider 미설정 · 모델 미실행"),
    }


@app.get("/api/ai/protected-assets")
def get_ai_protected_assets():
    return {
        "protected_ips": PROTECTED_IPS,
        "protected_networks": [str(n) for n in PROTECTED_NETWORKS],
    }


@app.post("/api/incidents/{incident_id}/ai-investigate")
def ai_investigate_incident(incident_id: str):
    incidents = get_current_incidents()
    try:
        matched_incident = _unique_incident(incidents, incident_id)
    except HTTPException as error:
        return JSONResponse(status_code=error.status_code, content={"error":
            "Incident not found." if error.status_code == 404 else error.detail})

    incident_ai_analyses.pop(incident_id, None)
    incident_ai_sources.pop(incident_id, None)
    try:
        binding = _ai_incident_binding(matched_incident)
        analysis, _ = orchestrator.investigate_incident(matched_incident)
        analysis_dict = analysis.model_dump(mode="json")
        current = _unique_incident(get_current_incidents(), incident_id)
        if current is None or binding != _ai_incident_binding(current):
            raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED")
    except HTTPException:
        return JSONResponse(status_code=409, content={"status": "BLOCKED", "error": "AI_INPUT_OR_PROVIDER_CHANGED",
            "model_result_available": False, "approval_requests": []})
    except AIAnalysisUnavailable as exc:
        return JSONResponse(status_code=503, content={
            "status": "BLOCKED", "error": str(exc), "model_result_available": False,
            "approval_requests": [],
        })
    except (RuntimeError, ValueError, TypeError, OSError):
        return JSONResponse(status_code=503, content={
            "status": "BLOCKED", "error": "AI_ANALYSIS_UNAVAILABLE",
            "model_result_available": False, "approval_requests": [],
        })
    incident_ai_analyses[incident_id] = analysis_dict
    incident_ai_sources[incident_id] = binding

    return {
        "status": "draft",
        "incident_id": incident_id,
        "analysis": analysis_dict,
        "approval_requests": [],
        "analysis_scope": "ANALYSIS_ONLY",
    }


@app.get("/api/incidents/{incident_id}/ai-analysis")
def get_incident_ai_analysis(incident_id: str):
    if incident_id in incident_ai_analyses:
        try:
            current = _unique_incident(get_current_incidents(), incident_id)
            if current is not None and incident_ai_sources.get(incident_id) == _ai_incident_binding(current):
                return incident_ai_analyses[incident_id]
        except (HTTPException, ValueError, TypeError, OSError):
            pass  # Invalid current input invalidates the previous draft.
        incident_ai_analyses.pop(incident_id, None)
        incident_ai_sources.pop(incident_id, None)
    return JSONResponse(
        status_code=404,
        content={"error": f"No AI analysis found for incident '{incident_id}'. Please trigger investigation first."}
    )


def _ai_incident_binding(incident) -> tuple[int, str]:
    """Local cache identity, not evidence/runtime attestation or an event field."""
    import hashlib

    values = incident.model_dump(mode="json")
    for index, alert in enumerate(incident.alerts):
        if alert.raw_evidence is not None:
            alert.raw_evidence.assert_record(alert.raw_data)
            values["alerts"][index].pop("id", None)
            values["alerts"][index]["original_sha256"] = alert.raw_evidence.sha256
    content = json.dumps(values, sort_keys=True, ensure_ascii=False)
    return id(orchestrator.provider), hashlib.sha256(content.encode("utf-8")).hexdigest()


# =============================================================================
# Observed investigation reports; scenario templates require explicit selection.
# =============================================================================
def _unique_incident(incidents, incident_id):
    """An IP prefix is not an incident identity; collisions are not resolvable by order."""
    if type(incident_id) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", incident_id) is None:
        raise HTTPException(status_code=422, detail="INVALID_INCIDENT_ID")
    matches = [item for item in incidents if item.incident_id == incident_id]
    if not matches:
        raise HTTPException(status_code=404, detail="INCIDENT_NOT_FOUND")
    if len(matches) != 1:
        raise HTTPException(status_code=409, detail="AMBIGUOUS_INCIDENT_ID")
    return matches[0]


def _select_incident_report(
    incident_id: str, *, source: str, scenario: str, include_synthetic: bool,
):
    # IDs are display/lookup keys, never filesystem paths or download filenames.
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", incident_id) is None:
        raise HTTPException(status_code=422, detail="INVALID_INCIDENT_ID")
    if source == "template":
        try:
            return incident_report_engine.generate_report(incident_id, scenario=scenario)
        except EvidenceUnavailable as exc:
            raise HTTPException(status_code=503, detail=exc.response()) from None
    if source != "observed":
        raise HTTPException(status_code=422, detail="UNSUPPORTED_REPORT_SOURCE")
    incidents = get_current_incidents(include_synthetic=include_synthetic)
    matches = [item for item in incidents if item.incident_id == incident_id]
    if not matches:
        raise HTTPException(status_code=404, detail="OBSERVED_INCIDENT_NOT_FOUND")
    if len(matches) != 1:
        raise HTTPException(status_code=409, detail="AMBIGUOUS_INCIDENT_ID")
    selected = matches[0]
    if not include_synthetic and any(
        alert.data_provenance == DataProvenance.SYNTHETIC for alert in selected.alerts
    ):
        raise HTTPException(status_code=404, detail="OBSERVED_INCIDENT_NOT_FOUND")
    try:
        # Correlation verdicts and signature-derived stages are heuristic. They
        # do not supply an analyst decision, PCAP link or confirmed compromise.
        report = build_investigation_report(incident_id, selected.alerts)
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=409, detail="INVALID_OBSERVED_EVIDENCE") from None
    if not include_synthetic and any(
        alert.data_provenance == DataProvenance.SYNTHETIC for alert in report.alerts
    ):
        raise HTTPException(status_code=404, detail="OBSERVED_INCIDENT_NOT_FOUND")
    return report


@app.get("/api/incidents/{incident_id}/report")
def get_incident_report(
    incident_id: str, scenario: str = "MULTI",
    source: Literal["observed", "template"] = "observed", include_synthetic: bool = False,
):
    """Return known input evidence by default, or an explicitly chosen template."""
    report = _select_incident_report(incident_id, source=source, scenario=scenario,
                                     include_synthetic=include_synthetic)
    result = report.model_dump(mode="json")
    if source == "observed":
        # A preview from this exact report avoids a second, potentially changed
        # log read. The UI renders this as text, never as executable Markdown.
        result["rendered_markdown"] = report.to_markdown()
    return JSONResponse(content=result, headers={"Cache-Control": "no-store"})


@app.get("/api/incidents/{incident_id}/report/markdown")
def get_incident_report_markdown(
    incident_id: str, scenario: str = "MULTI",
    source: Literal["observed", "template"] = "observed", include_synthetic: bool = False,
):
    """Export the explicitly selected source without a synthetic fallback."""
    report = _select_incident_report(incident_id, source=source, scenario=scenario,
                                     include_synthetic=include_synthetic)
    md_content = report.to_markdown()
    return PlainTextResponse(
        content=md_content,
        media_type="text/markdown",
        headers={"Content-Disposition": 'inline; filename="incident-report.md"',
                 "Cache-Control": "no-store"}
    )


@app.get("/api/incidents/{incident_id}/report/print", response_class=HTMLResponse)
@app.get("/api/incidents/{incident_id}/report/html", response_class=HTMLResponse)
def get_incident_report_printable_html(
    incident_id: str, scenario: str = "MULTI",
    source: Literal["observed", "template"] = "observed", include_synthetic: bool = False,
):
    """Render a report from the same source selection as JSON and Markdown."""
    report = _select_incident_report(incident_id, source=source, scenario=scenario,
                                     include_synthetic=include_synthetic)
    return HTMLResponse(
        content=report.to_html_printable(),
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        },
    )


@app.get("/api/action-proposals")
def get_action_proposals(incident_id: str | None = None):
    records = approval_repo.list_all(incident_id=incident_id)
    return [r.model_dump(mode="json") for r in records if r.authorization is None]


@app.get("/api/action-proposals/{approval_id}")
def get_single_action_proposal(approval_id: str):
    rec = approval_repo.get(approval_id)
    if not rec or rec.authorization is not None:
        return JSONResponse(status_code=404, content={"error": "APPROVAL_NOT_FOUND"})
    return rec.model_dump(mode="json")


@app.post("/api/action-proposals/{approval_id}/approve")
def approve_action_proposal(approval_id: str, req: ReviewActionRequest | None = None):
    reviewer = req.reviewer if req else "soc-analyst"
    notes = req.notes if req else None
    auto_execute = req.auto_execute if req else False

    ok, rec_or_err = approval_repo.review_approval(
        approval_id=approval_id,
        decision=ApprovalStatus.APPROVED,
        reviewer=reviewer,
        notes=notes,
    )
    if not ok:
        return JSONResponse(status_code=400, content={"error": rec_or_err})

    exec_output = None
    if auto_execute:
        executed, exec_output = approval_repo.execute_approved(approval_id, action_executor)
        if not executed:
            return JSONResponse(status_code=400, content={"error": exec_output})
        rec_or_err = approval_repo.get(approval_id)

    return {
        "status": "success",
        "approval_id": approval_id,
        "record": rec_or_err.model_dump(mode="json"),
        "execution_output": exec_output,
    }


@app.post("/api/action-proposals/{approval_id}/reject")
def reject_action_proposal(approval_id: str, req: ReviewActionRequest | None = None):
    reviewer = req.reviewer if req else "soc-analyst"
    notes = req.notes if req else None

    ok, rec_or_err = approval_repo.review_approval(
        approval_id=approval_id,
        decision=ApprovalStatus.REJECTED,
        reviewer=reviewer,
        notes=notes,
    )
    if not ok:
        return JSONResponse(status_code=400, content={"error": rec_or_err})

    return {
        "status": "success",
        "approval_id": approval_id,
        "record": rec_or_err.model_dump(mode="json"),
    }


@app.post("/api/action-proposals/{approval_id}/execute")
def execute_action_proposal(approval_id: str):
    rec = approval_repo.get(approval_id)
    if not rec:
        return JSONResponse(status_code=404, content={"error": f"Approval record '{approval_id}' not found."})

    ok, output = approval_repo.execute_approved(approval_id, action_executor)
    if not ok:
        return JSONResponse(status_code=400, content={"error": output})
    rec = approval_repo.get(approval_id)

    return {
        "status": "success",
        "approval_id": approval_id,
        "output": output,
        "record": rec.model_dump(mode="json"),
    }


# -------------------------------------------------------------
# Dual-Control (Two-Person Approval) Protocol API Endpoints
# -------------------------------------------------------------

class DualProposeRequest(BaseModel):
    incident_id: str
    action_type: ActionType
    target: str
    rule_syntax_preview: str
    rationale: str
    ttl_minutes: int = Field(default=60, ge=1, le=1440)


class DualFirstApproveRequest(BaseModel):
    request_id: str
    approver_id: str
    role: UserRole = UserRole.L2_ANALYST
    comment: str = "First approval verified by analyst"


class DualSecondApproveRequest(BaseModel):
    request_id: str
    approver_id: str
    role: UserRole = UserRole.L3_LEAD
    comment: str = "Second approval verified by lead/manager"
    auto_execute: bool = True


@app.post("/api/v1/approval/dual/propose")
def propose_dual_action(req: DualProposeRequest):
    target_ip = req.target.split("/")[0].strip()
    is_protected = target_ip in PROTECTED_IPS

    if is_protected:
        pol_res = PolicyValidationResult(
            is_valid=False,
            verdict=PolicyVerdict.DENIED_PROTECTED_ASSET,
            target=req.target,
            violations=[f"Target {req.target} is a critical protected asset."],
            protected_asset_details="Protected Gateway/Host Asset",
        )
    else:
        pol_res = PolicyValidationResult(
            is_valid=True,
            verdict=PolicyVerdict.ALLOWED,
            target=req.target,
        )

    action = ProposedAction(
        proposal_id=f"PROP-DUAL-{len(dual_control_manager.list_all())+1:03d}",
        incident_id=req.incident_id,
        action_type=req.action_type,
        target=req.target,
        rule_syntax_preview=req.rule_syntax_preview,
        rationale=req.rationale,
        duration_minutes=req.ttl_minutes,
    )

    rec = dual_control_manager.create_request(
        incident_id=req.incident_id,
        proposed_action=action,
        policy_result=pol_res,
    )
    return {
        "status": "success",
        "request_id": rec.request_id,
        "record": rec.model_dump(mode="json"),
    }


@app.post("/api/v1/approval/dual/first-approve")
def first_approve_dual_action(req: DualFirstApproveRequest):
    ok, res_or_err = dual_control_manager.first_approve(
        request_id=req.request_id,
        approver_id=req.approver_id,
        role=req.role,
        comment=req.comment,
    )
    if not ok:
        return JSONResponse(status_code=400, content={"error": res_or_err})
    return {
        "status": "success",
        "request_id": req.request_id,
        "record": res_or_err.model_dump(mode="json"),
    }


@app.post("/api/v1/approval/dual/second-approve")
def second_approve_dual_action(req: DualSecondApproveRequest):
    ok, res_or_err = dual_control_manager.second_approve(
        request_id=req.request_id,
        approver_id=req.approver_id,
        role=req.role,
        comment=req.comment,
    )
    if not ok:
        return JSONResponse(status_code=400, content={"error": res_or_err})

    exec_output = None
    if req.auto_execute:
        executed, exec_output = dual_control_manager.execute_approved(req.request_id, action_executor)
        if not executed:
            return JSONResponse(status_code=400, content={"error": exec_output})

    return {
        "status": "success",
        "request_id": req.request_id,
        "record": dual_control_manager.get(req.request_id).model_dump(mode="json"),
        "execution_output": exec_output,
    }


@app.get("/api/v1/approval/dual/status/{request_id}")
def get_dual_action_status(request_id: str):
    rec = dual_control_manager.get(request_id)
    if not rec:
        return JSONResponse(status_code=404, content={"error": f"Dual-control record '{request_id}' not found."})
    return rec.model_dump(mode="json")


@app.get("/api/v1/approval/dual/requests")
def list_dual_action_requests(status: DualApprovalStatus | None = None):
    records = dual_control_manager.list_all(status=status)
    return [r.model_dump(mode="json") for r in records]


@app.get("/api/reports/{report_type}")
def get_soc_report(report_type: str, case_id: str | None = None):
    """Use reviewed retained evidence; never fall back to scenario statistics."""
    if report_type not in {"executive", "incident", "daily", "audit"}:
        raise HTTPException(status_code=404, detail="REPORT_TYPE_NOT_FOUND", headers=CONSOLE_HEADERS)
    if case_id is not None and report_type != "incident":
        raise HTTPException(status_code=400, detail="CASE_ID_ONLY_FOR_INCIDENT_REPORT", headers=CONSOLE_HEADERS)
    if report_type == "incident":
        if not case_id:
            raise HTTPException(status_code=400, detail="MEASURED_CASE_ID_REQUIRED", headers=CONSOLE_HEADERS)
        # The existing case endpoint revalidates the same originals and reviewed
        # decision on every read; errors propagate without a template fallback.
        detail = json.loads(console_case(case_id).body)
        return JSONResponse(content={
            "report_id": "RETAINED-INCIDENT", "report_type": report_type,
            "report_generated_at": datetime.now(UTC).isoformat(),
            "runtime_verified": False, **detail,
        }, headers=CONSOLE_HEADERS)
    if report_type == "daily":
        raise HTTPException(status_code=503, detail="DAILY_OBSERVATION_WINDOW_NOT_VERIFIED",
                            headers=CONSOLE_HEADERS)
    if report_type == "audit":
        raise HTTPException(status_code=503, detail="VERIFIED_AUDIT_REPORT_SOURCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS)
    try:
        data = _console_with_retained_cases(get_console_snapshot())
    except (ConsoleEvidenceError, RetainedCaseError, OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="CONSOLE_EVIDENCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None
    return JSONResponse(content={
        "report_id": "RETAINED-MEASURED-SUMMARY", "report_type": report_type,
        "title": "Retained measured case summary",
        "scope": "HISTORICAL_MEASURED_EVIDENCE_ONLY",
        "report_generated_at": datetime.now(UTC).isoformat(),
        "runtime_verified": False,
        "summary": {"selected_case_count": len(data["cases"]),
                    "selected_alert_count": len(data["alerts"]),
                    "count_scope": data["historical"]["count_scope"]},
        "historical": data["historical"], "cases": data["cases"],
        "operational_metrics": None, "operational_metrics_status": "NOT VERIFIED",
        "limitations": list(data["limitations"]) + [
            "Selected retained evidence is not a complete observation window or current operating status.",
            "Defense rate, containment, timing performance and compromise are not inferred from signatures.",
        ],
    }, headers=CONSOLE_HEADERS)


# -------------------------------------------------------------
# Frontend Dashboard HTML (Professional SOC Console)
# -------------------------------------------------------------

@app.get("/threat-matrix", response_class=HTMLResponse)
def threat_matrix_page():
    # Keep the old file as history; the operational UI serves measured evidence.
    raise HTTPException(status_code=410, detail="LEGACY_VISUALIZATION_REMOVED")


INDEX_HTML_PATH = Path(__file__).parent / "templates" / "console.html"

CONSOLE_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
CONSOLE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'none'"
)

# Operator-owned configuration only: no HTTP configuration route, environment
# credential fallback, import-time connection or automatic service startup.
_CONSOLE_LIVE_ADAPTER: LiveConsoleAdapter | None = None
_CONSOLE_REVIEW_EXPIRES: datetime | None = None
_CONSOLE_LAST_REFRESH: float | None = None
_CONSOLE_LIVE_LOCK = threading.RLock()
_CONSOLE_RETAINED_CASES: ReviewedRetainedCases | None = None
_CONSOLE_CASES_LOCK = threading.RLock()
_CASE_BRIEFINGS: CaseBriefingService | None = None
_CASE_MODEL_LOCK = threading.Lock()
_INTEGRATED_ASSET_REGISTRY: IntegratedAssetRegistry | None = None
_ASSET_BRIEFINGS: AssetBriefingService | None = None
_INSPECTION_AUDIT: InspectionAuditLog | None = None
_INSPECTION_AUDIT_REQUIRED = False
_INTEGRATED_ASSETS_LOCK = threading.RLock()
_COLLECTION_LOG_READER: FixedDockerWazuhLogReader | None = None
_COLLECTION_LOG_LOCK = threading.Lock()
_COLLECTION_SERVICE_SNAPSHOT: dict | None = None
_COLLECTION_AUTH_SNAPSHOT: dict | None = None


def configure_collection_logs(reader: FixedDockerWazuhLogReader | None) -> None:
    """Trusted local launcher only; HTTP cannot select commands or log paths."""
    global _COLLECTION_LOG_READER, _COLLECTION_SERVICE_SNAPSHOT, _COLLECTION_AUTH_SNAPSHOT
    if reader is not None and type(reader) is not FixedDockerWazuhLogReader:
        raise ValueError("EXPLICIT_LOCAL_WAZUH_LOG_READER_REQUIRED")
    with _COLLECTION_LOG_LOCK:
        _COLLECTION_LOG_READER = reader
        _COLLECTION_SERVICE_SNAPSHOT = None
        _COLLECTION_AUTH_SNAPSHOT = None


@app.get("/api/console/ai-canary")
def api_canary_metadata(request: Request):
    _local_collection_read_guard(request)
    try:
        from dashboard.gateway_canary import read
        if _COLLECTION_LOG_READER is None:
            raise ValueError()
        return JSONResponse(read(_COLLECTION_LOG_READER), headers=CONSOLE_HEADERS)
    except (ValueError, TypeError, OSError, KeyError):
        raise HTTPException(503, "CANARY_METADATA_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/deception-watchlist")
def api_deception_watchlist(request: Request):
    _local_collection_read_guard(request)
    from analyzer.deception_containment import MaliciousIpFeed
    feed = MaliciousIpFeed(Path(__file__).resolve().parents[1] / "runtime" / "deception_watchlist.json")
    entries = feed.load()
    active_count = sum(1 for row in entries if row.get("status") == "BLOCKED")
    return JSONResponse(
        {
            "schema_version": 1,
            "scope": "AEGIS_DECEPTION_MALICIOUS_IP_FEED",
            "active_blocked_count": active_count,
            "total_recorded_count": len(entries),
            "entries": list(reversed(entries[-10:])),
        },
        headers=CONSOLE_HEADERS,
    )


@app.get("/api/console/deception-feed.txt")
def api_deception_edl_feed(request: Request, include_dry_run: bool = False):
    """Firewall External Dynamic List (EDL) of active, non-expired deception-blocked IPv4s."""
    _local_collection_read_guard(request, ("include_dry_run",))
    from analyzer.deception_containment import MaliciousIpFeed
    feed = MaliciousIpFeed(Path(__file__).resolve().parents[1] / "runtime" / "deception_watchlist.json")
    return PlainTextResponse(
        content=feed.export_edl_text(include_dry_run=include_dry_run),
        media_type="text/plain; charset=utf-8",
        headers={
            **CONSOLE_HEADERS,
            "Content-Disposition": 'inline; filename="aegis-deception-edl.txt"',
        },
    )


@app.get("/api/console/deception-briefings")
def api_deception_briefings(request: Request):
    _local_collection_read_guard(request)
    path = Path(__file__).resolve().parents[1] / "runtime" / "deception_briefings.json"
    briefings = []
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            briefings = data.get("briefings", []) if isinstance(data, dict) else []
        except (ValueError, OSError):
            briefings = []
    return JSONResponse(
        {
            "schema_version": 1,
            "scope": "AEGIS_SLOW_PATH_AI_BRIEFINGS",
            "count": len(briefings),
            "briefings": list(reversed(briefings[-10:])),
        },
        headers=CONSOLE_HEADERS,
    )


@app.get("/api/console/cloud-honeypot")
def api_cloud_honeypot_status(request: Request):
    """Read-only live telemetry from the isolated Azure Cloud Honeypot pull collector."""
    _local_collection_read_guard(request)
    path = Path(__file__).resolve().parents[1] / "runtime" / "cloud_honeypot_status.json"
    if not path.exists() or path.is_symlink():
        return JSONResponse(
            {
                "schema_version": 1,
                "scope": "AEGIS_CLOUD_HONEYPOT_LIVE_TELEMETRY",
                "connected": False,
                "provider": "NOT_CONFIGURED",
                "sensor_host": None,
                "last_poll_utc": None,
                "cowrie_lines_read": 0,
                "web_decoy_lines_read": 0,
                "recent_events": [],
            },
            headers=CONSOLE_HEADERS,
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        raise HTTPException(503, "CLOUD_HONEYPOT_STATUS_UNAVAILABLE", headers=CONSOLE_HEADERS) from None
    return JSONResponse(data, headers=CONSOLE_HEADERS)


@app.get("/api/console/honeypot-ti")
def api_honeypot_ti_analytics(request: Request):
    """Persistent SQLite Threat Intelligence analytics (hourly trend, GeoIP/ASN, top payloads)."""
    _local_collection_read_guard(request)
    db_path = Path(__file__).resolve().parents[1] / "runtime" / "honeypot_ti.sqlite3"
    if not db_path.exists() or db_path.is_symlink():
        return JSONResponse(
            {
                "schema_version": 1,
                "scope": "AEGIS_HONEYPOT_SQLITE_TI_ANALYTICS",
                "available": False,
                "totals": {"total_events": 0, "unique_ips": 0, "cowrie_events": 0, "web_decoy_events": 0},
                "categories": {},
                "hourly_trend": [],
                "top_countries": [],
                "top_attackers": [],
                "top_payloads": [],
            },
            headers=CONSOLE_HEADERS,
        )
    from analyzer.honeypot_ti_store import HoneypotTiStore
    try:
        return JSONResponse(HoneypotTiStore(db_path).summary(), headers=CONSOLE_HEADERS)
    except Exception:
        raise HTTPException(503, "HONEYPOT_TI_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/edl-sync-status")
def api_edl_sync_status(request: Request):
    """Read-only status & atomic nftables preview for EDL -> soc-gateway firewall sync."""
    _local_collection_read_guard(request)
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    status_path = runtime_dir / "edl_sync_status.json"
    nft_path = runtime_dir / "edl_gateway_sync.nft"
    watchlist_path = runtime_dir / "deception_watchlist.json"

    if not status_path.exists() or status_path.is_symlink():
        from analyzer.edl_firewall_sync import sync_edl_to_gateway
        try:
            st = sync_edl_to_gateway(
                watchlist_path=watchlist_path,
                nft_output_path=nft_path,
                status_path=status_path,
                apply=False,
            )
            data = st.to_dict()
        except Exception:
            raise HTTPException(503, "EDL_SYNC_STATUS_UNAVAILABLE", headers=CONSOLE_HEADERS) from None
    else:
        try:
            data = json.loads(status_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            raise HTTPException(503, "EDL_SYNC_STATUS_UNAVAILABLE", headers=CONSOLE_HEADERS) from None

    nft_preview = ""
    if nft_path.exists() and not nft_path.is_symlink():
        try:
            nft_preview = nft_path.read_text(encoding="utf-8")[:16384]
        except OSError:
            nft_preview = ""
    data["nftables_preview"] = nft_preview
    return JSONResponse(data, headers=CONSOLE_HEADERS)


class FirewallCliRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=400)


@app.get("/api/console/firewall-cli/state")
def api_firewall_cli_state(request: Request):
    """Read-only snapshot of manual firewall rules (permanent + TTL) and recent operator audit log."""
    _local_collection_read_guard(request)
    from analyzer.firewall_cli import ManualFirewallPolicyStore, load_runtime_protected_ips
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    store = ManualFirewallPolicyStore(runtime_dir / "manual_firewall_policy.json")
    rules = [r.to_dict() for r in store.load_rules(prune_expired=True)]
    perm_count = sum(1 for r in rules if r.get("policy_type") == "permanent")
    ttl_count = sum(1 for r in rules if r.get("policy_type") != "permanent")
    return JSONResponse(
        {
            "target_host": "prod-highpass-01",
            "table_name": "table inet aegis_edl",
            "manual_rules": rules,
            "permanent_count": perm_count,
            "ttl_count": ttl_count,
            "protected_runtime_hosts": sorted(load_runtime_protected_ips(runtime_dir).keys()),
            "recent_audit": store.recent_audit(15),
        },
        headers=CONSOLE_HEADERS,
    )


@app.post("/api/console/firewall-cli")
def api_firewall_cli_execute(body: FirewallCliRequest, request: Request):
    """Execute a restricted iptables/nftables-style command via strict allowlist parser (no OS shell)."""
    _require_local_case_review(request)
    from analyzer.firewall_cli import execute_firewall_cli
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    result = execute_firewall_cli(
        body.command,
        runtime_dir=runtime_dir,
        apply_live=True,
    )
    return JSONResponse(result, headers=CONSOLE_HEADERS)


class DeceptionBriefingAnalyzeRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)


@app.post("/api/console/deception-briefings/analyze")
def api_deception_briefing_analyze(body: DeceptionBriefingAnalyzeRequest, request: Request):
    """Run on-demand Slow-Path AI (Ollama Qwen2.5 / structured fallback) briefing for a specific attacker IP."""
    _require_local_case_review(request)
    try:
        canonical_ip = str(ip_address(body.ip.strip()))
    except ValueError:
        raise HTTPException(422, "INVALID_ATTACKER_IP", headers=CONSOLE_HEADERS) from None
    from analyzer.deception_pipeline import analyze_attacker_on_demand
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    try:
        briefing = analyze_attacker_on_demand(canonical_ip, runtime_dir=runtime_dir)
    except Exception:
        raise HTTPException(503, "DECEPTION_BRIEFING_ANALYZE_UNAVAILABLE", headers=CONSOLE_HEADERS) from None
    return JSONResponse({"ok": True, "briefing": briefing}, headers=CONSOLE_HEADERS)


class LiveCaseTriageRequest(BaseModel):
    case_id: str = Field(..., min_length=2, max_length=80)
    status: str = Field(..., min_length=3, max_length=32)
    analyst_note: str = Field(default="", max_length=1000)
    handover_action: str = Field(default="", max_length=240)
    attacker_ip: str = Field(default="", max_length=64)


@app.get("/api/console/live-triage")
def api_live_case_triage_list(request: Request):
    """Read-only snapshot of persisted analyst triage statuses and notes for live cases."""
    _local_collection_read_guard(request)
    from analyzer.live_case_triage import LiveCaseTriageStore
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    cases = LiveCaseTriageStore(runtime_dir / "live_case_triage.json").load_all()
    return JSONResponse({"cases": cases, "count": len(cases)}, headers=CONSOLE_HEADERS)


@app.post("/api/console/live-triage")
def api_live_case_triage_upsert(body: LiveCaseTriageRequest, request: Request):
    """Persist analyst triage status and investigation notes for a live public-asset case."""
    _require_local_case_review(request)
    from analyzer.live_case_triage import LiveCaseTriageStore
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    try:
        rec = LiveCaseTriageStore(runtime_dir / "live_case_triage.json").upsert(
            case_id=body.case_id,
            status=body.status,
            analyst_note=body.analyst_note,
            handover_action=body.handover_action,
            attacker_ip=body.attacker_ip,
        )
    except ValueError as err:
        raise HTTPException(422, str(err), headers=CONSOLE_HEADERS) from None
    return JSONResponse({"ok": True, "record": rec}, headers=CONSOLE_HEADERS)


class SecForAiInspectRequest(BaseModel):
    text: str = Field(default="", max_length=2000)
    mode: str = Field(default="auto", max_length=32)


@app.get("/api/console/sec-for-ai/state")
def api_sec_for_ai_state(request: Request):
    """Read-only dynamic KPIs and audit log for Sec for AI live boundary controls."""
    _local_collection_read_guard(request)
    from analyzer.sec_for_ai_live import load_sec_for_ai_state
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    return JSONResponse(load_sec_for_ai_state(runtime_dir), headers=CONSOLE_HEADERS)


@app.post("/api/console/sec-for-ai/inspect")
def api_sec_for_ai_inspect(body: SecForAiInspectRequest, request: Request):
    """Execute live in-process DLP, Prompt Canary, and Indirect Prompt Injection inspection."""
    _require_local_case_review(request)
    from analyzer.sec_for_ai_live import inspect_ai_boundary
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    try:
        res = inspect_ai_boundary(body.text, mode=body.mode, runtime_dir=runtime_dir)
    except ValueError as err:
        raise HTTPException(422, str(err), headers=CONSOLE_HEADERS) from None
    return JSONResponse(res, headers=CONSOLE_HEADERS)


@app.get("/api/console/highpass-prod")
def api_highpass_prod_telemetry(request: Request):
    """Read-only live telemetry from the Azure Highpass Production Web Server (Caddy JSON + nftables EDL)."""
    _local_collection_read_guard(request)
    path = Path(__file__).resolve().parents[1] / "runtime" / "highpass_prod_status.json"
    if not path.exists() or path.is_symlink():
        return JSONResponse(
            {
                "schema_version": 1,
                "scope": "AEGIS_HIGHPASS_PROD_TELEMETRY",
                "connected": False,
                "provider": "Azure (japaneast · Production)",
                "fqdn": "aegis-highpass-soc.japaneast.cloudapp.azure.com",
                "host_ip": "20.222.125.133",
                "lines_analyzed": 0,
                "unique_ips": 0,
                "suspicious_total": 0,
                "risk_score": 0,
                "risk_level": "NORMAL",
                "status_buckets": {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
                "categories": {},
                "top_ips": [],
                "top_uris": [],
                "edl_firewall": {"table_active": False, "blocked_ip_count": 0, "blocked_ips": [], "drop_packets": 0, "drop_bytes": 0},
                "recent_suspicious": [],
            },
            headers=CONSOLE_HEADERS,
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        raise HTTPException(503, "HIGHPASS_PROD_TELEMETRY_UNAVAILABLE", headers=CONSOLE_HEADERS) from None
    return JSONResponse(data, headers=CONSOLE_HEADERS)


@app.get("/api/console/public-alerts")
def api_public_assets_alerts(request: Request):
    """Unified live alerts and auto-correlated incidents for public Azure resources (Highpass Prod + Honeypot)."""
    _local_collection_read_guard(request)
    from analyzer.public_alerts import build_public_assets_alerts_and_cases
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    try:
        return JSONResponse(build_public_assets_alerts_and_cases(runtime_dir), headers=CONSOLE_HEADERS)
    except Exception:
        raise HTTPException(503, "PUBLIC_ALERTS_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/security-audit")
def api_console_security_audit(request: Request, run_id: str | None = None):
    """Read-only projection of external security-audit runs (3-State verdicts + coverage ledger + live drift)."""
    _local_collection_read_guard(request, ("run_id",))
    from dashboard.security_audit_reader import SecurityAuditUnavailable, load_security_audit_snapshot
    try:
        return JSONResponse(load_security_audit_snapshot(run_id=run_id), headers=CONSOLE_HEADERS)
    except SecurityAuditUnavailable:
        raise HTTPException(404, "SECURITY_AUDIT_RUN_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.post("/api/console/security-audit/live-check")
def api_console_security_audit_live_check(request: Request):
    """Run fast, deterministic in-process security invariant checks against the live codebase."""
    _require_local_case_review(request)
    from dashboard.security_audit_reader import run_live_security_invariants
    runtime_dir = Path(__file__).resolve().parents[1] / "runtime"
    return JSONResponse(run_live_security_invariants(runtime_dir), headers=CONSOLE_HEADERS)


@app.get("/api/console/security-audit/report")
def api_console_security_audit_report(
    request: Request,
    format: Literal["markdown", "html"] = "html",
    run_id: str | None = None,
):
    """Export the latest (or selected) security-audit run as safe 3-State Markdown or HTML."""
    _local_collection_read_guard(request, ("format", "run_id"))
    from dashboard.security_audit_reader import (
        SecurityAuditUnavailable,
        load_security_audit_snapshot,
        render_audit_html,
        render_audit_markdown,
    )
    try:
        snapshot = load_security_audit_snapshot(run_id=run_id)
        if format == "markdown":
            return PlainTextResponse(
                content=render_audit_markdown(snapshot),
                media_type="text/markdown",
                headers={
                    **CONSOLE_HEADERS,
                    "Content-Disposition": 'inline; filename="security-audit-report.md"',
                },
            )
        return HTMLResponse(
            content=render_audit_html(snapshot),
            headers={
                **CONSOLE_HEADERS,
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            },
        )
    except SecurityAuditUnavailable:
        raise HTTPException(404, "SECURITY_AUDIT_REPORT_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/collection-logs")
def console_collection_logs(request: Request):
    """Manual local collection view, separate from admitted security events."""
    global _COLLECTION_SERVICE_SNAPSHOT, _COLLECTION_AUTH_SNAPSHOT
    _local_collection_read_guard(request)
    if not _COLLECTION_LOG_LOCK.acquire(blocking=False):
        raise HTTPException(409, "COLLECTION_LOG_READ_BUSY", headers=CONSOLE_HEADERS)
    try:
        reader = _COLLECTION_LOG_READER
        if reader is None:
            raise HTTPException(503, "COLLECTION_LOG_READER_NOT_CONFIGURED", headers=CONSOLE_HEADERS)
        # A work request may only use this explicit read's bounded cache. It
        # cannot run Docker, choose a source, or silently refresh an old record.
        _COLLECTION_SERVICE_SNAPSHOT = None
        _COLLECTION_AUTH_SNAPSHOT = None
        result = reader.read()
        _COLLECTION_SERVICE_SNAPSHOT = deepcopy(result.get("service_observations"))
        _COLLECTION_AUTH_SNAPSHOT = deepcopy(result.get("authentication_observations"))
        return JSONResponse(result, headers=CONSOLE_HEADERS)
    finally:
        _COLLECTION_LOG_LOCK.release()


def configure_integrated_assets(registry: IntegratedAssetRegistry | None,
                                briefings: AssetBriefingService | None = None) -> None:
    """Trusted local registration; HTTP cannot choose sources or approval stores."""
    global _INTEGRATED_ASSET_REGISTRY, _ASSET_BRIEFINGS
    if ((registry is not None and type(registry) is not IntegratedAssetRegistry) or
            (briefings is not None and (registry is None or type(briefings) is not AssetBriefingService or
                                       briefings.case_ids != registry.asset_ids))):
        raise ValueError("EXPLICIT_INTEGRATED_ASSET_CONFIGURATION_REQUIRED")
    if briefings is not None:
        briefings.configure_inspection_audit(_INSPECTION_AUDIT, required=_INSPECTION_AUDIT_REQUIRED)
    with _INTEGRATED_ASSETS_LOCK:
        _INTEGRATED_ASSET_REGISTRY, _ASSET_BRIEFINGS = registry, briefings


def configure_case_briefings(service: CaseBriefingService | None) -> None:
    """Trusted local injection only; never starts a model or registers a source."""
    global _CASE_BRIEFINGS, briefing_case_improvements
    if service is not None and type(service) is not CaseBriefingService:
        raise ValueError("EXPLICIT_CASE_BRIEFING_SERVICE_REQUIRED")
    if service is not None:
        service.configure_inspection_audit(_INSPECTION_AUDIT, required=_INSPECTION_AUDIT_REQUIRED)
    with case_ai_lock:
        _CASE_BRIEFINGS = service
        briefing_case_improvements = None


def configure_inspection_audit(audit: InspectionAuditLog | None, *, required=False) -> None:
    """Trusted host configuration only; existing Core sources stay independent."""
    global _INSPECTION_AUDIT, _INSPECTION_AUDIT_REQUIRED
    if (audit is not None and type(audit) is not InspectionAuditLog) or type(required) is not bool:
        raise ValueError("EXPLICIT_INSPECTION_AUDIT_CONFIGURATION_REQUIRED")
    _INSPECTION_AUDIT, _INSPECTION_AUDIT_REQUIRED = audit, required
    for service in (_CASE_BRIEFINGS, _ASSET_BRIEFINGS):
        if service is not None:
            service.configure_inspection_audit(audit, required=required)
    controller = globals().get("_OBSERVATION_BRIEFINGS")
    if controller is not None:
        controller.configure_inspection_audit(audit, required=required)


def configure_console_cases(registry: ReviewedRetainedCases | None) -> None:
    """Trusted local injection only; no HTTP registration or source discovery."""
    global _CONSOLE_RETAINED_CASES
    if registry is not None and (type(registry) is not ReviewedRetainedCases or
            set(registry.case_ids) & set(CONSOLE_BASE_CASE_IDS)):
        raise ValueError("EXPLICIT_REVIEWED_RETAINED_CASES_REQUIRED") from None
    with case_ai_lock, _CONSOLE_CASES_LOCK:
        _CONSOLE_RETAINED_CASES = registry


def _console_with_retained_cases(data: dict[str, Any]) -> dict[str, Any]:
    with _CONSOLE_CASES_LOCK:
        registry = _CONSOLE_RETAINED_CASES
    if registry is None:
        return data
    retained = registry.snapshot()  # Revalidates actual originals and narrative pins.
    if ({row["id"] for row in data["cases"]} & {row["id"] for row in retained["cases"]} or
            {row["id"] for row in data["alerts"]} & {row["id"] for row in retained["alerts"]}):
        raise RetainedCaseError("RETAINED_CASE_DUPLICATE_IDENTITY") from None
    data["cases"] += retained["cases"]
    data["alerts"] += retained["alerts"]
    timestamps = [row["timestamp"] for row in data["alerts"]]
    data["alerts"].sort(key=lambda row: parse_source_timestamp(row["timestamp"]), reverse=True)
    buckets = Counter(parse_source_timestamp(value).replace(second=0, microsecond=0).isoformat()
                      for value in timestamps)
    data["trend"] = [{"timestamp": value, "count": count} for value, count in sorted(buckets.items())]
    data["historical"].update(alert_count=len(data["alerts"]), case_count=len(data["cases"]),
        window_start=min(timestamps, key=parse_source_timestamp),
        window_end=max(timestamps, key=parse_source_timestamp),
        count_scope="명시 검토·보존된 선택 경보만 집계; 관측창 전체 경보 수가 아님")
    data["limitations"].append("추가 조사 사례는 고정된 원문·PCAP·문서와 검토한 조사 사실에만 결속됩니다. 현재 목록과 구분합니다.")
    return data


def configure_console_live(adapter: LiveConsoleAdapter | None, *, review_expires_at: datetime | None = None) -> None:
    """Trusted local launcher injection; source admission remains independent."""
    global _CONSOLE_LIVE_ADAPTER, _CONSOLE_REVIEW_EXPIRES, _CONSOLE_LAST_REFRESH
    if adapter is not None and (type(adapter) is not LiveConsoleAdapter or
            type(review_expires_at) is not datetime or review_expires_at.tzinfo is None or
            review_expires_at.utcoffset() != timedelta(0)):
        raise ValueError("EXPLICIT_REVIEWED_CONSOLE_READER_REQUIRED") from None
    with _CONSOLE_LIVE_LOCK:
        if adapter is not None:
            adapter.reset_query_history()
        _CONSOLE_LIVE_ADAPTER = adapter
        _CONSOLE_REVIEW_EXPIRES = review_expires_at if adapter is not None else None
        _CONSOLE_LAST_REFRESH = None


def _console_query_now() -> datetime:
    return datetime.now(UTC)


def _console_monotonic() -> float:
    return time.monotonic()


def _console_query_failure() -> dict[str, Any]:
    return {"meta": {"scope": "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY",
                     "live_connected": False, "runtime_verified": False},
            "collection": {"status": "QUERY_FAILED", "label": "현재 읽기 조회 실패",
                           "last_observed_at": None,
                           "metrics": {"alerts": None, "eps": None, "active_sensors": None, "blocked": None}},
            "current": {"alerts": [], "query": None, "expires_at": None},
            "received": received_snapshot(status="QUERY_FAILED"),
            "current_correlation": empty_current_correlation("UNAVAILABLE"),
            "limitations": ["현재 조회를 확인하지 못했습니다. 과거 자료를 현재 값으로 대체하지 않습니다."]}


def _console_link_current_investigations(live: dict[str, Any], adapter: LiveConsoleAdapter,
                                       retained_snapshot: dict[str, Any]) -> None:
    """Keep admission in the adapter and join only a freshly reverified case.

    Called under the existing live lock. The adapter intentionally does not
    expose case links: its copied frozen commitments are the private authority
    for the metadata hash, which is not present in its public alert projection.
    """
    with _CONSOLE_CASES_LOCK:
        registry = _CONSOLE_RETAINED_CASES
        if (registry is None or live["meta"].get("live_connected") is not True
                or live["collection"].get("status") != "QUERY_CONNECTED"):
            return
        for alert in live["current"]["alerts"]:
            try:
                siem = alert["siem"]
                if siem["index"] not in adapter.profile.indices:
                    continue
                commitment = adapter._admissions.get((siem["index"], siem["document_id"]))
                if type(commitment) is not EventCommitment:
                    continue
                binding = registry.current_link(alert, commitment)
                if binding is not None:
                    # A concurrent local registry replacement must not link a
                    # row into a different historical snapshot in this response.
                    cases = [item for item in retained_snapshot["cases"] if item["id"] == binding["case_id"]]
                    historical = [item for item in retained_snapshot["alerts"]
                                  if item.get("case_id") == binding["case_id"]
                                  and item.get("siem", {}).get("index") == binding["index"]
                                  and item.get("siem", {}).get("document_id") == binding["document_id"]]
                    if (len(cases) != 1 or len(historical) != 1 or cases[0].get("origin") != "HISTORICAL_MEASURED"
                            or cases[0].get("source_ingest_mode") != "ONLINE"
                            or cases[0].get("observed_at") != binding["source_timestamp"]
                            or any(historical[0].get(key) != binding[key] for key in (
                                "metadata_sha256", "raw_event_ref", "evidence_manifest_sha256"))
                            or historical[0].get("timestamp") != binding["source_timestamp"]):
                        continue
                    alert.update(case_id=binding["case_id"], investigation_available=True,
                                 investigation_binding=binding)
            except (RetainedCaseError, KeyError, TypeError, ValueError, OSError):
                # Linkage failure never invents a case or suppresses independent Core data.
                continue


def _console_with_current_query(data: dict[str, Any]) -> dict[str, Any]:
    global _CONSOLE_LAST_REFRESH
    with _CONSOLE_LIVE_LOCK:
        adapter, expires = _CONSOLE_LIVE_ADAPTER, _CONSOLE_REVIEW_EXPIRES
        data["received"] = received_snapshot(status="NOT_VERIFIED")
        data["current_correlation"] = empty_current_correlation("NOT_VERIFIED")
        if adapter is None:
            data["reader_operations"] = build_reader_operations(
                now=_console_query_now(), live_snapshot=None,
                review_expires_at=None, configured=False)
            return data
        now = _console_query_now()
        expired = expires is None or now >= expires
        try:
            if not expired:
                tick = _console_monotonic()
                if (_CONSOLE_LAST_REFRESH is None or tick < _CONSOLE_LAST_REFRESH or
                        tick - _CONSOLE_LAST_REFRESH >= 5):
                    end = now.replace(microsecond=(now.microsecond // 1000) * 1000)
                    window = QueryWindow(end - timedelta(minutes=15), end, now, adapter.profile.max_hits)
                    try:
                        adapter.refresh(window)
                    except ConsoleLiveError:
                        pass  # Adapter clears prior data and records a fixed failure state.
                    _CONSOLE_LAST_REFRESH = _console_monotonic()
            live = adapter.snapshot(now=_console_query_now())
        except Exception:
            live = _console_query_failure()
        # The bounded backend read can cross the review deadline. Recheck
        # after it returns; clamping the timestamp alone would leave expired
        # rows/candidates labelled CONNECTED in the API response.
        expired = expired or expires is None or _console_query_now() >= expires
        if expired:
            live["meta"]["live_connected"] = False
            live["collection"].update(status="STALE", label="읽기 연동 검토기간 만료")
            live["collection"]["metrics"] = {"alerts": None, "eps": None, "active_sensors": None, "blocked": None}
            live["current"].update(alerts=[], expires_at=None)
            live["received"] = received_snapshot(status="STALE",
                observed_at=live.get("received", {}).get("observed_at"))
            live["current_correlation"] = empty_current_correlation("STALE",
                observed_at=live.get("current_correlation", {}).get("observed_at"))
        elif live["current"].get("expires_at") is not None:
            # Reader review/index membership expiry also bounds browser freshness.
            reader_expiry = datetime.fromisoformat(live["current"]["expires_at"].replace("Z", "+00:00"))
            live["current"]["expires_at"] = min(reader_expiry, expires).isoformat().replace("+00:00", "Z")
            if live.get("received", {}).get("status") == "CONNECTED":
                live["received"]["expires_at"] = live["current"]["expires_at"]
            if live.get("current_correlation", {}).get("status") == "CONNECTED":
                live["current_correlation"]["expires_at"] = live["current"]["expires_at"]
            _console_link_current_investigations(live, adapter, data)
        data["meta"]["live_connected"] = live["meta"]["live_connected"]
        data["meta"]["current_scope"] = live["meta"]["scope"]
        data["collection"] = live["collection"]
        data["current"] = live["current"]
        data["received"] = live["received"]
        data["current_correlation"] = live["current_correlation"]
        data["current"]["review_expires_at"] = expires.isoformat().replace("+00:00", "Z") if expires else None
        data["current"]["refresh_mode"] = "ON_REQUEST_BOUNDED_METADATA_QUERY"
        data["reader_operations"] = build_reader_operations(
            now=_console_query_now(), live_snapshot=live, review_expires_at=expires,
            reviewed_indices=adapter.profile.indices, configured=True)
        data["limitations"] += live.get("limitations", [])
        return data


@app.get("/", response_class=HTMLResponse)
def index():
    if INDEX_HTML_PATH.exists():
        return HTMLResponse(content=INDEX_HTML_PATH.read_text(encoding="utf-8"), headers={
            **CONSOLE_HEADERS, "Content-Security-Policy": CONSOLE_CSP,
            "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
        })
    raise HTTPException(status_code=500, detail="Dashboard index template not found")


@app.get("/api/console/overview")
def console_overview():
    """Pinned history plus an explicitly configured bounded metadata query."""
    try:
        data = _console_with_retained_cases(get_console_snapshot())
        return JSONResponse(content=_console_with_current_query(data), headers=CONSOLE_HEADERS)
    except (ConsoleEvidenceError, RetainedCaseError, OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="CONSOLE_EVIDENCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


@app.get("/api/console/intelligence")
def console_intelligence(asset: str | None = None, behavior: str | None = None,
                         case_id: str | None = None):
    """Explore only registered measured cases; never refresh the live reader."""
    try:
        snapshot = _console_with_retained_cases(get_console_snapshot())
        data = build_case_relations(snapshot, asset=asset, behavior=behavior, case_id=case_id)
        return JSONResponse(content=data, headers=CONSOLE_HEADERS)
    except CaseRelationQueryError:
        raise HTTPException(status_code=400, detail="CONSOLE_RELATION_QUERY_INVALID",
                            headers=CONSOLE_HEADERS) from None
    except CaseRelationNotFound:
        raise HTTPException(status_code=404, detail="CONSOLE_RELATION_NOT_FOUND",
                            headers=CONSOLE_HEADERS) from None
    except (ConsoleEvidenceError, RetainedCaseError, CaseRelationError,
            OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="CONSOLE_EVIDENCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


def _console_case_detail(case_id: str):
    try:
        with _CONSOLE_CASES_LOCK:
            registry = _CONSOLE_RETAINED_CASES
        if registry is not None and case_id in registry.case_ids:
            detail = registry.get_case(case_id)
        else:
            detail = get_console_case(case_id)
        intelligence = build_case_intelligence(detail)
        if intelligence is not None:
            detail = {**detail, "intelligence": intelligence,
                      "report_markdown": append_intelligence_markdown(detail["report_markdown"], intelligence)}
        return detail
    except (ConsoleCaseNotFound, RetainedCaseNotFound):
        raise HTTPException(status_code=404, detail="CONSOLE_CASE_NOT_FOUND",
                            headers=CONSOLE_HEADERS) from None
    except (ConsoleEvidenceError, RetainedCaseError, OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="CONSOLE_EVIDENCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


@app.get("/api/console/cases/{case_id}")
def console_case(case_id: str):
    detail = _console_case_detail(case_id)
    with case_ai_lock:
        service = case_improvements
        if service is not None and case_id in {"web-sql-20261125", "diagnostic-20261124"}:
            try:
                envelope = service.list(case_id, _case_ai_source)
                detail = {**detail, "improvements": envelope,
                          "report_markdown": append_feedback_markdown(detail["report_markdown"], envelope)}
            except (FeedbackUnavailable, OSError):
                # A feedback-store fault does not conceal independently verified Core evidence.
                detail = {**detail, "improvements": {"case_id": case_id, "candidates": [],
                          "source_status": "UNAVAILABLE", "writable": False, "basis": None,
                          "limitations": ["개선 후보 저장소를 확인할 수 없습니다. 원 사건은 별도 보존됩니다."]}}
    service = _CASE_BRIEFINGS
    if (service is not None and case_id in service.case_ids and
            not (case_id == BRIEFING_IMPROVEMENT_CASE and briefing_case_improvements is not None)):
        try:
            envelope = service.get(case_id)
            detail = {**detail, "ai_briefing": envelope,
                      "report_markdown": append_briefing_markdown(detail["report_markdown"], envelope)}
        except (CaseBriefingError, BriefingUnavailable, CaseAIReviewError, ReviewedKnowledgeUnavailable,
                OSError, ValueError, TypeError, KeyError):
            # A briefing problem must not conceal the independent case evidence.
            detail = {**detail, "ai_briefing": _briefing_unavailable(case_id)}
    if case_id == BRIEFING_IMPROVEMENT_CASE:
        with case_ai_lock:
            candidates, source = _improvement_binding(case_id)
            if candidates is not None:
                # Review writes use the native service lock. Compose its AI and
                # candidate views under that same lock to avoid mixed revisions.
                with candidates.service._lock:
                    original = _console_case_detail(case_id)["report_markdown"]
                    try:
                        current = candidates.service.get(case_id)
                        original = append_briefing_markdown(original, current)
                        detail = {**detail, "ai_briefing": current}
                    except (CaseBriefingError, BriefingUnavailable, CaseAIReviewError, ReviewedKnowledgeUnavailable,
                            OSError, ValueError, TypeError, KeyError):
                        detail = {**detail, "ai_briefing": _briefing_unavailable(case_id)}
                    try:
                        envelope = candidates.list(case_id, source)
                    except (FeedbackUnavailable, OSError):
                        envelope = {"case_id": case_id, "candidates": [], "source_status": "UNAVAILABLE",
                                    "writable": False, "basis": None,
                                    "limitations": ["이 사건의 검토·후보 연결을 확인하지 못했습니다. 원 조사·AI 기록은 별도 보존됩니다."]}
                    # Preserve the existing AI-inclusive report as an exact prefix.
                    envelope = _with_reviewed_question_answers(envelope)
                    report = original + "\n" + append_feedback_markdown("", envelope)
                    detail = {**detail, "improvements": envelope,
                              "improvements_base_report_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
                              "report_markdown": append_reviewed_answers_markdown(report, envelope.get("reviewed_answer_notes"))}
    if isinstance(detail.get("ai_briefing"), dict):
        detail = {**detail, "report_markdown": append_security_inspection_markdown(
            detail["report_markdown"], detail["ai_briefing"])}
    return JSONResponse(content=detail, headers=CONSOLE_HEADERS)


def _briefing_source(case_id: str):
    """Take one consistent registered context without report/AI recursion."""
    with _CONSOLE_CASES_LOCK:
        snapshot = _console_with_retained_cases(get_console_snapshot())
        detail = _console_case_detail(case_id)
        rows = [item for item in snapshot["cases"] if item["id"] == case_id]
        alerts = [item for item in snapshot["alerts"] if item["case_id"] == case_id]
        keys = ("id", "evidence_id", "observed_at", "verdict", "classification_verdict", "alert_count")
        if (len(rows) != 1 or any(rows[0].get(key) != detail["case"].get(key) for key in keys)
                or sorted(alerts, key=lambda item: item["id"]) !=
                sorted(detail["alerts"], key=lambda item: item["id"])):
            raise CaseBriefingError("CASE_BRIEFING_CONTEXT_CHANGED")
        return detail, build_case_relations(snapshot, case_id=case_id)


def _briefing_unavailable(case_id: str, error="CASE_BRIEFING_NOT_CONFIGURED"):
    service = _CASE_BRIEFINGS
    history = (service.inspection_history(case_id) if service is not None and case_id in service.case_ids
               else inspection_history_envelope("NOT_CONFIGURED"))
    return {"status": "unavailable", "case_id": case_id, "briefing_draft": None,
            "generation_available": service is not None and case_id in service.case_ids and
                service._provider_session is not None and history["status"] != "UNAVAILABLE",
            "security_inspection_history": history, "review_writable": False, "error": error}


def _briefing_service(case_id: str):
    _console_case_detail(case_id)  # Only already registered measured sources.
    service = _CASE_BRIEFINGS
    if service is None or case_id not in service.case_ids:
        raise CaseBriefingError("CASE_BRIEFING_NOT_CONFIGURED")
    return service


def _briefing_reply(case_id: str, envelope: dict):
    detail = json.loads(console_case(case_id).body)
    fresh = detail.get("ai_briefing")
    prior_draft = envelope.get("briefing_draft")
    fresh_draft = fresh.get("briefing_draft") if isinstance(fresh, dict) else None
    if (not isinstance(prior_draft, dict) or not isinstance(fresh_draft, dict) or
            any(prior_draft.get(key) != fresh_draft.get(key) for key in
                ("case_id", "draft_sha256", "input_sha256", "review"))):
        raise CaseBriefingChanged("CASE_BRIEFING_REPORT_CHANGED")
    return JSONResponse(content={**fresh, "report_markdown": detail["report_markdown"]},
                        headers=CONSOLE_HEADERS)


@app.get("/api/console/cases/{case_id}/ai-briefing")
def get_console_case_briefing(case_id: str):
    try:
        envelope = _briefing_service(case_id).get(case_id)
    except (CaseBriefingError, BriefingUnavailable, CaseAIReviewError, ReviewedKnowledgeUnavailable,
            OSError, ValueError, TypeError, KeyError):
        envelope = _briefing_unavailable(case_id, "CASE_BRIEFING_UNAVAILABLE")
    return JSONResponse(content=envelope, headers=CONSOLE_HEADERS)


class CaseBriefingGenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


def _security_inspection_rejection(error):
    audit = security_inspection_annotation(error.audit)
    code = "AI_DISPATCH_INPUT_BLOCKED" if audit["phase"] == "INPUT" else "AI_DISPATCH_OUTPUT_BLOCKED"
    history = getattr(error, "inspection_history", None)
    preservation = history.get("status") if type(history) is dict else "NOT_CONFIGURED"
    if preservation not in {"AVAILABLE", "UNAVAILABLE", "NOT_CONFIGURED"}:
        preservation = "UNAVAILABLE"
    return JSONResponse(status_code=403, content={"detail": code, "error": code,
        "security_inspection": audit, "security_inspection_preservation": {
            "scope": "LOCAL_APP_RECORD_ONLY", "status": preservation}}, headers=CONSOLE_HEADERS)


@app.post("/api/console/cases/{case_id}/ai-briefing")
def generate_console_case_briefing(case_id: str, body: CaseBriefingGenerateRequest, request: Request):
    _require_local_case_review(request)
    _console_case_detail(case_id)
    if not _CASE_MODEL_LOCK.acquire(blocking=False):
        return JSONResponse(status_code=409, content={
            **_briefing_unavailable(case_id, "CASE_BRIEFING_GENERATION_BUSY"), "status": "generating"},
            headers=CONSOLE_HEADERS)
    try:
        envelope = _briefing_service(case_id).generate(case_id)
        return _briefing_reply(case_id, envelope)
    except SecurityInspectionRejected as error:
        return _security_inspection_rejection(error)
    except (CaseBriefingBusy, CaseBriefingChanged):
        return JSONResponse(status_code=409,
            content=_briefing_unavailable(case_id, "CASE_BRIEFING_CHANGED_OR_BUSY"), headers=CONSOLE_HEADERS)
    except (BriefingUnavailable, ModelAnalysisUnavailable) as exc:
        return JSONResponse(status_code=503, content={
            **_briefing_unavailable(case_id, "CASE_BRIEFING_GENERATION_UNAVAILABLE"),
            "generation_observation": getattr(exc, "failure_metadata", None)}, headers=CONSOLE_HEADERS)
    except (CaseBriefingError, CaseAIReviewError, ReviewedKnowledgeUnavailable,
            RuntimeActivationUnavailable, RuntimeError, ValueError, TypeError, OSError, KeyError):
        return JSONResponse(status_code=503,
            content=_briefing_unavailable(case_id, "CASE_BRIEFING_GENERATION_UNAVAILABLE"),
            headers=CONSOLE_HEADERS)
    finally:
        _CASE_MODEL_LOCK.release()


@app.post("/api/console/cases/{case_id}/ai-briefing/review")
def review_console_case_briefing(case_id: str, body: CaseAIDraftReviewRequest, request: Request):
    _require_local_case_review(request)
    try:
        return _briefing_reply(case_id, _briefing_service(case_id).review(case_id, body))
    except (CaseBriefingBusy, CaseBriefingChanged, ReviewConflict):
        raise HTTPException(status_code=409, detail="CASE_BRIEFING_REVIEW_CHANGED",
                            headers=CONSOLE_HEADERS) from None
    except (CaseBriefingError, BriefingUnavailable, CaseAIReviewError, ReviewedKnowledgeUnavailable,
            OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="CASE_BRIEFING_REVIEW_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


def _integrated_origin(request: Request, origin: str) -> str:
    # These projections can contain private assessment data. Scope even reads
    # at this boundary rather than inheriting unrelated legacy CORS policy.
    try:
        local_peer = request.client is not None and ip_address(request.client.host).is_loopback
        local_host = ip_address(request.url.hostname).is_loopback
    except (ValueError, TypeError):
        local_peer, local_host = False, False
    expected_origin = f"{request.url.scheme}://{request.url.netloc}"
    supplied_origin = request.headers.get("origin")
    if (not local_peer or not local_host or
            supplied_origin is not None and supplied_origin != expected_origin or
            request.headers.get("sec-fetch-site", "same-origin") not in {"same-origin", "none"}):
        raise HTTPException(status_code=403, detail="LOCAL_SAME_ORIGIN_ASSET_READ_REQUIRED",
                            headers=CONSOLE_HEADERS)
    if (origin not in {"measured", "synthetic", "unverified", "all"} or
            any(key != "origin" for key in request.query_params) or
            len(request.query_params.getlist("origin")) > 1):
        raise HTTPException(status_code=400, detail="INTEGRATED_ASSET_QUERY_INVALID",
                            headers=CONSOLE_HEADERS)
    return origin


def _integrated_registry() -> IntegratedAssetRegistry:
    with _INTEGRATED_ASSETS_LOCK:
        registry = _INTEGRATED_ASSET_REGISTRY
    if registry is None:
        raise HTTPException(status_code=503, detail="INTEGRATED_ASSETS_NOT_CONFIGURED",
                            headers=CONSOLE_HEADERS)
    return registry


def _integrated_asset_detail(asset_id: str, origin: str = "measured") -> dict:
    try:
        validate_asset_id(asset_id)
    except (IntegratedAssetError, ValueError, TypeError):
        raise HTTPException(status_code=400, detail="INTEGRATED_ASSET_ID_INVALID",
                            headers=CONSOLE_HEADERS) from None
    registry = _integrated_registry()
    if asset_id not in registry.asset_ids:
        raise HTTPException(status_code=404, detail="INTEGRATED_ASSET_NOT_FOUND",
                            headers=CONSOLE_HEADERS)
    try:
        return registry.detail(asset_id, origin=origin)
    except (IntegratedAssetError, OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="INTEGRATED_ASSET_SOURCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


def _asset_briefing_source(asset_id: str) -> dict:
    """Original measured projection only; no AI/report-overlay recursion."""
    return _integrated_asset_detail(asset_id, "measured")


def _asset_briefing_unavailable(asset_id: str, error="ASSET_BRIEFING_NOT_CONFIGURED") -> dict:
    service = _ASSET_BRIEFINGS
    history = (service.inspection_history(asset_id) if service is not None and asset_id in service.case_ids
               else inspection_history_envelope("NOT_CONFIGURED"))
    return {"status": "unavailable", "case_id": asset_id, "asset_id": asset_id,
            "briefing_draft": None, "generation_available": False,
            "security_inspection_history": history,
            "review_writable": False, "context_sha256": None, "error": error}


def _asset_briefing_service(asset_id: str) -> AssetBriefingService:
    _integrated_asset_detail(asset_id, "measured")
    with _INTEGRATED_ASSETS_LOCK:
        service = _ASSET_BRIEFINGS
    if service is None or asset_id not in service.case_ids:
        raise CaseBriefingError("ASSET_BRIEFING_NOT_CONFIGURED")
    return service


def _asset_impact_evidence(asset_id: str, origin: str) -> list:
    try:
        return _integrated_registry().impact_evidence(asset_id, "CVE-2014-0160", origin=origin)
    except (HTTPException, IntegratedAssetError, OSError, ValueError, TypeError, AttributeError):
        raise IntegratedAssetError("ASSET_IMPACT_SOURCE_UNAVAILABLE") from None


def _asset_comparison_evidence(asset_id: str, origin: str, identities: list) -> list:
    """Read only the server-selected identities from the existing registry."""
    try:
        return _integrated_registry().comparison_evidence(asset_id, identities, origin=origin)
    except (HTTPException, IntegratedAssetError, OSError, ValueError, TypeError, AttributeError):
        raise IntegratedAssetError("ASSET_EVIDENCE_COMPARISON_SOURCE_UNAVAILABLE") from None


_ASSET_RUNTIME_SOURCES = {}
_ASSET_RUNTIME_WORK_BINDINGS = {}


def configure_asset_runtime_observations(sources=None, work_bindings=None):
    """Trusted host-only collection receipts, separately opted-in work IDs."""
    global _ASSET_RUNTIME_SOURCES, _ASSET_RUNTIME_WORK_BINDINGS
    selected, bindings = dict(sources or {}), dict(work_bindings or {})
    with _INTEGRATED_ASSETS_LOCK:
        registry = _INTEGRATED_ASSET_REGISTRY
    if selected and registry is None:
        raise ValueError("ASSET_RUNTIME_REGISTRATION_INVALID")
    for asset_id, source in selected.items():
        if (asset_id not in registry.asset_ids or type(source) is not AssetRuntimeObservationSource or
                source.expected_subject["asset_id"] != asset_id):
            raise ValueError("ASSET_RUNTIME_REGISTRATION_INVALID")
        source.read(registry.detail(asset_id, "all")["context_sha256"])
    if any(type(ids) is not frozenset or len(ids) != 1 or not ids <= selected.keys() for ids in bindings.values()):
        raise ValueError("ASSET_RUNTIME_REGISTRATION_INVALID")
    with _INTEGRATED_ASSETS_LOCK:
        _ASSET_RUNTIME_SOURCES, _ASSET_RUNTIME_WORK_BINDINGS = selected, bindings


def _asset_runtime_annotation(asset_id):
    with _INTEGRATED_ASSETS_LOCK:
        source = _ASSET_RUNTIME_SOURCES.get(asset_id)
    if source is None:
        return None
    try:
        # The original registry context/hash is not extended by this overlay.
        context = _integrated_registry().detail(asset_id, "all")["context_sha256"]
        return source.read(context)
    except (HTTPException, IntegratedAssetError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return {"schema_version": 1, "scope": "ASSET_RUNTIME_COLLECTION_ONLY", "status": "UNAVAILABLE",
                "asset_id": asset_id, "error": "ASSET_RUNTIME_OBSERVATION_UNAVAILABLE"}


def _integrated_asset_with_briefing(asset_id: str, origin: str) -> dict:
    detail = _integrated_asset_detail(asset_id, origin)
    envelope = _asset_briefing_unavailable(asset_id)
    if origin != "measured":
        envelope = _asset_briefing_unavailable(asset_id, "ASSET_BRIEFING_MEASURED_SCOPE_REQUIRED")
    else:
        with _INTEGRATED_ASSETS_LOCK:
            service = _ASSET_BRIEFINGS
        if service is not None and asset_id in service.case_ids:
            try:
                envelope = service.get(asset_id)
                draft = envelope.get("briefing_draft")
                if (draft is not None and (draft.get("asset_id") != asset_id or
                        draft.get("context_sha256") != detail["context_sha256"])):
                    raise CaseBriefingChanged("ASSET_BRIEFING_CONTEXT_CHANGED")
                detail = {**detail, "report_markdown": append_briefing_markdown(
                    detail["report_markdown"], envelope)}
            except (CaseBriefingError, AssetBriefingUnavailable, BriefingUnavailable,
                    CaseAIReviewError, OSError, ValueError, TypeError, KeyError):
                # Independent source records remain readable when the AI path fails.
                envelope = _asset_briefing_unavailable(asset_id, "ASSET_BRIEFING_UNAVAILABLE")
    kev = build_asset_kev(detail, _KEV_CATALOG)
    review = build_asset_impact(detail, kev, lambda: _asset_impact_evidence(asset_id, origin),
                               _HEARTBLEED_REFERENCE)
    briefing = attach_asset_impact(attach_asset_kev_briefing(
        {**envelope, "context_sha256": detail["context_sha256"]}, kev), review)
    external = {"kev": kev, **({"impact_review": review} if review is not None else {})}
    report = append_asset_impact_markdown(append_asset_kev_markdown(detail["report_markdown"], kev), review)
    runtime = _asset_runtime_annotation(asset_id) if origin in {"measured", "all"} else None
    if runtime is not None:
        external["asset_runtime_observation"] = runtime
        external["asset_runtime_registry_context_sha256"] = runtime.get("registry_context_sha256")
        report = append_asset_runtime_report(report, [runtime])
    try:
        comparison = build_asset_evidence_comparison(
            detail, kev, lambda identities: _asset_comparison_evidence(asset_id, origin, identities),
            runtime_observation=runtime,
            runtime_registry_context_sha256=(runtime.get("registry_context_sha256")
                                            if runtime is not None else None))
        if comparison is not None:
            # This appendix is separate from original facts and model/review hashes.
            report = append_asset_evidence_comparison_markdown(report, comparison)
    except (IntegratedAssetError, OSError, ValueError, TypeError, KeyError, AttributeError):
        comparison = {"schema_version": 1, "scope": "ASSET_EVIDENCE_STRING_COMPARISON_ONLY",
                      "status": "UNAVAILABLE", "asset_id": asset_id,
                      "source_context_sha256": detail["context_sha256"],
                      "error": "ASSET_EVIDENCE_COMPARISON_UNAVAILABLE"}
    if comparison is not None:
        external["evidence_comparison"] = comparison
        briefing["external_intelligence"] = {
            **briefing.get("external_intelligence", {}), "evidence_comparison": comparison}
        if "comparison_sha256" in comparison:
            briefing["evidence_comparison_annotation"] = {
                "origin": "APPLICATION_SOURCE_COMPARISON_ANNOTATION",
                "comparison_sha256": comparison["comparison_sha256"],
                "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT",
                "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY"}
    report = append_security_inspection_markdown(report, briefing)
    return {**detail, "report_markdown": report,
            "external_intelligence": external, "ai_briefing": briefing,
            **({"evidence_comparison_annotation": briefing["evidence_comparison_annotation"]}
               if "evidence_comparison_annotation" in briefing else {}),
            **({"impact_annotation": briefing["impact_annotation"]} if review is not None else {})}


def _asset_briefing_reply(asset_id: str, envelope: dict) -> JSONResponse:
    detail = _integrated_asset_with_briefing(asset_id, "measured")
    fresh = detail["ai_briefing"]
    prior_draft, fresh_draft = envelope.get("briefing_draft"), fresh.get("briefing_draft")
    if (not isinstance(prior_draft, dict) or not isinstance(fresh_draft, dict) or
            any(prior_draft.get(key) != fresh_draft.get(key) for key in
                ("case_id", "asset_id", "context_sha256", "draft_sha256", "input_sha256", "review")) or
            fresh_draft.get("context_sha256") != detail["context_sha256"]):
        raise CaseBriefingChanged("ASSET_BRIEFING_REPORT_CHANGED")
    return JSONResponse(content={**fresh, "report_markdown": detail["report_markdown"],
                                "context_sha256": detail["context_sha256"]}, headers=CONSOLE_HEADERS)


@app.get("/api/console/integrated-assets")
def integrated_assets(request: Request, origin: str = "measured"):
    origin = _integrated_origin(request, origin)
    try:
        data = _integrated_registry().overview(origin=origin)
    except (IntegratedAssetError, OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="INTEGRATED_ASSETS_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None
    return JSONResponse(content=data, headers=CONSOLE_HEADERS)


@app.get("/api/console/integrated-assets/{asset_id}")
def integrated_asset(asset_id: str, request: Request, origin: str = "measured"):
    return JSONResponse(content=_integrated_asset_with_briefing(
        asset_id, _integrated_origin(request, origin)), headers=CONSOLE_HEADERS)


@app.get("/api/console/integrated-assets/{asset_id}/report")
def integrated_asset_report(asset_id: str, request: Request, origin: str = "measured"):
    origin = _integrated_origin(request, origin)
    detail = _integrated_asset_with_briefing(asset_id, origin)
    return JSONResponse(content={"asset_id": asset_id, "origin": origin,
        "context_sha256": detail["context_sha256"], "report_markdown": detail["report_markdown"],
        "ai_briefing": detail["ai_briefing"], "external_intelligence": detail["external_intelligence"],
        "actions_created": 0, "approval_requests": []},
        headers=CONSOLE_HEADERS)


@app.get("/api/console/integrated-assets/{asset_id}/ai-briefing")
def get_integrated_asset_briefing(asset_id: str, request: Request, origin: str = "measured"):
    detail = _integrated_asset_with_briefing(asset_id, _integrated_origin(request, origin))
    return JSONResponse(content=detail["ai_briefing"], headers=CONSOLE_HEADERS)


@app.post("/api/console/integrated-assets/{asset_id}/ai-briefing")
def generate_integrated_asset_briefing(asset_id: str, body: CaseBriefingGenerateRequest,
                                      request: Request, origin: str = "measured"):
    _require_local_case_review(request)
    origin = _integrated_origin(request, origin)
    source = _integrated_asset_detail(asset_id, origin)
    if origin != "measured":
        raise HTTPException(status_code=403, detail="ASSET_BRIEFING_MEASURED_SCOPE_REQUIRED",
                            headers=CONSOLE_HEADERS)
    if not _CASE_MODEL_LOCK.acquire(blocking=False):
        return JSONResponse(status_code=409, content={
            **_asset_briefing_unavailable(asset_id, "ASSET_BRIEFING_GENERATION_BUSY"),
            "context_sha256": source["context_sha256"], "status": "generating"}, headers=CONSOLE_HEADERS)
    try:
        return _asset_briefing_reply(asset_id, _asset_briefing_service(asset_id).generate(asset_id))
    except SecurityInspectionRejected as error:
        return _security_inspection_rejection(error)
    except (CaseBriefingBusy, CaseBriefingChanged):
        raise HTTPException(status_code=409, detail="ASSET_BRIEFING_CHANGED_OR_BUSY",
                            headers=CONSOLE_HEADERS) from None
    except (AssetBriefingUnavailable, BriefingUnavailable, ModelAnalysisUnavailable) as exc:
        observation = getattr(exc, "failure_metadata", None)
        failed_context = (observation.get("source_context_sha256")
                          if isinstance(observation, dict) else None)
        if not isinstance(failed_context, str) or not re.fullmatch(r"[a-f0-9]{64}", failed_context):
            failed_context = source["context_sha256"]
        return JSONResponse(status_code=503, content={
            **_asset_briefing_unavailable(asset_id, "ASSET_BRIEFING_GENERATION_UNAVAILABLE"),
            "context_sha256": failed_context, "generation_observation": observation}, headers=CONSOLE_HEADERS)
    except (CaseBriefingError, CaseAIReviewError, RuntimeActivationUnavailable,
            RuntimeError, ValueError, TypeError, OSError, KeyError):
        return JSONResponse(status_code=503, content={
            **_asset_briefing_unavailable(asset_id, "ASSET_BRIEFING_GENERATION_UNAVAILABLE"),
            "context_sha256": source["context_sha256"]}, headers=CONSOLE_HEADERS)
    finally:
        _CASE_MODEL_LOCK.release()


@app.post("/api/console/integrated-assets/{asset_id}/ai-briefing/review")
def review_integrated_asset_briefing(asset_id: str, body: CaseAIDraftReviewRequest,
                                    request: Request, origin: str = "measured"):
    _require_local_case_review(request)
    origin = _integrated_origin(request, origin)
    _integrated_asset_detail(asset_id, origin)
    if origin != "measured":
        raise HTTPException(status_code=403, detail="ASSET_BRIEFING_MEASURED_SCOPE_REQUIRED",
                            headers=CONSOLE_HEADERS)
    try:
        return _asset_briefing_reply(asset_id, _asset_briefing_service(asset_id).review(asset_id, body))
    except (CaseBriefingBusy, CaseBriefingChanged, ReviewConflict):
        raise HTTPException(status_code=409, detail="ASSET_BRIEFING_REVIEW_CHANGED",
                            headers=CONSOLE_HEADERS) from None
    except (CaseBriefingError, AssetBriefingUnavailable, BriefingUnavailable, CaseAIReviewError,
            OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="ASSET_BRIEFING_REVIEW_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


def _case_ai_source(case_id: str):
    if case_id not in {"web-sql-20261125", "diagnostic-20261124"}:
        raise HTTPException(status_code=404, detail="AI_CASE_NOT_FOUND", headers=CONSOLE_HEADERS)
    detail = _console_case_detail(case_id)  # Resolve without recursive feedback/report overlays.
    card = detail.get("intelligence")
    if not isinstance(card, dict):
        raise AIAnalysisUnavailable("AI_REVIEWED_CASE_INPUT_INVALID")
    driver = AIOrchestrator(retriever=build_reviewed_retriever(case_id=case_id))
    prepared = driver.prepare_reviewed_case(card)
    prepared["current_draft_sha256"] = case_ai_drafts.get(case_id, {}).get("draft_sha256")
    prepared["generation_inflight"] = case_id in case_ai_inflight
    return card, prepared


def _case_ai_input_hash(prepared: dict) -> str:
    return hashlib.sha256(json.dumps(prepared["provider_input"], sort_keys=True,
                                    ensure_ascii=False, separators=(",", ":"),
                                    allow_nan=False).encode("utf-8")).hexdigest()


def _case_ai_provider():
    provider = orchestrator.provider
    if provider is None or getattr(provider, "runtime_identity", None) is None:
        raise AIAnalysisUnavailable("AI_MODEL_NOT_ACTIVATED")
    return provider, provider.verified_identity_metadata()


@app.post("/api/console/cases/{case_id}/ai-analysis")
def analyze_console_case(case_id: str, request: Request):
    if case_id not in {"web-sql-20261125", "diagnostic-20261124"}:
        raise HTTPException(status_code=404, detail="AI_CASE_NOT_FOUND", headers=CONSOLE_HEADERS)
    _require_local_case_review(request)
    with case_ai_lock:
        if case_id in case_ai_inflight:
            return JSONResponse(status_code=409, content={
                "status": "BLOCKED", "error": "AI_CASE_ANALYSIS_IN_PROGRESS",
                "approval_requests": [],
            }, headers=CONSOLE_HEADERS)
        if not _CASE_MODEL_LOCK.acquire(blocking=False):
            return JSONResponse(status_code=409, content={
                "status": "BLOCKED", "error": "AI_CASE_ANALYSIS_IN_PROGRESS",
                "approval_requests": [],
            }, headers=CONSOLE_HEADERS)
    claimed = False
    absent = object()
    previous_draft = previous_binding = absent
    inspection_log = _INSPECTION_AUDIT
    try:
        if inspection_log is None:
            if _INSPECTION_AUDIT_REQUIRED:
                raise AIAnalysisUnavailable("AI_INSPECTION_AUDIT_UNAVAILABLE")
        else:
            inspection_log.history(subject_type="case", subject_id=case_id, work_id=None)
        _, prepared = _case_ai_source(case_id)
        input_hash = _case_ai_input_hash(prepared)
        expected_provider = orchestrator.provider
        if expected_provider is None or getattr(expected_provider, "runtime_identity", None) is None:
            raise AIAnalysisUnavailable("AI_MODEL_NOT_ACTIVATED")
        preflight_incident_input(prepared["provider_input"], model=expected_provider.model_name,
                                 input_sha256=input_hash)
        provider, identity = _case_ai_provider()
        if provider is not expected_provider:
            raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED")
        proof_hash = identity["proof_sha256"]
        driver = AIOrchestrator(provider=provider, retriever=build_reviewed_retriever(case_id=case_id))
        driver._require_provider(synthetic=False)
        with case_ai_lock:
            case_ai_inflight.add(case_id)
            previous_draft = case_ai_drafts.pop(case_id, absent)
            previous_binding = case_ai_bindings.pop(case_id, absent)
            claimed = True
        # The admitted server-side preparation is reused; no caller-supplied prompt or second preparation.
        analysis, _ = driver._complete_analysis(provider=provider, prepared=prepared)
        try:
            _, current = _case_ai_source(case_id)
        except SecurityInspectionRejected:
            raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED") from None
        current_identity = provider.verified_identity_metadata()
        if (orchestrator.provider is not provider or _case_ai_input_hash(current) != input_hash
                or current_identity["proof_sha256"] != proof_hash
                or analysis.model_info.get("input_sha256") != input_hash
                or analysis.model_info.get("model_executed") is not True
                or analysis.model_info.get("model_identity_verified") is not True):
            raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED")
        draft = {
            "case_id": case_id, "status": "DRAFT_NOT_REVIEWED", "review_status": "NOT_REVIEWED",
            "source_origin": "HISTORICAL_MEASURED", "model_executed": True,
            "input_sha256": input_hash, "runtime_identity": current_identity,
            "analysis": analysis.model_dump(mode="json"),
            "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED",
        }
        draft["draft_sha256"] = canonical_draft_sha256(draft)
        with case_ai_lock:
            try:
                final_input_hash = _case_ai_input_hash(_case_ai_source(case_id)[1])
            except SecurityInspectionRejected:
                raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED") from None
            if orchestrator.provider is not provider or final_input_hash != input_hash:
                raise AIAnalysisUnavailable("AI_INPUT_OR_PROVIDER_CHANGED")
            case_ai_drafts[case_id] = draft
            case_ai_bindings[case_id] = (id(provider), input_hash, proof_hash)
            presented = _case_ai_presentation(draft)
        return JSONResponse(content={"status": "draft", "ai_draft": presented,
                                     "approval_requests": []}, headers=CONSOLE_HEADERS)
    except SecurityInspectionRejected as error:
        annotation = security_inspection_annotation(error.audit)
        if annotation["phase"] == "INPUT" and annotation["generate_request_dispatched"] is False and claimed:
            # A direct provider guard may refuse before dispatch even after preflight admission.
            with case_ai_lock:
                if previous_draft is not absent:
                    case_ai_drafts[case_id] = previous_draft
                if previous_binding is not absent:
                    case_ai_bindings[case_id] = previous_binding
        if inspection_log is None:
            error.inspection_history = inspection_history_envelope(
                "UNAVAILABLE" if _INSPECTION_AUDIT_REQUIRED else "NOT_CONFIGURED")
        else:
            try:
                inspection_log.append(subject_type="case", subject_id=case_id, work_id=None,
                                      inspection=annotation)
                error.inspection_history = inspection_log.history(
                    subject_type="case", subject_id=case_id, work_id=None)
            except (OSError, ValueError, TypeError):
                error.inspection_history = inspection_history_envelope("UNAVAILABLE")
        return _security_inspection_rejection(error)
    except ModelAnalysisUnavailable as exc:
        return JSONResponse(status_code=503, content={
            "status": "BLOCKED", "error": "AI_CASE_ANALYSIS_UNAVAILABLE",
            "model_result_available": False, "execution_status": "NOT VERIFIED",
            "generation_observation": exc.failure_metadata, "approval_requests": [],
        }, headers=CONSOLE_HEADERS)
    except AIAnalysisUnavailable as exc:
        return JSONResponse(status_code=503, content={
            "status": "BLOCKED", "error": "AI_CASE_ANALYSIS_UNAVAILABLE",
            "model_result_available": False, "execution_status": "NOT VERIFIED",
            "generation_observation": getattr(exc, "failure_metadata", None),
            "approval_requests": [],
        }, headers=CONSOLE_HEADERS)
    except (RuntimeActivationUnavailable, ReviewedKnowledgeUnavailable,
            RuntimeError, ValueError, TypeError, OSError, KeyError):
        return JSONResponse(status_code=503, content={
            "status": "BLOCKED", "error": "AI_CASE_ANALYSIS_UNAVAILABLE",
            "model_result_available": False, "execution_status": "NOT VERIFIED",
            "approval_requests": [],
        }, headers=CONSOLE_HEADERS)
    finally:
        if claimed:
            with case_ai_lock:
                case_ai_inflight.discard(case_id)
        _CASE_MODEL_LOCK.release()


def _current_case_ai_draft(case_id: str):
    draft = case_ai_drafts.get(case_id)
    if draft is None:
        if case_improvements is not None:
            try:
                card, prepared = _case_ai_source(case_id)
                return case_improvements.archive.resolve(case_id, card=card, prepared=prepared)["draft"]
            except (ArchivedAIUnavailable, AIAnalysisUnavailable, ReviewedKnowledgeUnavailable,
                    ValueError, TypeError, OSError):
                pass
        raise HTTPException(status_code=404, detail="AI_CASE_DRAFT_NOT_FOUND", headers=CONSOLE_HEADERS)
    try:
        _, prepared = _case_ai_source(case_id)
        if (prepared.get("verified_attack_technique_ids") == []
                and draft.get("analysis", {}).get("attack_mapping")):
            raise AIAnalysisUnavailable("AI_RESULT_UNSUPPORTED_ATTACK_MAPPING")
        if draft.get("draft_sha256") != canonical_draft_sha256(draft):
            raise AIAnalysisUnavailable("AI_DRAFT_CONTENT_CHANGED")
        provider = orchestrator.provider
        identity = getattr(provider, "runtime_identity", None)
        proof = identity.proof_sha256 if identity is not None else None
        if case_ai_bindings.get(case_id) == (id(provider), _case_ai_input_hash(prepared), proof):
            # Historical draft from its recorded epoch, not a current readiness check.
            return draft
    except (AIAnalysisUnavailable, ReviewedKnowledgeUnavailable, ValueError, TypeError, OSError):
        pass
    case_ai_drafts.pop(case_id, None)
    case_ai_bindings.pop(case_id, None)
    raise HTTPException(status_code=404, detail="AI_CASE_DRAFT_NOT_FOUND", headers=CONSOLE_HEADERS)


def _case_ai_presentation(draft: dict) -> dict:
    result = dict(draft)
    store = _case_review_store(draft["case_id"])
    review = store.latest(draft["case_id"], draft["draft_sha256"]) if store is not None else None
    result["review"] = review
    result["review_writable"] = store is not None
    result["review_status"] = (
        "ACCEPTED" if review["decision"] == "ACCEPT" else "REJECTED"
    ) if review else "NOT_REVIEWED"
    return result


def _case_review_store(case_id):
    if case_improvements is not None:
        try:
            return case_improvements.archive.journal(case_id)
        except ArchivedAIUnavailable:
            pass
    return case_ai_review_store


@app.get("/api/console/cases/{case_id}/ai-analysis")
def get_console_case_ai_analysis(case_id: str):
    try:
        with case_ai_lock:
            draft = _case_ai_presentation(_current_case_ai_draft(case_id))
        return JSONResponse(content={"status": "draft", "ai_draft": draft}, headers=CONSOLE_HEADERS)
    except (CaseAIReviewError, OSError):
        raise HTTPException(status_code=503, detail="AI_REVIEW_STORE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


def _require_local_case_review(request: Request) -> None:
    try:
        local_peer = request.client is not None and ip_address(request.client.host).is_loopback
        local_host = ip_address(request.url.hostname).is_loopback
    except (ValueError, TypeError):
        local_peer, local_host = False, False
    expected_origin = f"{request.url.scheme}://{request.url.netloc}"
    if (not local_peer or not local_host
            or request.headers.get("origin") != expected_origin
            or request.headers.get("x-aegis-review") != "local"
            or request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json"):
        raise HTTPException(status_code=403, detail="LOCAL_SAME_ORIGIN_REVIEW_REQUIRED",
                            headers=CONSOLE_HEADERS)


@app.post("/api/console/cases/{case_id}/ai-analysis/review")
def review_console_case_ai_analysis(case_id: str, body: CaseAIDraftReviewRequest, request: Request):
    _require_local_case_review(request)
    try:
        with case_ai_lock:
            store = _case_review_store(case_id)
            if store is None:
                raise HTTPException(status_code=503, detail="AI_REVIEW_STORE_NOT_CONFIGURED",
                                    headers=CONSOLE_HEADERS)
            draft = _current_case_ai_draft(case_id)
            if draft["draft_sha256"] != body.draft_sha256:
                raise HTTPException(status_code=409, detail="AI_DRAFT_CHANGED",
                                    headers=CONSOLE_HEADERS)
            review = store.append(
                case_id=case_id, draft_sha256=body.draft_sha256,
                input_sha256=draft["input_sha256"],
                runtime_proof_sha256=draft["runtime_identity"]["proof_sha256"],
                decision=body.decision, reviewer=body.reviewer, reason=body.reason,
                corrected_summary=body.corrected_summary,
                previous_review_id=body.previous_review_id,
            )
            presented = _case_ai_presentation(draft)
        return JSONResponse(content={"status": "reviewed", "review": review,
                                     "ai_draft": presented, "approval_requests": []}, headers=CONSOLE_HEADERS)
    except ReviewConflict:
        raise HTTPException(status_code=409, detail="AI_REVIEW_CHANGED",
                            headers=CONSOLE_HEADERS) from None
    except (CaseAIReviewError, OSError):
        raise HTTPException(status_code=503, detail="AI_REVIEW_STORE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


@app.get("/api/console/cases/{case_id}/improvements")
def get_case_improvements(case_id: str):
    _console_case_detail(case_id)
    if case_id not in IMPROVEMENT_CASE_IDS:
        raise HTTPException(status_code=404, detail="CASE_FEEDBACK_NOT_FOUND", headers=CONSOLE_HEADERS)
    try:
        with case_ai_lock:
            service, source = _improvement_binding(case_id)
            if service is None:
                return JSONResponse(content={"case_id": case_id, "candidates": [],
                    "source_status": "UNAVAILABLE", "writable": False, "basis": None,
                    "limitations": ["실측 출력과 검토 기록의 명시 설정이 필요합니다."]}, headers=CONSOLE_HEADERS)
            result = _with_reviewed_question_answers(service.list(case_id, source))
        return JSONResponse(content=result, headers=CONSOLE_HEADERS)
    except (FeedbackUnavailable, OSError):
        raise HTTPException(status_code=503, detail="CASE_FEEDBACK_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.post("/api/console/cases/{case_id}/improvements")
def create_case_improvement(case_id: str, body: CaseImprovementRequest, request: Request):
    _require_local_case_review(request)
    _console_case_detail(case_id)
    if case_id not in IMPROVEMENT_CASE_IDS:
        raise HTTPException(status_code=404, detail="CASE_FEEDBACK_NOT_FOUND", headers=CONSOLE_HEADERS)
    try:
        with case_ai_lock:
            service, source = _improvement_binding(case_id)
            if service is None:
                raise HTTPException(status_code=503, detail="CASE_FEEDBACK_NOT_CONFIGURED", headers=CONSOLE_HEADERS)
            result = service.create(case_id, source, **body.model_dump())
            if case_id == BRIEFING_IMPROVEMENT_CASE:
                detail = json.loads(console_case(case_id).body)
                fresh = detail.get("improvements")
                if not isinstance(fresh, dict):
                    raise FeedbackUnavailable("CASE_FEEDBACK_REPORT_UNAVAILABLE")
                result = {**fresh, "report_markdown": detail["report_markdown"]}
            else:
                detail = _console_case_detail(case_id)
                result["report_markdown"] = append_feedback_markdown(detail["report_markdown"], result)
        return JSONResponse(content=result, headers=CONSOLE_HEADERS)
    except FeedbackConflict:
        raise HTTPException(status_code=409, detail="CASE_FEEDBACK_CHANGED", headers=CONSOLE_HEADERS) from None
    except (ArchivedAIUnavailable, AIAnalysisUnavailable, ReviewedKnowledgeUnavailable,
            FeedbackUnavailable, CaseAIReviewError, KeyError, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=409, detail="CASE_FEEDBACK_BASIS_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/playbooks/{playbook_id}")
def download_case_playbook(playbook_id: str, sha256: str | None = None):
    if playbook_id not in PLAYBOOK_ROUTES:
        raise HTTPException(status_code=404, detail="PLAYBOOK_NOT_FOUND", headers=CONSOLE_HEADERS)
    if sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
        raise HTTPException(status_code=422, detail="PLAYBOOK_DIGEST_INVALID", headers=CONSOLE_HEADERS)
    try:
        raw, digest = read_playbook(PLAYBOOK_ROUTES[playbook_id])
        if sha256 is not None and sha256 != digest:
            raise HTTPException(status_code=409, detail="PLAYBOOK_CHANGED", headers=CONSOLE_HEADERS)
        return Response(content=raw, media_type="text/markdown", headers={**CONSOLE_HEADERS,
            "X-Evidence-SHA256": digest, "Content-Disposition": f'attachment; filename="{playbook_id}.md"'})
    except (FeedbackUnavailable, OSError):
        raise HTTPException(status_code=503, detail="PLAYBOOK_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/assets/{asset_id}")
def console_asset(asset_id: str):
    try:
        asset = get_console_asset(asset_id)
        # The backend returns the exact bounded FD-read bytes that passed its
        # commitment check. Do not reopen a path through FileResponse afterward.
        return Response(content=asset["body"], media_type=asset["media_type"], headers={
            **CONSOLE_HEADERS,
            "Content-Disposition": f'attachment; filename="{asset["filename"]}"',
            "X-Evidence-SHA256": asset["sha256"],
        })
    except ConsoleAssetNotFound:
        raise HTTPException(status_code=404, detail="CONSOLE_ASSET_NOT_FOUND",
                            headers=CONSOLE_HEADERS) from None
    except (ConsoleEvidenceError, OSError, ValueError, TypeError, KeyError):
        raise HTTPException(status_code=503, detail="CONSOLE_EVIDENCE_UNAVAILABLE",
                            headers=CONSOLE_HEADERS) from None


@app.get("/api/dashboard/summary")
def get_dashboard_summary(include_synthetic: bool = False):
    return get_dashboard_summary_telemetry(include_synthetic=include_synthetic)


@app.get("/api/events")
def get_events(
    limit: int = 50,
    severity: str | None = None,
    engine: str | None = None,
    search: str | None = None,
    include_synthetic: bool = False,
):
    alerts = get_all_alerts(include_synthetic=include_synthetic)
    if severity and severity.upper() != "ALL":
        alerts = [a for a in alerts if a.severity.value == severity.upper()]
    if engine and engine.upper() != "ALL":
        alerts = [a for a in alerts if a.engine.value == engine.upper()]
    if search:
        s = search.lower()
        alerts = [
            a for a in alerts
            if s in a.signature.lower() or s in a.src_ip.lower() or s in a.dst_ip.lower() or s in str(a.sid)
        ]
    return [a.model_dump() for a in alerts[:limit]]


@app.get("/api/events/{event_id}")
def get_single_event(event_id: str, include_synthetic: bool = False):
    alerts = get_all_alerts(include_synthetic=include_synthetic)
    target = next((a for a in alerts if a.id == event_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Event '{event_id}' not found")
    return target.model_dump()


@app.get("/api/incidents/{incident_id}")
def get_single_incident(incident_id: str, include_synthetic: bool = False):
    incidents = get_current_incidents(include_synthetic=include_synthetic)
    target = _unique_incident(incidents, incident_id)
    return target.model_dump()


@app.get("/api/network/traffic")
def get_network_traffic_endpoint(time_range: str = "1H", include_synthetic: bool = False):
    return get_traffic_analysis_data(time_range=time_range, include_synthetic=include_synthetic)


@app.get("/api/network/interfaces")
def get_network_interfaces_endpoint():
    return get_network_interfaces_telemetry()


@app.get("/api/threats/countries")
def get_threats_countries_endpoint():
    return get_threats_countries_data()


@app.get("/api/assets")
def get_assets_endpoint():
    return get_assets_telemetry()


@app.get("/api/assets/{identifier}")
@app.get("/api/assets/detail/{identifier}")
def get_asset_detail_endpoint(identifier: str):
    asset = get_asset_detail_telemetry(identifier)
    if not asset:
        raise HTTPException(status_code=404, detail=f"Asset '{identifier}' not found")
    return asset


@app.get("/api/sensors")
def get_sensors_endpoint():
    return get_sensors_telemetry()


@app.get("/api/policies")
def get_policies_endpoint():
    return get_security_policies_telemetry()


@app.get("/api/rules")
def get_detection_rules_endpoint(engine: str | None = None, search: str | None = None, stage: str | None = None, severity: str | None = None):
    data = get_all_detection_rules()
    rules = data["rules"]
    if engine and engine.lower() != "all":
        rules = [r for r in rules if r["engine"].lower() == engine.lower()]
    if stage and stage.lower() != "all":
        rules = [r for r in rules if r.get("stage", "").lower() == stage.lower()]
    if severity and severity.lower() != "all":
        rules = [r for r in rules if r.get("severity", "").lower() == severity.lower()]
    if search:
        s = search.lower().strip()
        rules = [
            r for r in rules
            if s in str(r.get("sid", "")).lower()
            or s in r.get("msg", "").lower()
            or s in r.get("ko_title", "").lower()
            or s in r.get("mitre_id", "").lower()
            or s in r.get("mitre_technique", "").lower()
            or s in r.get("classtype", "").lower()
            or s in r.get("file", "").lower()
            or s in r.get("protocol", "").lower()
        ]
    return {
        "total_rules": len(rules) if (engine and engine.lower() != "all") else data["total_rules"],
        "repo_total_rules": data["total_rules"],
        "suricata_count": data["suricata_count"],
        "snort_count": data["snort_count"],
        "wazuh_count": data["wazuh_count"],
        "severity_summary": data["severity_summary"],
        "stage_summary": data["stage_summary"],
        "filtered_count": len(rules),
        "rules": rules,
    }


@app.get("/api/rules/detail/{rule_id}")
def get_rule_detail_endpoint(rule_id: str):
    data = get_all_detection_rules()
    r_id_clean = rule_id.strip().lower()
    for r in data["rules"]:
        if r["id"].lower() == r_id_clean or str(r["sid"]).lower() == r_id_clean:
            return r
    raise HTTPException(status_code=404, detail=f"Detection rule '{rule_id}' not found")


@app.get("/api/rules/{engine}")
def get_rules_by_engine_endpoint(engine: str):
    return get_detection_rules_endpoint(engine=engine)


@app.get("/api/ai/analysis/{event_id}")
def get_event_ai_analysis(event_id: str, include_synthetic: bool = False):
    alerts = get_all_alerts(include_synthetic=include_synthetic)
    target = next((a for a in alerts if a.id == event_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Event '{event_id}' not found")
    interp = interpreter.interpret_alert(
        signature=target.signature,
        category=target.category,
        severity=target.severity.value,
        mitre_id=target.mitre_technique,
    )
    return {
        "event_id": event_id,
        "data_provenance": target.data_provenance.value,
        "runtime_verified": False,
        "scope": "source_signature_explanation_only",
        "ai_analysis_status": "NOT VERIFIED",
        "model_executed": False,
        "interpretation": interp,
        "ai_risk_score": None,
        "confidence": None,
        "recommended_action": None,
        "false_positive_probability": None,
    }


class CreateAuditLogRequest(BaseModel):
    type: str
    action: str
    actor: str = "soc-analyst"
    result: str = "NOT VERIFIED"
    detail: str = ""


@app.get("/api/audit/logs")
def get_audit_logs_endpoint(limit: int = 50):
    try:
        return [l.model_dump() for l in get_audit_logs(limit=limit)]
    except (OSError, UnicodeError):
        raise HTTPException(status_code=503, detail="AUDIT_LOG_UNAVAILABLE") from None


@app.post("/api/audit/logs")
def create_audit_log_endpoint(req: CreateAuditLogRequest):
    rec = record_audit_log(
        event_type=req.type,
        action=req.action,
        actor=req.actor,
        result=req.result,
        detail=req.detail,
    )
    return rec.model_dump()


# -------------------------------------------------------------
# Red Team Attack Simulator Endpoints
# -------------------------------------------------------------

@app.get("/api/simulator/scenarios")
async def api_simulator_scenarios():
    """Returns the catalog of 6 pre-configured red-team attack scenarios."""
    scenarios = attack_simulator_engine.get_catalog()
    return [s.model_dump() for s in scenarios]


@app.post("/api/simulator/launch")
async def api_simulator_launch(req: LaunchRequest):
    """Generate marked synthetic events in an isolated demo directory."""
    try:
        res = attack_simulator_engine.launch(
            scenario_id=req.scenario_id,
            intensity=req.intensity,
            live_inject=req.live_inject,
        )
        record_audit_log(
            event_type="ATTACK_SIMULATION",
            action=f"LAUNCH_{req.scenario_id.upper()}",
            actor="red_team_analyst",
            result="SUCCESS",
            detail=f"Scenario: {res.scenario_name} | Technique: {res.technique_id} | Injected: {res.alerts_generated} alerts | Attacker: {res.attacker_ip} -> Target: {res.target_ip}:{res.target_port}",
        )
        # Broadcast real-time event to connected WebSockets
        try:
            await ws_manager.broadcast({
                "type": "ATTACK_SIMULATION_EVENT",
                "scenario_id": res.scenario_id,
                "scenario_name": res.scenario_name,
                "technique_id": res.technique_id,
                "alerts_generated": res.alerts_generated,
                "data_provenance": DataProvenance.SYNTHETIC.value,
                "runtime_verified": False,
                "timestamp": res.timestamp,
            }, "stream")
        except Exception:
            pass

        return res.model_dump()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to launch attack simulation: {e}")


@app.get("/api/simulator/history")
async def api_simulator_history(limit: int = 20):
    """Returns execution history of recent attack simulations."""
    history = attack_simulator_engine.get_history(limit=limit)
    return [h.model_dump() for h in history]


# -------------------------------------------------------------
# Live Threat Intelligence (CTI) Endpoints
# -------------------------------------------------------------

@app.get("/api/threats/intel/{indicator}")
async def api_threat_intel_lookup(indicator: str):
    """Return the configured reference scope; no external provider lookup is implied."""
    try:
        report = cti_engine.lookup(indicator)
        return report.model_dump()
    except (ValueError, TypeError, OSError):
        raise HTTPException(status_code=503, detail="CTI_REFERENCE_UNAVAILABLE") from None


class CTIBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    indicators: list[StrictStr] = Field(default_factory=list, max_length=128)


@app.post("/api/threats/intel/batch")
async def api_threat_intel_batch(req: CTIBatchRequest):
    """Read-only bounded reference queries; missing data never proves benign."""
    try:
        reports = cti_engine.batch_lookup(req.indicators)
        return [r.model_dump() for r in reports]
    except (ValueError, TypeError, OSError):
        raise HTTPException(status_code=503, detail="CTI_REFERENCE_UNAVAILABLE") from None


try:
    _KEV_CATALOG = KnownExploitedCatalog(
        Path(__file__).resolve().parents[1] / "data/intelligence/cisa-kev/source-manifest.json")
except (CatalogUnavailable, OSError, ValueError, TypeError):
    _KEV_CATALOG = None

_HEARTBLEED_REFERENCE = load_impact_reference(
    Path(__file__).resolve().parents[1] / "data/intelligence/heartbleed-reference/source-manifest.json")


@app.get("/api/threats/vulnerabilities/{cve}")
def get_known_exploited_reference(cve: str):
    """Published catalog membership, separate from any asset or incident verdict."""
    if _KEV_CATALOG is None:
        raise HTTPException(503, "KEV_REFERENCE_UNAVAILABLE", headers={"Cache-Control": "no-store"})
    try:
        return JSONResponse(_KEV_CATALOG.lookup(cve), headers={"Cache-Control": "no-store"})
    except CatalogQueryError:
        raise HTTPException(422, "CVE_QUERY_INVALID", headers={"Cache-Control": "no-store"}) from None
    except CatalogUnavailable:
        raise HTTPException(503, "KEV_REFERENCE_UNAVAILABLE", headers={"Cache-Control": "no-store"}) from None


# -------------------------------------------------------------
# Optional, explicit ELK metadata reads. No service/model activation.
# -------------------------------------------------------------

@app.get("/api/elk/health")
def api_elk_health(request: Request):
    """Return a scoped transport observation; missing configuration is unknown."""
    _local_collection_read_guard(request)
    value = get_elk_cluster_health()
    return JSONResponse(value, status_code=503 if value.get("status") == "UNAVAILABLE" else 200,
                        headers=CONSOLE_HEADERS)


@app.get("/api/elk/collector-runtime")
def api_elk_collector_runtime(request: Request):
    """Local process/counter metadata only; never invalidate the event reader."""
    _local_collection_read_guard(request)
    value = get_elk_runtime()
    return JSONResponse(value, status_code=200 if value.get("status") in {"AVAILABLE", "PARTIAL"} else 503,
                        headers=CONSOLE_HEADERS)


@app.get("/api/elk/events")
def api_elk_events(request: Request, limit: int = 50, module: str | None = None,
                   severity: int | None = None, start: str | None = None, end: str | None = None,
                   provenance: str | None = None, time_field: str | None = None,
                   agent_id: str | None = None, rule_id: str | None = None):
    """Read bounded selected metadata; native Wazuh level is not a threat verdict."""
    _local_collection_read_guard(request, ("limit", "module", "severity", "start", "end", "provenance", "time_field",
                                           "agent_id", "rule_id"))
    value = get_elk_events(limit=limit, module=module, severity=severity, start=start, end=end,
                           provenance=provenance, time_field=time_field, agent_id=agent_id, rule_id=rule_id)
    return JSONResponse(value, status_code=503 if value.get("status") == "UNAVAILABLE" else 200,
                        headers=CONSOLE_HEADERS)


@app.get("/api/elk/timeline/{ip}")
def api_elk_timeline(request: Request, ip: str, limit: int = 50, start: str | None = None,
                     end: str | None = None, provenance: str | None = None, time_field: str | None = None):
    """Selected address observations; same address does not establish an incident."""
    _local_collection_read_guard(request, ("limit", "start", "end", "provenance", "time_field"))
    value = get_elk_timeline(ip=ip, limit=limit, start=start, end=end,
                             provenance=provenance, time_field=time_field)
    return JSONResponse(value, status_code=503 if value.get("status") == "UNAVAILABLE" else 200,
                        headers=CONSOLE_HEADERS)


@app.get("/api/elk/stats")
def api_elk_stats(request: Request, start: str | None = None, end: str | None = None,
                  provenance: str | None = None, time_field: str | None = None):
    """Aggregate only the same explicit source/provenance/time selection."""
    _local_collection_read_guard(request, ("start", "end", "provenance", "time_field"))
    value = get_elk_stats(start=start, end=end, provenance=provenance, time_field=time_field)
    return JSONResponse(value, status_code=503 if value.get("status") == "UNAVAILABLE" else 200,
                        headers=CONSOLE_HEADERS)


# -------------------------------------------------------------
# Remote 7-Tier ELK Infrastructure (192.168.30.3, infra-logs-*)
# -------------------------------------------------------------
from dashboard.remote_infra_bridge import (
    get_remote_infra_status,
    get_remote_infra_stats,
    get_remote_infra_events,
)

@app.get("/api/remote-infra/status")
async def api_remote_infra_status():
    """Returns cluster status and metadata for remote Aegis ELK Infrastructure (192.168.30.3)."""
    return get_remote_infra_status()

@app.get("/api/remote-infra/stats")
async def api_remote_infra_stats():
    """Returns aggregated threat metrics from remote 7-Tier ELK logs (24,817 events)."""
    return get_remote_infra_stats()

@app.get("/api/remote-infra/events")
async def api_remote_infra_events(limit: int = 50):
    """Returns recent normalized security events from remote infra-logs-*."""
    events = get_remote_infra_events(limit)
    return {"total": len(events), "events": events}


# -------------------------------------------------------------
# WebSocket Live Streaming Endpoints (Multiplexed & Dedicated)
# -------------------------------------------------------------

@app.websocket("/ws/stream")
async def websocket_stream_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket, "stream")
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "PONG", "timestamp": datetime.now(UTC).isoformat()}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, "stream")
    except (RuntimeError, OSError):
        ws_manager.disconnect(websocket, "stream")


@app.websocket("/ws/{channel}")
async def websocket_channel_endpoint(websocket: WebSocket, channel: str):
    await ws_manager.connect(websocket, channel)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "PONG", "channel": channel}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, channel)
    except (RuntimeError, OSError):
        ws_manager.disconnect(websocket, channel)


# Separate analyst-work metadata; original source/AI report handlers stay intact.
def _received_observation_source(subject_id: str):
    """Cache-only unreviewed intake; a work request cannot select an index or query."""
    from dashboard.gateway_canary import context as canary_context
    selected_canary = canary_context(subject_id)
    if selected_canary is not None:
        return selected_canary
    try:
        elk_context = get_elk_observation_context(subject_id)
    except ValueError:
        # Independent ELK absence/expiry cannot disable the existing sources.
        elk_context = None
    if elk_context is not None:
        return elk_context
    if _COLLECTION_LOG_LOCK.acquire(blocking=False):
        try:
            authentication = _COLLECTION_AUTH_SNAPSHOT
            if authentication is not None and any(row.get("id") == subject_id for row in authentication.get("rows", [])):
                return authentication_observation_context(authentication, subject_id, now=_console_query_now())
            selected = _COLLECTION_SERVICE_SNAPSHOT
            if selected is not None and any(row.get("id") == subject_id for row in selected.get("rows", [])):
                return service_observation_context(selected, subject_id, now=_console_query_now())
        finally:
            _COLLECTION_LOG_LOCK.release()
    # A busy service read must not block the independent Sensor cache. A
    # service-only ID still cannot resolve there or trigger a source query.
    with _CONSOLE_LIVE_LOCK:
        adapter, expires = _CONSOLE_LIVE_ADAPTER, _CONSOLE_REVIEW_EXPIRES
        now = _console_query_now()
        if adapter is None or expires is None or now >= expires:
            raise ValueError("RECEIVED_OBSERVATION_READER_UNAVAILABLE")
        received = adapter.snapshot(now=now)["received"]
        if received.get("expires_at") is not None:
            until = parse_source_timestamp(received["expires_at"])
            received["expires_at"] = min(until, expires).isoformat().replace("+00:00", "Z")
        return observation_context(received, subject_id, now=now)


_WORK_CONSOLE = WorkConsole(
    case_source=lambda subject_id: _console_case_detail(subject_id),
    asset_source=lambda subject_id, origin: _integrated_asset_detail(subject_id, origin),
    case_report=lambda subject_id: json.loads(console_case(subject_id).body)["report_markdown"],
    asset_report=lambda subject_id, origin: _integrated_asset_with_briefing(subject_id, origin)["report_markdown"],
    case_handoff=lambda subject_id: {
        "intelligence": _console_case_detail(subject_id).get("intelligence"),
        "improvements": (json.loads(get_case_improvements(subject_id).body)
                         if subject_id in IMPROVEMENT_CASE_IDS else None),
    },
    case_questions=_accepted_case_questions,
    observation_source=_received_observation_source,
)
app.include_router(_WORK_CONSOLE.router)


def configure_investigation_work(store: InvestigationWorkStore | None) -> None:
    """Trusted local launcher selects the journal; HTTP cannot configure storage."""
    _WORK_CONSOLE.configure(store)


def _observation_work(work_id: str):
    work = _WORK_CONSOLE._detail(work_id)["work"]
    if work["context"]["subject_type"] != "observation":
        raise ValueError("OBSERVATION_WORK_REQUIRED")
    return work


def _observation_intelligence(work_id: str):
    work = _observation_work(work_id)
    native = work["context"]["native_facts"]["observation"]
    addresses = {native.get("src_ip"), native.get("dst_ip")} - {None}
    if native.get("source_scope") in {"MANAGER_WEB_ACCESS_METADATA_ONLY", "MANAGER_SSH_AUTH_METADATA_ONLY"}:
        addresses.update({native.get("agent_ip")} - {None})
    with _INTEGRATED_ASSETS_LOCK:
        registry = _INTEGRATED_ASSET_REGISTRY
    details = []
    if registry is not None:
        # Select only already registered SOC address bindings. Other producers
        # are neither scanned nor joined by a coincidentally matching address.
        identities = {binding["asset_id"] for binding in registry._bindings
                      if binding["producer"] == "soc" and binding["source_asset_id"] in addresses}
        for asset_id in sorted(identities):
            detail = registry.detail(asset_id, "all")
            detail["external_intelligence"] = {"kev": build_asset_kev(detail, _KEV_CATALOG)}
            details.append(detail)
    historical = _console_with_retained_cases(get_console_snapshot())["cases"]
    intelligence = build_observation_intelligence(work, asset_details=details, related_cases=historical, now=datetime.now(UTC))
    with _INTEGRATED_ASSETS_LOCK:
        allowed = _ASSET_RUNTIME_WORK_BINDINGS.get(work_id, frozenset())
    annotations = [_asset_runtime_annotation(row["asset_id"]) for row in intelligence["assets"]
                   if row["asset_id"] in allowed]
    if annotations:
        intelligence["runtime_observations"] = [row for row in annotations if row is not None]
    return intelligence


_OBSERVATION_BRIEFINGS = ObservationBriefingController(work_loader=_observation_work, intelligence_loader=_observation_intelligence)


def reset_observation_briefings():
    global _OBSERVATION_BRIEFINGS
    selector = _OBSERVATION_BRIEFINGS.knowledge_selector
    _OBSERVATION_BRIEFINGS = ObservationBriefingController(work_loader=_observation_work,
        intelligence_loader=_observation_intelligence, knowledge_selector=selector,
        inspection_audit=_INSPECTION_AUDIT, inspection_audit_required=_INSPECTION_AUDIT_REQUIRED)


def configure_observation_briefings(*, provider_session=None, review_directory=None, knowledge_selector=None):
    """Trusted CLI injection; a request cannot select a provider or local path."""
    global _OBSERVATION_BRIEFINGS
    if review_directory is not None and _OBSERVATION_BRIEFINGS.directory != review_directory:
        _OBSERVATION_BRIEFINGS = ObservationBriefingController(work_loader=_observation_work,
            intelligence_loader=_observation_intelligence, review_directory=review_directory,
            provider_session=provider_session, knowledge_selector=knowledge_selector,
            inspection_audit=_INSPECTION_AUDIT, inspection_audit_required=_INSPECTION_AUDIT_REQUIRED)
    else:
        _OBSERVATION_BRIEFINGS.configure_provider(provider_session)


def _observation_briefing_response(work_id, envelope):
    bootstrap = getattr(app.state, "host_console_bootstrap", None)
    if type(bootstrap) is dict:
        bootstrap["ai_generation_enabled"] = envelope["generation_available"]
    return JSONResponse(envelope, headers=CONSOLE_HEADERS)


@app.get("/api/console/investigation-work/{work_id}/intelligence")
def observation_work_intelligence(work_id: str, request: Request):
    _local_collection_read_guard(request)
    try:
        intelligence = _observation_intelligence(work_id)
        # Presentation only: the internal AI/intelligence source projection and
        # its context hash never receive this later offline reference.
        comparison = load_observation_snort_comparison(_observation_work(work_id))
        if comparison is not None:
            intelligence = {**intelligence, "offline_snort_comparison": comparison}
        return JSONResponse(intelligence, headers=CONSOLE_HEADERS)
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_INTELLIGENCE_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.get("/api/console/investigation-work/{work_id}/ai-briefing")
def observation_work_briefing(work_id: str, request: Request):
    _local_collection_read_guard(request)
    try:
        return _observation_briefing_response(work_id, _OBSERVATION_BRIEFINGS.get(work_id))
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_BRIEFING_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


class ObservationKnowledgeSelectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    expected_revision: StrictInt = Field(ge=1)
    expected_selection_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    publication_id: Literal["auth-observation-boundary-v1"] | None


@app.get("/api/console/investigation-work/{work_id}/ai-briefing/knowledge")
def observation_work_knowledge(work_id: str, request: Request):
    _local_collection_read_guard(request)
    try:
        return JSONResponse(_OBSERVATION_BRIEFINGS.knowledge(work_id), headers=CONSOLE_HEADERS)
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_KNOWLEDGE_SELECTION_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.post("/api/console/investigation-work/{work_id}/ai-briefing/knowledge")
def select_observation_work_knowledge(work_id: str, body: ObservationKnowledgeSelectionRequest, request: Request):
    _require_local_case_review(request)
    try:
        result = _OBSERVATION_BRIEFINGS.select_knowledge(work_id, **body.model_dump())
        return JSONResponse(result, headers=CONSOLE_HEADERS)
    except (CaseBriefingBusy, CaseBriefingChanged):
        raise HTTPException(409, "OBSERVATION_KNOWLEDGE_SELECTION_CHANGED", headers=CONSOLE_HEADERS) from None
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_KNOWLEDGE_SELECTION_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.post("/api/console/investigation-work/{work_id}/ai-briefing")
def generate_observation_work_briefing(work_id: str, body: CaseBriefingGenerateRequest, request: Request):
    _require_local_case_review(request)
    if not _CASE_MODEL_LOCK.acquire(blocking=False):
        raise HTTPException(409, "OBSERVATION_BRIEFING_BUSY", headers=CONSOLE_HEADERS)
    try:
        return _observation_briefing_response(work_id, _OBSERVATION_BRIEFINGS.generate(work_id))
    except SecurityInspectionRejected as error:
        if error.audit.get("generate_request_dispatched") is True:
            _OBSERVATION_BRIEFINGS.configure_provider(None)
            bootstrap = getattr(app.state, "host_console_bootstrap", None)
            if type(bootstrap) is dict:
                bootstrap["ai_generation_enabled"] = False
        return _security_inspection_rejection(error)
    except (BriefingUnavailable, ModelAnalysisUnavailable) as error:
        failure = getattr(error, "failure_metadata", None)
        if type(failure) is dict and failure.get("generate_request_dispatched") is True:
            _OBSERVATION_BRIEFINGS.configure_provider(None)
            bootstrap = getattr(app.state, "host_console_bootstrap", None)
            if type(bootstrap) is dict:
                bootstrap["ai_generation_enabled"] = False
        return JSONResponse(status_code=503, content={"error": "OBSERVATION_BRIEFING_GENERATION_UNAVAILABLE",
            "generation_observation": failure}, headers=CONSOLE_HEADERS)
    except (CaseBriefingBusy, CaseBriefingChanged, ReviewConflict):
        raise HTTPException(409, "OBSERVATION_BRIEFING_CHANGED_OR_BUSY", headers=CONSOLE_HEADERS) from None
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_BRIEFING_GENERATION_UNAVAILABLE", headers=CONSOLE_HEADERS) from None
    finally:
        _CASE_MODEL_LOCK.release()


@app.post("/api/console/investigation-work/{work_id}/ai-briefing/review")
def review_observation_work_briefing(work_id: str, body: CaseAIDraftReviewRequest, request: Request):
    _require_local_case_review(request)
    try:
        return _observation_briefing_response(work_id, _OBSERVATION_BRIEFINGS.review(work_id, body))
    except (CaseBriefingBusy, CaseBriefingChanged, ReviewConflict):
        raise HTTPException(409, "OBSERVATION_BRIEFING_REVIEW_CHANGED", headers=CONSOLE_HEADERS) from None
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_BRIEFING_REVIEW_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


def _observation_work_report(work_id, markdown):
    markdown = append_elk_observation_markdown(markdown, _observation_work(work_id))
    intelligence = _observation_intelligence(work_id)
    report = append_observation_intelligence(markdown, intelligence)
    try:
        envelope = _OBSERVATION_BRIEFINGS.get(work_id)
        draft = envelope.get("briefing_draft")
        if draft is not None and draft["intelligence_context_sha256"] == intelligence["context_sha256"]:
            report = append_briefing_markdown(report, envelope)
        elif envelope.get("error") == "OBSERVATION_CACHED_INPUT_CHANGED":
            report += "\n## AI 조사 브리핑\n\n이전 입력의 초안·검토는 보존했습니다. 변경된 현재 입력의 결과로 사용하지 않으며 새 생성은 별도 명시 동작이 필요합니다.\n"
        elif envelope.get("error") == "OBSERVATION_PREVIOUS_GENERATION_FAILED":
            report += "\n## AI 조사 브리핑\n\n이전 생성은 실패 상태로 보존되어 있습니다. 성공 초안이 없으며 이전 원문·기각 검토를 현재 결과로 대체하지 않습니다.\n"
        else:
            report += "\n## AI 조사 브리핑\n\n생성된 초안이 없습니다. 인텔리전스 참고와 모델 출력을 구분합니다.\n"
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        report += "\n## AI 조사 브리핑\n\n현재 원문·입력·검토의 결속을 확인하지 못했습니다.\n"
    try:
        report = append_observation_feedback(report, _observation_improvement_service().get(work_id))
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        report += "\n## 검토 답변과 개선 후보\n\n현재 후보의 근거·저장 상태를 확인하지 못했습니다. 기존 보고서는 보존합니다.\n"
    return append_asset_runtime_report(report, intelligence.get("runtime_observations", []))


_WORK_CONSOLE.observation_report = _observation_work_report
def _observation_work_security_report(work_id, markdown):
    work = _observation_work(work_id)
    report = append_security_inspection_markdown(markdown,
        {"case_id": work["context"]["subject_id"], "work_id": work_id,
         "security_inspection": _OBSERVATION_BRIEFINGS.security_inspection(work_id),
         "security_inspection_history": _OBSERVATION_BRIEFINGS.inspection_history(work_id)})
    report = append_observation_knowledge_markdown(report, _OBSERVATION_BRIEFINGS.recorded_knowledge(work_id))
    return append_observation_snort_markdown(report,
        load_observation_snort_comparison(_observation_work(work_id)))


_WORK_CONSOLE.observation_report_final = _observation_work_security_report
_WORK_CONSOLE.observation_questions = lambda work_id: _OBSERVATION_BRIEFINGS.accepted_questions(work_id)


def _observation_questions_for_feedback(work_id):
    work, checklist, _ = _WORK_CONSOLE._questions(_observation_work(work_id))
    return _WORK_CONSOLE._questions_payload(work, checklist)


_OBSERVATION_FEEDBACK_DIRECTORY = None
_OBSERVATION_FEEDBACK_LOCK = threading.RLock()
_OBSERVATION_IMPROVEMENTS = ObservationImprovementService(
    work_loader=_observation_work, intelligence_loader=_observation_intelligence,
    briefing_loader=lambda work_id: _OBSERVATION_BRIEFINGS.get(work_id),
    questions_loader=_observation_questions_for_feedback)


def _registered_observation_ids():
    if _WORK_CONSOLE.store is None:
        raise ValueError("OBSERVATION_WORK_STORE_REQUIRED")
    return frozenset(row["context"]["subject_id"] for row in _WORK_CONSOLE.store.list()
                     if row["context"]["subject_type"] == "observation")


def configure_observation_improvements(*, candidate_directory=None):
    """Only trusted host configuration selects a dedicated candidate directory."""
    global _OBSERVATION_FEEDBACK_DIRECTORY, _OBSERVATION_IMPROVEMENTS
    with _OBSERVATION_FEEDBACK_LOCK:
        identities = _registered_observation_ids() if candidate_directory is not None else frozenset()
        store = (ObservationFeedbackStore(candidate_directory, allowed_observation_ids=identities)
                 if identities else None)
        if store is not None:
            store.list()
        service = ObservationImprovementService(
            work_loader=_observation_work, intelligence_loader=_observation_intelligence,
            briefing_loader=lambda work_id: _OBSERVATION_BRIEFINGS.get(work_id),
            questions_loader=_observation_questions_for_feedback, store=store)
        _OBSERVATION_FEEDBACK_DIRECTORY, _OBSERVATION_IMPROVEMENTS = candidate_directory, service


def _observation_improvement_service():
    with _OBSERVATION_FEEDBACK_LOCK:
        if _OBSERVATION_FEEDBACK_DIRECTORY is not None:
            identities = _registered_observation_ids()
            current = (_OBSERVATION_IMPROVEMENTS.store.allowed_case_ids
                       if _OBSERVATION_IMPROVEMENTS.store is not None else frozenset())
            if current != identities:
                # Admit only observations already in the server-owned WorkStore.
                configure_observation_improvements(candidate_directory=_OBSERVATION_FEEDBACK_DIRECTORY)
        return _OBSERVATION_IMPROVEMENTS


class ObservationImprovementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    expected_revision: StrictInt = Field(gt=0)
    basis_sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    kind: Literal["PLAYBOOK_UPDATE"]


def _observation_feedback_projection(envelope):
    publication = published_observation_followup(envelope)
    return {**envelope, "published_followup": publication} if publication is not None else envelope


@app.get("/api/console/investigation-work/{work_id}/improvements")
def observation_work_improvements(work_id: str, request: Request):
    _local_collection_read_guard(request)
    try:
        return JSONResponse(_observation_feedback_projection(_observation_improvement_service().get(work_id)), headers=CONSOLE_HEADERS)
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_FEEDBACK_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


@app.post("/api/console/investigation-work/{work_id}/improvements")
def create_observation_work_improvement(work_id: str, body: ObservationImprovementRequest, request: Request):
    _require_local_case_review(request)
    try:
        envelope = _observation_improvement_service().create(work_id, **body.model_dump())
        return JSONResponse(_observation_feedback_projection(envelope), headers=CONSOLE_HEADERS)
    except FeedbackConflict:
        raise HTTPException(409, "OBSERVATION_FEEDBACK_CHANGED_OR_BUSY", headers=CONSOLE_HEADERS) from None
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise HTTPException(503, "OBSERVATION_FEEDBACK_UNAVAILABLE", headers=CONSOLE_HEADERS) from None


def _saved_work_followup_summary(works):
    try:
        service = _observation_improvement_service()
        if service.store is None:
            return summarize_saved_followup(works)
        records = service.store.list()
        return summarize_saved_followup(works, candidate_records=records, candidates_status="AVAILABLE")
    except (HTTPException, WorkUnavailable, OSError, ValueError, TypeError, KeyError, RuntimeError):
        return summarize_saved_followup(works, candidates_status="PARTIAL")


_WORK_CONSOLE.followup_summary = _saved_work_followup_summary


def _saved_candidate_sources():
    """Only already registered stores; no model/source/binding refresh."""
    sources = []
    for name, service in (("case", case_improvements), ("briefing", briefing_case_improvements),
                          ("observation", _OBSERVATION_IMPROVEMENTS)):
        store = getattr(service, "store", None)
        if store is None:
            sources.append({"name": name, "status": "NOT_CONFIGURED", "records": []})
            continue
        try:
            sources.append({"name": name, "status": "AVAILABLE", "records": store.list()})
        except (OSError, ValueError, TypeError, RuntimeError):
            sources.append({"name": name, "status": "UNAVAILABLE", "records": []})
    return sources


_WORK_CONSOLE.saved_candidate_sources = _saved_candidate_sources

