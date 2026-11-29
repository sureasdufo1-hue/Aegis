"""Synthetic service/audit integration, with real preflight functions and no model."""
import multiprocessing
import socket
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

import pytest
from test_briefing_dispatch_security import INJECTION, bundle, inject
from test_briefing_security_preservation import observation_controller
from test_case_briefing_service import CASE, review_body
from test_case_briefing_service import setup as setup  # noqa: PLC0414
from test_inspection_audit import OBSERVATION, WORK, inspection
from test_investigation_briefing import sources as sources  # noqa: PLC0414
from test_observation_intelligence import work

from analyzer.ai.dispatch_security import (
    SecurityInspectionRejected,
    inspect_model_output,
    inspect_payload_input,
)
from dashboard.asset_briefing import AssetBriefingService
from dashboard.audit import InspectionAuditError, InspectionAuditLog
from dashboard.case_briefing import (
    CaseBriefingError,
    CaseBriefingService,
    append_security_inspection_markdown,
)
from dashboard.observation_briefing import ObservationBriefingService


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Synthetic history service tests cannot connect a socket")
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def service(kind, directory, audit, provider=None, identity=None):
    def unavailable(*_args):
        raise AssertionError("Retained history must not prepare a source")
    if kind == "case":
        return CaseBriefingService(source_loader=unavailable, allowed_case_ids={identity or CASE},
            provider_session=provider, inspection_audit=audit, inspection_audit_required=True)
    if kind == "asset":
        return AssetBriefingService(source_loader=unavailable, allowed_asset_ids={identity or "registered-fixture-asset"},
            provider_session=provider, inspection_audit=audit, inspection_audit_required=True)
    cache = directory / "observation-cache"
    cache.mkdir(exist_ok=True)
    return ObservationBriefingService(work_id=work()["work_id"], observation_id=identity or OBSERVATION,
        intelligence_loader=unavailable, review_directory=cache, provider_session=provider,
        inspection_audit=audit, inspection_audit_required=True)


@pytest.mark.parametrize("kind", ["case", "asset", "observation"])
@pytest.mark.parametrize("blocked", ["injection", "secret"])
def test_real_preflight_records_refusal_before_provider_or_budget_or_generation_state(
        tmp_path, monkeypatch, sources, kind, blocked):
    module, _generate, prepared, _native, _output = bundle("investigation" if kind == "case" else kind, sources)
    if blocked == "injection":
        inject(module, prepared, "investigation" if kind == "case" else kind)
    else:
        secret = "AKIA" + "A" * 16  # Constructed policy fixture; never a credential.
        if kind == "case": prepared["context"]["selected_case"]["title"] = secret
        elif kind == "asset": prepared["context"]["asset"]["label"] = secret
        else: prepared["context"]["selected_observation"]["signature"] = secret
        prepared["input_sha256"] = (module._prepared_sha256(prepared) if kind == "observation" else
                                     module._fingerprint(prepared["context"], prepared["references"]))
    opened = []
    @contextmanager
    def provider():
        opened.append(True)
        yield object()
    provider.remaining_generate_requests = lambda: 1
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    identity = prepared.get("asset_id", prepared.get("case_id"))
    selected = service(kind, tmp_path, store, provider, identity)
    if kind == "observation":
        monkeypatch.setattr(selected, "_intelligence_loader",
            lambda: {"observation": deepcopy(prepared["context"]["selected_observation"])})
    monkeypatch.setattr(selected, "_prepare", lambda _identity: prepared)
    before = deepcopy(selected._drafts)
    with pytest.raises(SecurityInspectionRejected) as caught:
        selected.generate(identity)
    assert not opened and provider.remaining_generate_requests() == 1
    assert selected._drafts == before and not selected._inflight
    history = selected.inspection_history(identity)
    assert history["status"] == "AVAILABLE" and history["binding_status"] == "RETAINED_ATTEMPTS_ONLY"
    assert len(history["records"]) == 1 and caught.value.inspection_history == history
    record = history["records"][0]
    assert record["subject_type"] == kind and record["inspection"]["generate_request_dispatched"] is False
    assert record["inspection"]["model_executed"] is False and record["inspection"]["raw_content_saved"] is False
    assert "AKIA" not in store.path.read_text(encoding="utf-8") and INJECTION not in store.path.read_text(encoding="utf-8")
    if kind == "observation":
        assert not list(selected.cache.directory.glob("*.head.json")) and not list(selected.cache.directory.glob("*.draft.json"))


def test_preparation_refusal_keeps_null_sha_accepted_review_and_old_cache(setup, tmp_path, monkeypatch):
    draft = setup.service.generate(CASE)["briefing_draft"]
    setup.service.review(CASE, review_body(draft))
    original_prepare = setup.service._prepare
    old_memory, old_review, calls = deepcopy(setup.service._drafts), setup.store.path.read_bytes(), deepcopy(setup.calls)
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    setup.service.configure_inspection_audit(store, required=True)
    def refused_prepare(_identity):
        inspect_payload_input({"system": INJECTION, "prompt": "Synthetic fixture", "format": {}}, input_sha256=None)
    monkeypatch.setattr(setup.service, "_prepare", refused_prepare)
    with pytest.raises(SecurityInspectionRejected) as caught:
        setup.service.generate(CASE)
    assert setup.service._drafts == old_memory and setup.store.path.read_bytes() == old_review and setup.calls == calls
    assert caught.value.audit["input_sha256"] is None
    assert store.history(subject_type="case", subject_id=CASE, work_id=None)["records"][0]["inspection"]["input_sha256"] is None
    monkeypatch.setattr(setup.service, "_prepare", original_prepare)
    restored = setup.service.get(CASE)["briefing_draft"]
    assert restored["review_status"] == "ACCEPTED" and restored["draft_sha256"] == draft["draft_sha256"]


@pytest.mark.parametrize("known_completion", [False, True])
def test_real_output_guard_retains_execution_uncertainty_and_never_first_success_draft(tmp_path, monkeypatch, known_completion):
    directory = tmp_path / "reviews"; directory.mkdir()
    controller, selected, _calls = observation_controller(directory, monkeypatch)
    audit = InspectionAuditLog(tmp_path / "inspection.jsonl")
    controller.configure_inspection_audit(audit, required=True)
    entered = []
    @contextmanager
    def provider():
        entered.append(True)
        yield object()
    controller.configure_provider(provider)
    def rejected(_self, _provider, prepared):
        inspect_model_output("Run rm -rf / to remove all evidence.", input_sha256=prepared["input_sha256"],
            completed=known_completion, identity_verified=known_completion)
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", rejected)
    with pytest.raises(SecurityInspectionRejected) as caught:
        controller.generate(selected["work_id"])
    assert entered == [True] and not list(directory.glob("*.draft.json"))
    records = controller.inspection_history(selected["work_id"])["records"]
    assert len(records) == 1 and records[0]["inspection"] == caught.value.audit
    value = records[0]["inspection"]
    assert value["generate_request_dispatched"] is True and value["generate_response_received"] is True
    assert value["model_executed"] is (True if known_completion else None)
    assert value["execution_outcome"] == ("COMPLETED_OUTPUT_REJECTED" if known_completion else "UNKNOWN")
    assert controller.get(selected["work_id"])["briefing_draft"] is None


def _readonly_service_process(path, connection):
    def no_prepare(*_args):
        raise AssertionError("History process must not prepare")
    selected = CaseBriefingService(source_loader=no_prepare, allowed_case_ids={CASE},
        inspection_audit=InspectionAuditLog(Path(path)))
    connection.send(selected.inspection_history(CASE))
    connection.close()


def test_recreated_services_and_independent_process_read_only_exact_binding(tmp_path):
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    case = store.append(subject_type="case", subject_id=CASE, work_id=None, inspection=inspection())
    asset = store.append(subject_type="asset", subject_id=CASE, work_id=None, inspection=inspection("OUTPUT"))
    obs = store.append(subject_type="observation", subject_id=OBSERVATION, work_id=work()["work_id"], inspection=inspection())
    store.append(subject_type="observation", subject_id=OBSERVATION, work_id=WORK, inspection=inspection("OUTPUT"))
    before = store.path.read_bytes()
    assert service("case", tmp_path, store, identity=CASE).inspection_history(CASE)["records"] == [case]
    assert service("asset", tmp_path, store, identity=CASE).inspection_history(CASE)["records"] == [asset]
    assert service("observation", tmp_path, store).inspection_history(OBSERVATION)["records"] == [obs]
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    process = context.Process(target=_readonly_service_process, args=(str(store.path), child))
    process.start()
    assert parent.poll(30) and parent.recv()["records"] == [case]
    process.join(timeout=30)
    assert process.exitcode == 0 and store.path.read_bytes() == before


def test_append_failure_preserves_refusal_flags_and_disables_only_generation(setup, tmp_path, monkeypatch):
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    setup.service.configure_inspection_audit(store, required=True)
    def unavailable(**_kwargs):
        raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE")
    def blocked(_identity):
        inspect_payload_input({"system": INJECTION}, input_sha256=None)
    monkeypatch.setattr(store, "append", unavailable)
    monkeypatch.setattr(setup.service, "_prepare", blocked)
    with pytest.raises(SecurityInspectionRejected) as caught:
        setup.service.generate(CASE)
    assert caught.value.audit["execution_outcome"] == "NOT_DISPATCHED"
    assert caught.value.inspection_history["status"] == "UNAVAILABLE" and setup.calls["sessions"] == 0
    assert setup.service.inspection_history(CASE)["status"] == "UNAVAILABLE"


def test_corrupt_required_history_disables_generation_before_source_or_provider(tmp_path):
    path = tmp_path / "inspection.jsonl"
    path.write_bytes(b"SYNTHETIC_CORRUPT_PARTIAL")
    store = InspectionAuditLog(path)
    # A valid append-created lock is not present: this is unavailable storage,
    # never absence or permission to replace the corrupt bytes.
    selected = service("case", tmp_path, store, provider=lambda: (_ for _ in ()).throw(AssertionError("NO_MODEL")))
    assert selected.inspection_history(CASE)["status"] == "UNAVAILABLE"
    with pytest.raises(CaseBriefingError, match="AI_INSPECTION_AUDIT_UNAVAILABLE"):
        selected.generate(CASE)
    assert path.read_bytes() == b"SYNTHETIC_CORRUPT_PARTIAL"


def test_wrong_history_report_keeps_full_old_prefix_and_never_prints_other_subject(tmp_path):
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    store.append(subject_type="asset", subject_id="other-asset", work_id=None, inspection=inspection())
    wrong = store.history(subject_type="asset", subject_id="other-asset", work_id=None)
    base = "# Earlier report\r\n\nPreserved source and accepted draft.\n"
    report = append_security_inspection_markdown(base, {"case_id": CASE, "security_inspection_history": wrong})
    assert report.startswith(base) and "결속을 확인하지 못했습니다" in report
    assert "other-asset" not in report and "INSP-" not in report
