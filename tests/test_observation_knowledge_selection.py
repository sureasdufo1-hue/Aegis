"""Synthetic explicit selection/CAS contracts; no real model or publication approval."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_auth_observation_briefing import intelligence, output
from test_observation_briefing import synthetic_result
from test_observation_intelligence import work

import analyzer.ai.observation_briefing as model
import dashboard.app as api
import dashboard.observation_briefing as module
from dashboard.case_briefing import CaseBriefingChanged

BASE = "/api/console/investigation-work"
HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


@pytest.fixture
def selected(tmp_path, monkeypatch):
    selected_work = work(); value = intelligence(host=False)
    selected_work["context"]["native_facts"]["observation"].update(deepcopy(value["observation"]))
    publication = {"status": "AVAILABLE", "document_sha256": "d" * 64,
        "review": {"status": "APPROVED", "reviewer": "Synthetic local text reviewer", "review_reference": "SYNTHETIC-REVIEW",
            "principal_trust": "LOCAL_SELF_REPORTED", "authenticated_approval": False, "reviewed_at": "2030-01-01T00:00:00Z"},
        "validity": {"valid_from": "2030-01-01T00:00:00Z", "valid_until": "2030-01-31T00:00:00Z", "decision_basis": "USER_EXPLICIT_FOR_THIS_PUBLICATION"},
        "references": [{"id": "D1", "kind": "REVIEWED_KNOWLEDGE", "label": "Synthetic reviewed SSH reference", "sha256": "d" * 64,
            "hash_scope": "REVIEWED_DOCUMENT_BYTES", "text": "## 한계·읽기 전용 다음 조사\nSSH 5760의 원천 분류와 현재 침해 판단을 구분합니다.",
            "chunk_id": "synthetic-auth-reference", "source_version": "SYNTHETIC-v1", "access_scope": "explicit-auth-observation-reference",
            "use": "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"}]}
    monkeypatch.setattr(module, "select_observation_publication", lambda *_a, **_kw: deepcopy(publication))
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))
    calls = {"sessions": 0, "generations": 0}
    @contextmanager
    def provider():
        calls["sessions"] += 1
        yield object()
    def generate(_self, _provider, prepared):
        calls["generations"] += 1
        result = synthetic_result(prepared); result["briefing"] = output(prepared)
        # This fixture intentionally has no H1. The shared auth example's H1
        # wording must not invent a collection-time source in this scenario.
        result["briefing"]["questions"][1].update(
            question="원 호스트 기록과 O1 분류는 어떤 자료로 대조하나요?",
            reason="원천 분류만으로 호스트 전체의 침해를 확정할 수 없기 때문입니다.")
        return result
    monkeypatch.setattr(module.ObservationBriefingService, "_generate_prepared", generate)
    def controller(provider_session=provider):
        return module.ObservationBriefingController(work_loader=lambda _wid: selected_work,
            intelligence_loader=lambda _wid: value, review_directory=tmp_path, provider_session=provider_session)
    return SimpleNamespace(controller=controller(), reopen=controller, work=selected_work, intelligence=value,
                           publication=publication, calls=calls, directory=tmp_path)


def choose(fixture, publication_id=module.PUBLICATION_ID):
    view = fixture.controller.knowledge(fixture.work["work_id"])
    return fixture.controller.select_knowledge(fixture.work["work_id"], expected_revision=fixture.work["revision"],
        expected_selection_sha256=view["selection_sha256"], publication_id=publication_id)


def review(controller, wid, draft):
    return controller.review(wid, SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT",
        reviewer="Synthetic analyst", reason="Synthetic input-specific review", corrected_summary=None, previous_review_id=None))


def test_default_and_publication_read_leave_input_cache_and_model_unchanged(selected):
    wid = selected.work["work_id"]; controller = selected.controller
    before = controller._service(wid)[0]._prepare(selected.work["context"]["subject_id"])
    assert "knowledge_selection" not in controller.get(wid)
    view = controller.knowledge(wid)
    assert view["selection_status"] == "NOT_SELECTED" and view["publication_status"] == "AVAILABLE"
    assert controller._service(wid)[0]._prepare(selected.work["context"]["subject_id"]) == before
    assert not list(selected.directory.iterdir()) and selected.calls == {"sessions": 0, "generations": 0}
    original = "# Preserved report\n\n"
    assert module.append_observation_knowledge_markdown(original, controller.recorded_knowledge(wid)) == original


def test_selection_changes_input_without_overwriting_old_accept_and_restarts_bind_new_draft(selected):
    wid = selected.work["work_id"]; controller = selected.controller
    old = controller.generate(wid)["briefing_draft"]; review(controller, wid, old)
    originals = {path.name: path.read_bytes() for path in selected.directory.iterdir()}
    chosen = choose(selected)
    assert chosen["selected_publication_id"] == module.PUBLICATION_ID and selected.calls["generations"] == 1
    assert all((selected.directory / name).read_bytes() == raw for name, raw in originals.items())
    changed = controller.get(wid)
    assert changed["briefing_draft"] is None and changed["error"] == "OBSERVATION_CACHED_INPUT_CHANGED"
    prepared = controller._service(wid)[0]._prepare(selected.work["context"]["subject_id"])
    assert prepared["input_sha256"] != old["input_sha256"] and prepared["references"][-1]["id"] == "D1"
    with pytest.raises(CaseBriefingChanged): review(controller, wid, old)
    new = controller.generate(wid)["briefing_draft"]; review(controller, wid, new)
    restored = selected.reopen(None).get(wid)
    assert restored["briefing_draft"]["review_status"] == "ACCEPTED"
    assert restored["briefing_draft"]["input_sha256"] == new["input_sha256"]
    assert restored["knowledge_selection"]["selection_status"] == "SELECTED"
    selected.publication["status"] = "EXPIRED"
    frozen = {path.name: path.read_bytes() for path in selected.directory.iterdir()}
    expired = controller.get(wid)
    assert expired["briefing_draft"] is None and expired["generation_available"] is False
    assert expired["knowledge_selection"]["publication_status"] == "EXPIRED"
    with pytest.raises(CaseBriefingChanged): controller.generate(wid)
    assert frozen == {path.name: path.read_bytes() for path in selected.directory.iterdir()}
    choose(selected, None)
    assert controller.get(wid)["briefing_draft"] is None  # Selected head never masquerades as the older input.


def test_selection_cas_is_rechecked_under_file_lock_even_for_idempotent_request(selected, monkeypatch):
    wid = selected.work["work_id"]; choose(selected)
    service, _ = selected.controller._service(wid)
    original_write = service.cache._write
    path = selected.controller._selection_path(service)
    current, _ = service.cache._read(path)
    competing = {**current, "selection_revision": current["selection_revision"] + 1}
    def interleaved_write(target, value, **kwargs):
        original_write(target, competing, expected=current)
        return original_write(target, value, **kwargs)
    monkeypatch.setattr(service.cache, "_write", interleaved_write)
    with pytest.raises(CaseBriefingChanged, match="OBSERVATION_KNOWLEDGE_SELECTION_CHANGED"):
        choose(selected)
    assert service.cache._read(path)[0] == competing
    assert not list(selected.directory.glob("*.lock")) and not list(selected.directory.glob(".obs-*.tmp"))


def test_closed_revision_expiry_and_other_publications_never_mutate_selection(selected):
    view = selected.controller.knowledge(selected.work["work_id"])
    args = {"expected_revision": 1, "expected_selection_sha256": view["selection_sha256"], "publication_id": module.PUBLICATION_ID}
    selected.work["status"] = "CLOSED"
    with pytest.raises(CaseBriefingChanged): selected.controller.select_knowledge(selected.work["work_id"], **args)
    selected.work["status"] = "NEW"; selected.work["revision"] = 2
    with pytest.raises(CaseBriefingChanged): selected.controller.select_knowledge(selected.work["work_id"], **args)
    selected.work["revision"] = 1; selected.publication["status"] = "EXPIRED"
    with pytest.raises(CaseBriefingChanged): selected.controller.select_knowledge(selected.work["work_id"], **args)
    assert not list(selected.directory.iterdir()) and selected.calls["generations"] == 0


def test_http_selection_is_local_fixed_and_metadata_only(selected, monkeypatch):
    monkeypatch.setattr(api, "_OBSERVATION_BRIEFINGS", selected.controller)
    path = BASE + "/" + selected.work["work_id"] + "/ai-briefing/knowledge"
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    try:
        state = client.get(path).json()
        payload = {"expected_revision": 1, "expected_selection_sha256": state["selection_sha256"], "publication_id": module.PUBLICATION_ID}
        response = client.post(path, json=payload, headers=HEADERS)
        assert response.status_code == 200 and response.json()["selection_status"] == "SELECTED"
        assert response.headers["cache-control"] == "no-store"
        assert client.post(path, json=payload, headers=HEADERS).status_code == 409
        assert client.post(path, json={**payload, "publication_id": "other"}, headers=HEADERS).status_code == 422
        assert client.post(path, json={**payload, "path": "PRIVATE_TEST_PATH"}, headers=HEADERS).status_code == 422
        assert client.post(path, json=payload, headers={**HEADERS, "Origin": "https://outside.invalid"}).status_code == 403
    finally:
        client.close()
    assert selected.calls == {"sessions": 0, "generations": 0}
