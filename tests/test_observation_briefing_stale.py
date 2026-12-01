"""Constructed cache transitions; no native model/source acceptance."""
import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from test_observation_briefing import synthetic_result
from test_observation_intelligence import build, work

import analyzer.ai.observation_briefing as engine
from dashboard.case_briefing import CaseBriefingChanged, CaseBriefingError
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService


@pytest.fixture
def cached(tmp_path, monkeypatch):
    selected = work()
    intel = build(selected)
    provider = lambda: nullcontext(object())
    provider.remaining_generate_requests = lambda: 1
    monkeypatch.setattr(engine, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", lambda _s, _p, p: synthetic_result(p))
    controller = ObservationBriefingController(work_loader=lambda _wid: selected,
        intelligence_loader=lambda _wid: intel, review_directory=tmp_path, provider_session=provider)
    draft = controller.generate(selected["work_id"])["briefing_draft"]
    path = tmp_path / (selected["work_id"] + "-" + draft["draft_sha256"][:16] + ".draft.json")
    return controller, selected, intel, draft, path


def change_input(intel):
    intel["observation"]["signature"] = "Changed retained metadata fixture"


def test_verified_old_input_is_preserved_and_new_generation_requires_explicit_call(cached):
    controller, selected, intel, old, path = cached
    before = path.read_bytes()
    change_input(intel)
    current = controller.get(selected["work_id"])
    assert current["status"] == "unavailable" and current["briefing_draft"] is None
    assert current["error"] == "OBSERVATION_CACHED_INPUT_CHANGED"
    assert current["generation_available"] is True
    assert controller.accepted_questions(selected["work_id"]) is None
    assert path.read_bytes() == before
    fresh = controller.generate(selected["work_id"])["briefing_draft"]
    assert fresh["input_sha256"] != old["input_sha256"] and fresh["draft_sha256"] != old["draft_sha256"]
    assert path.read_bytes() == before


def test_without_model_stale_cache_never_advertises_generation(cached):
    controller, selected, intel, _, path = cached
    before = path.read_bytes()
    controller.configure_provider(None)
    change_input(intel)
    current = controller.get(selected["work_id"])
    assert current["error"] == "OBSERVATION_CACHED_INPUT_CHANGED"
    assert current["generation_available"] is False and path.read_bytes() == before


@pytest.mark.parametrize("field", ["summary", "input_sha256", "model_proof"])
def test_corrupt_old_draft_is_not_softened_to_input_change(cached, field):
    controller, selected, intel, _, path = cached
    value = json.loads(path.read_bytes())
    if field == "summary":
        value["briefing"]["summary"] = "Tampered fixture"
    elif field == "input_sha256":
        value["input_sha256"] = "0" * 64
    else:
        value["runtime_identity"]["server_version"] = "unapproved"
    path.write_text(json.dumps(value), encoding="utf-8")
    change_input(intel)
    with pytest.raises(CaseBriefingError, match="OBSERVATION_CACHED_DRAFT_CHANGED"):
        controller.get(selected["work_id"])


def test_old_draft_cannot_be_reviewed_as_new_context(cached):
    controller, selected, intel, old, path = cached
    before = path.read_bytes()
    body = SimpleNamespace(draft_sha256=old["draft_sha256"], decision="ACCEPT", reviewer="Synthetic",
        reason="Synthetic stale-input rejection", corrected_summary=None, previous_review_id=None)
    change_input(intel)
    with pytest.raises(CaseBriefingChanged, match="OBSERVATION_CACHED_INPUT_CHANGED"):
        controller.review(selected["work_id"], body)
    assert path.read_bytes() == before


def test_failed_regeneration_keeps_old_draft_but_never_reuses_it_as_success(cached, monkeypatch):
    controller, selected, _, _, path = cached
    before = path.read_bytes()

    def fail(*_args):
        raise CaseBriefingError("SYNTHETIC_OUTPUT_REJECTED")

    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", fail)
    with pytest.raises(CaseBriefingError):
        controller.generate(selected["work_id"])
    controller.configure_provider(None)
    failed = controller.get(selected["work_id"])
    assert failed["error"] == "OBSERVATION_PREVIOUS_GENERATION_FAILED"
    assert failed["status"] == "unavailable" and failed["briefing_draft"] is None
    assert failed["generation_available"] is False and path.read_bytes() == before
    assert controller.accepted_questions(selected["work_id"]) is None
