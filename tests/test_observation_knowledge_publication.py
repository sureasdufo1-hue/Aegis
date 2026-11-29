"""Explicit registration and preserved preparation fixtures; no model dispatch."""
import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from analyzer.ai.rag import observation_publication as module
from analyzer.ai.rag.reviewed_registry import CATALOG_PATH, CATALOG_SHA256

ROOT = Path(__file__).resolve().parents[1]
WORK_ID = "2e236805-04ad-450c-94fb-2759323cb68b"
OTHER_WORK = "50b41d07-a8ae-4058-805e-4ccac64b38cb"
NOW = datetime(2030, 1, 2, tzinfo=UTC)


def observation(**changes):
    return {"source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "rule_id": "5760",
            "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, **changes}


def select(*, root=ROOT, clock=None, value=None, **options):
    return module.select_observation_publication(WORK_ID, observation() if value is None else value,
        allowed_work_ids=(WORK_ID,), root=root, clock=clock, **options)


def publication_fixture(tmp_path, monkeypatch, *, approved=True):
    """Temp pin with synthetic dates, or the preserved pre-registration DRAFT state."""
    source = json.loads((ROOT / module.PUBLICATION_PATH).read_bytes())
    target = tmp_path / module.PUBLICATION_PATH
    target.parent.mkdir(parents=True)
    document = tmp_path / "docs/06-detection" / module.DOCUMENT_PATH
    document.parent.mkdir(parents=True)
    document.write_bytes((ROOT / "docs/06-detection" / module.DOCUMENT_PATH).read_bytes())
    if approved:
        source["publication_status"] = source["review"]["status"] = "APPROVED"
        source["review"]["reviewed_at"] = "2030-01-01T00:00:00Z"
        source["validity"] = {"valid_from": "2030-01-01T00:00:00Z",
            "valid_until": "2030-01-03T00:00:00Z", "decision_basis": "USER_EXPLICIT_FOR_THIS_PUBLICATION"}
    else:
        source["publication_status"] = "DRAFT"
        source["review"].update(status="CANDIDATE", reviewer="Codex local text-review preparation", reviewed_at=None)
        source["validity"] = {"valid_from": None, "valid_until": None, "decision_basis": "UNSET"}
    def save(value):
        raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        target.write_bytes(raw)
        monkeypatch.setattr(module, "PUBLICATION_SHA256", hashlib.sha256(raw).hexdigest())
    save(source)
    return source, save, document


def test_preserved_draft_has_no_window_and_constructs_no_admission_or_store(tmp_path, monkeypatch):
    publication_fixture(tmp_path, monkeypatch, approved=False)
    def forbidden(*_args, **_kwargs):
        pytest.fail("DRAFT validity must not call a clock or construct a knowledge store")
    monkeypatch.setattr(module, "KnowledgeStore", forbidden)
    result = select(root=tmp_path, clock=forbidden)
    assert result["status"] == "VALIDITY_NOT_CONFIGURED" and result["references"] == []
    assert result["validity"] == {"valid_from": None, "valid_until": None, "decision_basis": "UNSET"}
    assert result["review"]["status"] == "CANDIDATE"
    assert result["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert result["review"]["authenticated_approval"] is result["authenticated_approval"] is False
    assert result["knowledge_registration"] == "PREPARATION_ONLY"
    assert result["model_calls"] == result["actions_created"] == 0
    assert result["source_proofs_followed_at_lookup"] is False


def test_default_selection_does_not_read_catalog_or_override_old_knowledge(monkeypatch):
    def forbidden(_root): pytest.fail("Unselected publication must not read files")
    monkeypatch.setattr(module, "_load", forbidden)
    result = module.select_observation_publication(WORK_ID, observation())
    assert result["status"] == "NOT_SELECTED" and result["references"] == []
    result = module.select_observation_publication(OTHER_WORK, observation(), allowed_work_ids=(WORK_ID,))
    assert result["status"] == "NOT_SELECTED" and result["review"] is None


@pytest.mark.parametrize("changes", [{"rule_id": "5715"}, {"source_scope": "MANAGER_WEB_ACCESS_METADATA_ONLY"},
    {"source_review": "VERIFIED"}, {"counts_as_accepted_alert": True}])
def test_unrelated_scope_or_review_is_not_a_matching_auth_reference(monkeypatch, changes):
    monkeypatch.setattr(module, "_load", lambda _: pytest.fail("Inapplicable observation must not read publication"))
    result = select(value=observation(**changes))
    assert result["status"] == "NOT_APPLICABLE" and result["references"] == []


def test_explicit_temp_window_reuses_store_and_binds_one_read_only_reference(tmp_path, monkeypatch):
    source, _, _ = publication_fixture(tmp_path, monkeypatch)
    before = deepcopy(source)
    result = select(root=tmp_path, clock=lambda: NOW)
    assert result["status"] == "AVAILABLE" and result["knowledge_registration"] == "REFERENCE_TEXT_ADMITTED_ONLY"
    assert len(result["references"]) == 1 and source == before
    reference = result["references"][0]
    assert reference["id"] == "D1" and reference["kind"] == "REVIEWED_KNOWLEDGE"
    assert reference["sha256"] == source["document"]["sha256"]
    assert reference["hash_scope"] == "REVIEWED_DOCUMENT_BYTES"
    assert reference["text"].startswith("## 한계·읽기 전용 다음 조사\n") and len(reference["text"]) <= 500
    assert reference["use"] == "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"
    assert result["review"]["authenticated_approval"] is False and result["model_calls"] == 0


@pytest.mark.parametrize("at,status", [(datetime(2029, 12, 31, tzinfo=UTC), "NOT_YET_VALID"),
    (datetime(2030, 1, 3, tzinfo=UTC), "EXPIRED")])
def test_future_and_expired_windows_do_not_construct_a_store(tmp_path, monkeypatch, at, status):
    publication_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(module, "KnowledgeStore", lambda **_: pytest.fail("Inactive window must not admit documents"))
    assert select(root=tmp_path, clock=lambda: at)["status"] == status


@pytest.mark.parametrize("change,status", [("missing-until", "VALIDITY_NOT_CONFIGURED"),
    ("missing-from", "VALIDITY_NOT_CONFIGURED"), ("unapproved-period", "VALIDITY_NOT_CONFIGURED"),
    ("draft", "REVIEW_REQUIRED"), ("candidate", "REVIEW_REQUIRED"), ("no-review-time", "REVIEW_REQUIRED")])
def test_no_period_or_unfinished_review_never_borrows_old_thirty_days(tmp_path, monkeypatch, change, status):
    source, save, _ = publication_fixture(tmp_path, monkeypatch)
    if change == "missing-until": source["validity"]["valid_until"] = None
    elif change == "missing-from": source["validity"]["valid_from"] = None
    elif change == "unapproved-period": source["validity"]["decision_basis"] = "UNSET"
    elif change == "draft": source["publication_status"] = "DRAFT"
    elif change == "candidate": source["review"]["status"] = "CANDIDATE"
    else: source["review"]["reviewed_at"] = None
    save(source)
    def forbidden(**_): pytest.fail("Incomplete review or validity must not construct a store")
    monkeypatch.setattr(module, "KnowledgeStore", forbidden)
    assert select(root=tmp_path, clock=lambda: NOW)["status"] == status


@pytest.mark.parametrize("mutation", ["doc-bytes", "catalog-pin", "authenticated-claim", "other-document", "unaware-time", "changed-scope"])
def test_changed_source_or_authority_cannot_produce_a_reference(tmp_path, monkeypatch, mutation):
    source, save, document = publication_fixture(tmp_path, monkeypatch)
    if mutation == "doc-bytes": document.write_bytes(document.read_bytes() + b"CHANGED")
    elif mutation == "catalog-pin": monkeypatch.setattr(module, "PUBLICATION_SHA256", "f" * 64)
    elif mutation == "authenticated-claim": source["review"]["authenticated_approval"] = True; save(source)
    elif mutation == "other-document": source["document"]["relative_path"] = "knowledge/OTHER.md"; save(source)
    elif mutation == "unaware-time": source["validity"]["valid_until"] = "2030-01-03T00:00:00"; save(source)
    else: source["applicability"]["rule_ids"].append("5715"); save(source)
    result = select(root=tmp_path, clock=lambda: NOW)
    assert result["status"] == "UNAVAILABLE" and result["references"] == []


def test_old_exact_two_document_publication_and_catalog_pin_remain_unchanged():
    old = (ROOT / CATALOG_PATH).read_bytes()
    assert hashlib.sha256(old).hexdigest() == CATALOG_SHA256
    assert len(json.loads(old)["documents"]) == 2
    current = json.loads((ROOT / module.PUBLICATION_PATH).read_bytes())
    assert current["publication_status"] == current["review"]["status"] == "APPROVED"
    assert current["review"]["authenticated_approval"] is False


def test_actual_registration_pin_and_explicit_thirty_day_window():
    raw = (ROOT / module.PUBLICATION_PATH).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == module.PUBLICATION_SHA256
    current = json.loads(raw)
    reviewed = datetime.fromisoformat(current["review"]["reviewed_at"])
    starts = datetime.fromisoformat(current["validity"]["valid_from"])
    ends = datetime.fromisoformat(current["validity"]["valid_until"])
    assert reviewed == starts and starts.tzinfo is not None and starts.utcoffset() == timedelta(0)
    assert ends - starts == timedelta(days=30)
    assert current["validity"]["decision_basis"] == "USER_EXPLICIT_FOR_THIS_PUBLICATION"
    assert current["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    result = select(clock=lambda: starts + timedelta(seconds=1))
    assert result["status"] == "AVAILABLE" and len(result["references"]) == 1
    assert result["knowledge_registration"] == "REFERENCE_TEXT_ADMITTED_ONLY"
    assert result["model_calls"] == result["actions_created"] == 0
    assert result["authenticated_approval"] is False
    assert result["references"][0]["use"] == "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"


def test_registered_document_and_four_public_source_proofs_match_exact_bytes():
    current = json.loads((ROOT / module.PUBLICATION_PATH).read_bytes())
    document = (ROOT / "docs/06-detection" / module.DOCUMENT_PATH).read_bytes()
    assert len(document) == current["document"]["byte_length"]
    assert hashlib.sha256(document).hexdigest() == current["document"]["sha256"]
    assert len(current["source_proofs"]) == 4
    for row in current["source_proofs"]:
        raw = (ROOT / row["path"]).read_bytes()
        assert len(raw) == row["byte_length"]
        assert hashlib.sha256(raw).hexdigest() == row["sha256"]
