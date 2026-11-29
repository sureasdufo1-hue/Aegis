"""Synthetic review-store MAX_PATH/atomicity tests; no model or service calls."""
import errno
import os
import re
from pathlib import Path

import pytest

from dashboard.case_ai_review import CaseAIReviewStore

CASE = "obs-" + "a" * 64


def store(tmp_path):
    return CaseAIReviewStore(tmp_path / "11111111-1111-4111-8111-111111111111-reviews.json", allowed_case_ids={CASE})


def append(review_store, *, previous=None, decision="ACCEPT"):
    return review_store.append(case_id=CASE, draft_sha256="b" * 64, input_sha256="c" * 64,
        runtime_proof_sha256="d" * 64, decision=decision, reviewer="Synthetic local analyst",
        reason="Synthetic exact-draft review only", previous_review_id=previous)


def test_review_append_succeeds_at_simulated_legacy_limit_without_destination_derived_temp(tmp_path, monkeypatch):
    review_store = store(tmp_path)
    limit = len(str(review_store.path)) + len(".lock")
    legacy = review_store.path.with_name("." + review_store.path.name + "." + "a" * 32 + ".tmp")
    assert len(str(legacy)) > limit
    original_open = os.open; opened = []
    def bounded_open(path, flags, mode=0o777, *, dir_fd=None):
        path = Path(path)
        if len(str(path)) > limit:
            raise FileNotFoundError(errno.ENOENT, "SIMULATED_LEGACY_PATH_LIMIT")
        opened.append((path, flags))
        return original_open(path, flags, mode) if dir_fd is None else original_open(path, flags, mode, dir_fd=dir_fd)
    monkeypatch.setattr(os, "open", bounded_open)
    first = append(review_store)
    assert review_store.latest(CASE, "b" * 64) == first
    second = append(review_store, previous=first["review_id"], decision="REJECT")
    assert review_store.latest(CASE, "b" * 64) == second
    assert second["previous_entry_sha256"] == first["entry_sha256"] and second["sequence"] == 2
    temporaries = [(path, flags) for path, flags in opened if path.suffix == ".tmp"]
    assert len(temporaries) == 2 and all(path.parent == review_store.path.parent and
        re.fullmatch(r"\.ai-review-[a-f0-9]{32}\.tmp", path.name) and len(str(path)) <= limit and
        flags & os.O_EXCL and flags & os.O_CREAT for path, flags in temporaries)
    assert list(tmp_path.iterdir()) == [review_store.path]


def test_replace_failure_keeps_original_journal_and_cleans_only_owned_temp_and_lock(tmp_path, monkeypatch):
    review_store = store(tmp_path); first = append(review_store)
    original = review_store.path.read_bytes()
    unrelated = tmp_path / ".ai-review-unrelated.tmp"; unrelated.write_bytes(b"SYNTHETIC_PRESERVED_TEMP")
    def unavailable(*_args):
        raise OSError("SYNTHETIC_REPLACE_UNAVAILABLE")
    monkeypatch.setattr(os, "replace", unavailable)
    with pytest.raises(OSError, match="SYNTHETIC_REPLACE_UNAVAILABLE"):
        append(review_store, previous=first["review_id"], decision="REJECT")
    assert review_store.path.read_bytes() == original and review_store.latest(CASE, "b" * 64) == first
    assert unrelated.read_bytes() == b"SYNTHETIC_PRESERVED_TEMP"
    assert set(tmp_path.iterdir()) == {review_store.path, unrelated}
