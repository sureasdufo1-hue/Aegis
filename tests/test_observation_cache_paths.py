"""Synthetic cache filesystem contracts; no model or native service execution."""
import errno
import os
import re
from pathlib import Path

import pytest

from dashboard.case_ai_review import CaseAIReviewStore
from dashboard.case_briefing import CaseBriefingError
from dashboard.observation_briefing import _DraftCache

WORK_ID = "11111111-1111-4111-8111-111111111111"


def cache(tmp_path):
    directory = tmp_path / "cache"
    directory.mkdir()
    review = CaseAIReviewStore(directory / (WORK_ID + "-reviews.json"), allowed_case_ids={"obs-" + "a" * 64})
    return _DraftCache(directory, WORK_ID, review)


def test_independent_temporary_name_fits_when_destination_fits_legacy_path_limit(tmp_path, monkeypatch):
    store = cache(tmp_path)
    destination = store.directory / (WORK_ID + "-" + "a" * 16 + ".draft.json")
    # Reproduce MAX_PATH semantics independently of the host's long-path setting:
    # destination and lock fit, but the previous destination-derived temp does not.
    limit = len(str(destination)) + 12
    legacy_temp = destination.with_name("." + destination.name + "." + "a" * 32 + ".tmp")
    assert len(str(legacy_temp)) > limit
    opened = []
    original_open = os.open
    def bounded_open(path, flags, mode=0o777, *, dir_fd=None):
        path = Path(path)
        if len(str(path)) > limit:
            raise FileNotFoundError(errno.ENOENT, "SIMULATED_LEGACY_PATH_LIMIT")
        opened.append((path, flags))
        if dir_fd is None:
            return original_open(path, flags, mode)
        return original_open(path, flags, mode, dir_fd=dir_fd)
    monkeypatch.setattr(os, "open", bounded_open)
    value = {"scope": "SYNTHETIC_CACHE_PATH_TEST", "source_review": "NOT_VERIFIED"}
    store._write(destination, value, immutable=True)
    assert store._read(destination)[0] == value
    temporary = [(path, flags) for path, flags in opened if path.suffix == ".tmp"]
    assert len(temporary) == 1
    path, flags = temporary[0]
    assert path.parent == destination.parent and re.fullmatch(r"\.obs-[a-f0-9]{32}\.tmp", path.name)
    assert flags & os.O_EXCL and flags & os.O_CREAT
    assert len(str(path)) <= limit
    assert list(store.directory.iterdir()) == [destination]


def test_immutable_destination_is_retained_and_leaves_no_temp_or_lock(tmp_path):
    store = cache(tmp_path)
    destination = store.directory / (WORK_ID + "-" + "a" * 16 + ".draft.json")
    value = {"scope": "SYNTHETIC_IMMUTABLE_CACHE_TEST", "sequence": 1}
    store._write(destination, value, immutable=True)
    original = destination.read_bytes()
    store._write(destination, value, immutable=True)
    with pytest.raises(CaseBriefingError, match="OBSERVATION_CACHE_IMMUTABLE_COLLISION"):
        store._write(destination, {**value, "sequence": 2}, immutable=True)
    assert destination.read_bytes() == original
    assert list(store.directory.iterdir()) == [destination]


def test_failed_atomic_replace_keeps_old_bytes_and_removes_only_owned_temporary(tmp_path, monkeypatch):
    store = cache(tmp_path)
    value = {"scope": "SYNTHETIC_CACHE_REPLACE_FAILURE", "sequence": 1}
    store._write(store.state, value)
    original = store.state.read_bytes()
    def unavailable(*_args):
        raise OSError("SYNTHETIC_REPLACE_UNAVAILABLE")
    monkeypatch.setattr(os, "replace", unavailable)
    with pytest.raises(OSError, match="SYNTHETIC_REPLACE_UNAVAILABLE"):
        store._write(store.state, {**value, "sequence": 2})
    assert store.state.read_bytes() == original
    assert list(store.directory.iterdir()) == [store.state]
