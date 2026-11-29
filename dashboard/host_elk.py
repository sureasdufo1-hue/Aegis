"""Explicit, pinned ELK metadata reader selection; no network or activation.

The file pins identify local operator input, not effective backend permissions,
live source admission, native ingestion, or license validity.
"""
from __future__ import annotations

from datetime import UTC, datetime

from pydantic import SecretStr

from dashboard.bootstrap import _local_path
from dashboard.elk_client import ElkReaderConfig
from dashboard.host_reader import _pinned_bytes, _pinned_json, _utc


class HostElkUnavailable(ValueError):
    """One fixed failure without credential, path, or backend details."""


def load_host_elk(selected, *, now=None):
    """Build an explicit reader configuration, never an HTTP transport."""
    try:
        value = _pinned_json(selected, 65536)
        keys = {"schema_version", "endpoint", "ca_file", "credential_file", "indices",
                "expected_roles", "review_expires_at", "provenance", "window_seconds",
                "timeout_seconds", "time_field"}
        if (set(value) != keys or type(value["schema_version"]) is not int or
                value["schema_version"] != 1 or type(value["indices"]) is not list or
                type(value["expected_roles"]) is not list or not value["expected_roles"] or
                len(value["expected_roles"]) != len(set(value["expected_roles"]))):
            raise ValueError
        credentials = _pinned_json(value["credential_file"], 8192)
        if (set(credentials) != {"username", "password"} or
                type(credentials["username"]) is not str or type(credentials["password"]) is not str):
            raise ValueError
        # The same named/FD/hash checks also reject symlinks and local replacement.
        _pinned_bytes(value["ca_file"], 128 * 1024)
        ca = value["ca_file"]
        config = ElkReaderConfig(
            endpoint=value["endpoint"], ca_file=_local_path(ca["path"]), ca_sha256=ca["sha256"],
            username=credentials["username"], password=SecretStr(credentials["password"]),
            indices=tuple(value["indices"]), expected_roles=frozenset(value["expected_roles"]),
            review_expires_at=_utc(value["review_expires_at"]), provenance=value["provenance"],
            window_seconds=value["window_seconds"], timeout_seconds=value["timeout_seconds"],
            time_field=value["time_field"],
        )
        observed = datetime.now(UTC) if now is None else now
        if (type(observed) is not datetime or observed.tzinfo is None or
                observed.utcoffset() is None or observed.utcoffset().total_seconds() != 0 or
                config.review_expires_at <= observed):
            raise ValueError
        return config
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError):
        raise HostElkUnavailable("HOST_ELK_READER_UNAVAILABLE") from None
