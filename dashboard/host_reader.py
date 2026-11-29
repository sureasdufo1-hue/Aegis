"""Pinned, declarative host reader configuration; no network or service calls.

File hashes bind the operator-selected configuration, credentials and public CA
bytes. They do not prove backend grants, certificate acceptance, source admission
or runtime health. Those remain the existing reader's request-time checks.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta

from pydantic import SecretStr

from dashboard.bootstrap import _absolute_path, _local_path, _read_file
from dashboard.console_live import EventCommitment, LiveConsoleAdapter, VerifiedWazuhReader
from dashboard.wazuh_reader_profile import ReaderProfile


class HostReaderUnavailable(ValueError):
    """One fixed error; never expose private JSON, paths or credential details."""


def _need(value):
    if not value:
        raise HostReaderUnavailable("HOST_READER_CONFIGURATION_UNAVAILABLE")


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _pinned_bytes(selected, maximum):
    _need(type(selected) is dict and set(selected) == {"path", "sha256"})
    expected = _sha(selected["sha256"])
    raw = _read_file(_absolute_path(selected["path"]), maximum)
    _need(hashlib.sha256(raw).hexdigest() == expected)
    return raw


def _pinned_json(selected, maximum):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result)
            result[key] = value
        return result

    def reject_constant(_value):
        raise HostReaderUnavailable("HOST_READER_CONFIGURATION_UNAVAILABLE")

    value = json.loads(_pinned_bytes(selected, maximum).decode("utf-8-sig"),
                       object_pairs_hook=unique, parse_constant=reject_constant)
    _need(type(value) is dict)
    return value


def _utc(value):
    _need(type(value) is str and 0 < len(value) <= 64)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0))
    return parsed.astimezone(UTC)


def load_host_reader(selected, *, now=None):
    """Return the existing adapter and its explicit review expiry without I/O to Wazuh."""
    try:
        value = _pinned_json(selected, 65536)
        required = {"schema_version", "profile", "credential_file", "tls", "review_expires_at", "fresh_for_seconds"}
        _need(required <= set(value) <= required | {"admissions"} and
              type(value["schema_version"]) is int and value["schema_version"] == 1)
        observed = datetime.now(UTC) if now is None else now
        _need(type(observed) is datetime and observed.tzinfo is not None and observed.utcoffset() == timedelta(0))
        expires = _utc(value["review_expires_at"])
        _need(expires > observed)
        profile_value = value["profile"]
        _need(type(profile_value) is dict and set(profile_value) == {"username", "role_name", "indices", "max_hits"} and
              type(profile_value["indices"]) is list)
        profile = ReaderProfile(profile_value["username"], profile_value["role_name"],
                                tuple(profile_value["indices"]), profile_value["max_hits"])
        credentials = _pinned_json(value["credential_file"], 8192)
        _need(set(credentials) == {"username", "password"} and type(credentials["password"]) is str and
              credentials["username"] == profile.username)
        tls = value["tls"]
        _need(type(tls) is dict and set(tls) == {"ca_file", "ca_sha256", "leaf_der_sha256", "connection_ip",
                                                "port", "server_name", "timeout_seconds"})
        ca_path = _local_path(tls["ca_file"])
        _need(hashlib.sha256(_read_file(ca_path, 128 * 1024)).hexdigest() == _sha(tls["ca_sha256"]))
        transport = VerifiedWazuhReader(profile=profile, ca_file=ca_path, ca_sha256=tls["ca_sha256"],
            leaf_der_sha256=_sha(tls["leaf_der_sha256"]), username=credentials["username"],
            password=SecretStr(credentials["password"]), connection_ip=tls["connection_ip"], port=tls["port"],
            server_name=tls["server_name"], timeout_seconds=tls["timeout_seconds"])
        source_rows = value.get("admissions", [])
        _need(type(source_rows) is list and len(source_rows) <= 128)
        admissions = []
        for row in source_rows:
            _need(type(row) is dict and set(row) == {"index", "document_id", "metadata_sha256", "source_timestamp",
                                                    "raw_event_ref", "evidence_id", "evidence_manifest_sha256", "ingest_mode"})
            admissions.append(EventCommitment(**{**row, "source_timestamp": _utc(row["source_timestamp"])}))
        adapter = LiveConsoleAdapter(profile, transport, clock=lambda: datetime.now(UTC),
                                     fresh_for_seconds=value["fresh_for_seconds"], admissions=tuple(admissions))
        return adapter, expires
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise HostReaderUnavailable("HOST_READER_CONFIGURATION_UNAVAILABLE") from None
