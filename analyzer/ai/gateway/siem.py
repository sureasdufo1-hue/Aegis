"""Read validated local audit snapshots and project final results for Wazuh.

Queue submission is at least once, not indexing acknowledgement. Stable record
IDs and raw audit-line hashes allow downstream reconciliation after a crash.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from analyzer.ai.gateway.audit import GatewayAuditError, _GatewayFile

PROVENANCES = {"NOT_VERIFIED", "SYNTHETIC", "LIVE_MEASURED", "HISTORICAL_MEASURED"}


def snapshot(path: Path):
    """Never create, rotate or repair the source/lock; share the writer's lock."""
    try:
        store = _GatewayFile(path)
        with store._mutex, store._locked(create=False), path.open("rb") as stream:
            raw, records, _ = store._read(stream)
        return raw.splitlines(keepends=True), records
    except Exception:  # noqa: BLE001 - Never reflect private source diagnostics.
        raise GatewayAuditError() from None


def project(line: bytes, record: dict, provenance: str):
    if provenance not in PROVENANCES:
        raise GatewayAuditError()
    detail = json.loads(record["detail"])
    if detail["phase"] != "FINAL":
        return None
    result = {"integration": "aegis_gateway_audit_v1", "gateway_schema": 1,
            "gateway_record_id": record["id"], "gateway_request_id": detail["request_id"],
            "gateway_source_timestamp": record["timestamp"],
            "gateway_source_sha256": hashlib.sha256(line).hexdigest(),
            "gateway_route": detail["route"], "gateway_phase": detail["phase"],
            "gateway_decision": detail["decision"], "gateway_reason_code": detail["reason_code"],
            "gateway_input_provenance": provenance,
            "gateway_backend_attempted": detail["backend_attempted"],
            "gateway_backend_response_received": detail["backend_response_received"],
            "gateway_model_executed": detail["model_executed"]}
    if detail["schema_version"] in {4, 5}:
        result.update(gateway_event_type=detail["event_type"],
                      gateway_canary_id_sha256=detail["canary_id_sha256"],
                      gateway_canary_match_variant=detail["match_variant"])
    return result


def relay_once(source: Path, state: Path, send, *, provenance="NOT_VERIFIED"):
    """One bounded snapshot; cursor advances only after queue submission returns.

    The caller holds an exclusive OS lock for this cursor's whole lifetime.
    A send/commit crash can duplicate queue delivery; never claim exactly once.
    """
    if provenance not in PROVENANCES or source.resolve() == state.resolve():
        raise GatewayAuditError()
    lines, records = snapshot(source)
    binding = hashlib.sha256((str(source.resolve()) + "\0" + provenance).encode()).hexdigest()
    prior = {"schema_version": 1, "binding": binding, "consumed": 0,
             "prefix_sha256": hashlib.sha256(b"").hexdigest()}
    if state.exists():
        if state.is_symlink() or not state.is_file() or state.stat().st_nlink != 1 or state.stat().st_size > 4096:
            raise GatewayAuditError()
        prior = json.loads(state.read_text(encoding="utf-8"))
    if (set(prior) != {"schema_version", "binding", "consumed", "prefix_sha256"} or
            type(prior["schema_version"]) is not int or prior["schema_version"] != 1 or
            prior["binding"] != binding or type(prior["consumed"]) is not int or
            not 0 <= prior["consumed"] <= len(lines) or
            prior["prefix_sha256"] != hashlib.sha256(b"".join(lines[:prior["consumed"]])).hexdigest()):
        raise GatewayAuditError()
    end = min(prior["consumed"] + 64, len(records))
    if end == prior["consumed"]:
        return {"records_advanced": 0, "events_queued": 0, "indexing_acknowledged": False}
    selected = [project(lines[i], records[i], provenance) for i in range(prior["consumed"], end)]
    events = [event for event in selected if event is not None]
    if events:
        send(events)
    value = {"schema_version": 1, "binding": binding, "consumed": end,
             "prefix_sha256": hashlib.sha256(b"".join(lines[:end])).hexdigest()}
    temporary = state.with_name(state.name + ".pending")
    # A stale pending write is an explicit error, never silently adopted/deleted.
    with temporary.open("xb") as output:
        output.write((json.dumps(value, sort_keys=True) + "\n").encode())
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, state)
    return {"records_advanced": end - prior["consumed"], "events_queued": len(events),
            "indexing_acknowledged": False}
