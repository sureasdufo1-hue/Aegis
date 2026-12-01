"""Pure, exact four-field candidate contract; no file, process or guest operations.

ReviewPins are trusted independent reviewer inputs. This module validates their
binding and a strict observed-proof shape; it does not authenticate a journal or
read a running process. The deployment caller must independently acquire those
proofs, lock/recheck live state, back up and run the unchanged frozen fullguard.
No PID ignoring, policy application, restart, reboot or maintenance authorization
is inferred here. The requestor of the observed starts remains NOT VERIFIED.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import re
from typing import Any

FROZEN_CONTROLLER = "359f4893a0c316b9c6f3dbd2a17050da8ef97dcd5c6040247651930da28cddcd"
UNITS = ("suricata.service", "systemd-networkd.service")
NETWORK_UNITS = frozenset((*UNITS, "ssh.service", "nftables.service"))
FIELDS = ("MainPID", "ExecMainStartTimestampMonotonic")
EXPECTED = {
    "suricata.service": {
        "MainPID": ("25207", "48708"),
        "ExecMainStartTimestampMonotonic": ("30304822135", "56080935307"),
    },
    "systemd-networkd.service": {
        "MainPID": ("825", "39564"),
        "ExecMainStartTimestampMonotonic": ("13227266", "55919616902"),
    },
}
REQUIRED_SOURCES = frozenset(("suricata_binary", "networkd_binary", "suricata_yaml",
                              "suricata_rules", "persistent_manifest"))
REASON = "EVIDENCED_CURRENT_SERVICE_IDENTITY_RECONCILIATION"
MAX_PROOF_AGE_SECONDS = 300
_HASH = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class ReconcileContractError(ValueError):
    """Fixed codes only; no raw proof contents or credentials in errors."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise ReconcileContractError(code)


def _utc(value: Any) -> datetime:
    _need(type(value) is datetime and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "EXPLICIT_UTC_OBSERVATION_REQUIRED")
    return value.astimezone(UTC)


def _time(value: Any) -> datetime:
    _need(type(value) is str and 0 < len(value) <= 40, "PROOF_UTC_TIME_REQUIRED")
    try:
        return _utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except Exception:
        raise ReconcileContractError("PROOF_UTC_TIME_REQUIRED") from None


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False,
                          allow_nan=False, separators=(",", ":")).encode("utf-8")
    except Exception:
        raise ReconcileContractError("FINITE_JSON_VALUE_REQUIRED") from None


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _decode(raw: bytes) -> dict:
    _need(type(raw) is bytes and 0 < len(raw) <= 4 * 1024 * 1024,
          "BOUNDED_ORIGINAL_STATE_BYTES_REQUIRED")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "DUPLICATE_STATE_KEY_REFUSED")
            result[key] = value
        return result
    def invalid(_):
        raise ReconcileContractError("NONFINITE_STATE_VALUE_REFUSED")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"),
                           object_pairs_hook=unique, parse_constant=invalid)
    except ReconcileContractError:
        raise
    except Exception:
        raise ReconcileContractError("STRICT_STATE_JSON_REQUIRED") from None
    _need(type(value) is dict, "STATE_OBJECT_REQUIRED")
    return value


@dataclass(frozen=True)
class ReviewPins:
    state_sha256: str
    proof_sha256: str
    boot_id: str
    sources: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        _need(all(type(value) is str and _HASH.fullmatch(value) is not None
                  for value in (self.state_sha256, self.proof_sha256)), "EXTERNAL_HASH_PINS_REQUIRED")
        _need(type(self.boot_id) is str and _UUID.fullmatch(self.boot_id) is not None,
              "EXTERNAL_BOOT_PIN_REQUIRED")
        _need(type(self.sources) is tuple and 5 <= len(self.sources) <= 64 and
              all(type(row) is tuple and len(row) == 2 and
                  type(row[0]) is str and re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", row[0]) is not None and
                  type(row[1]) is str and _HASH.fullmatch(row[1]) is not None for row in self.sources),
              "EXACT_REVIEWED_SOURCE_PINS_REQUIRED")
        names = [row[0] for row in self.sources]
        _need(len(set(names)) == len(names) and REQUIRED_SOURCES <= set(names),
              "EXACT_REVIEWED_SOURCE_PINS_REQUIRED")


def _proof(proof: Any, pins: ReviewPins, observed_at: datetime) -> dict:
    _need(type(proof) is dict and set(proof) == {
        "schema_version", "observed_at", "boot_id", "sources", "processes", "suricata", "journal"},
        "STRICT_OBSERVED_PROOF_REQUIRED")
    _need(type(proof["schema_version"]) is int and proof["schema_version"] == 1 and
          canonical_sha256(proof) == pins.proof_sha256, "REVIEWED_PROOF_HASH_DIFFERS")
    at = _time(proof["observed_at"])
    _need(0 <= (observed_at - at).total_seconds() <= MAX_PROOF_AGE_SECONDS,
          "PROOF_STALE_OR_FUTURE")
    _need(type(proof["boot_id"]) is str and proof["boot_id"] == pins.boot_id,
          "CURRENT_BOOT_DIFFERS")
    _need(type(proof["sources"]) is dict and proof["sources"] == dict(pins.sources),
          "REVIEWED_SOURCE_PINS_DIFFER")
    processes = proof["processes"]
    _need(type(processes) is dict and set(processes) == set(UNITS), "EXACT_TWO_PROCESS_PROOFS_REQUIRED")
    for unit, binary in ((UNITS[0], "suricata_binary"), (UNITS[1], "networkd_binary")):
        process = processes[unit]
        _need(type(process) is dict and set(process) == {"pid", "start_monotonic", "proc_start_ticks",
            "cgroup_unit", "loaded_exe_sha256", "installed_exe_sha256"}, "STRICT_PROCESS_PROOF_REQUIRED")
        _need(all(type(process[key]) is int and process[key] > 0
                  for key in ("pid", "start_monotonic", "proc_start_ticks")), "POSITIVE_PROCESS_IDENTITY_REQUIRED")
        _need(str(process["pid"]) == EXPECTED[unit]["MainPID"][1] and
              str(process["start_monotonic"]) == EXPECTED[unit]["ExecMainStartTimestampMonotonic"][1] and
              type(process["cgroup_unit"]) is str and process["cgroup_unit"] == unit,
              "REVIEWED_PROCESS_IDENTITY_DIFFERS")
        _need(type(process["loaded_exe_sha256"]) is str and
              type(process["installed_exe_sha256"]) is str and
              process["loaded_exe_sha256"] == process["installed_exe_sha256"] == proof["sources"][binary],
              "LOADED_INSTALLED_REVIEWED_BINARY_DIFFERS")
    suricata = proof["suricata"]
    _need(type(suricata) is dict and set(suricata) == {"version", "af_packet", "monitor_iface", "monitor_l3"} and
          suricata["version"] == "8.0.6" and suricata["af_packet"] is True and
          suricata["monitor_iface"] == "ens38" and type(suricata["monitor_l3"]) is list and
          suricata["monitor_l3"] == [], "PINNED_PASSIVE_SURICATA_PROOF_REQUIRED")
    journal = proof["journal"]
    _need(type(journal) is dict and set(journal) == {"units_observed", "suricata_graceful_stop_start", "requestor"} and
          type(journal["units_observed"]) is list and len(journal["units_observed"]) == 2 and
          set(journal["units_observed"]) == set(UNITS) and journal["suricata_graceful_stop_start"] is True and
          journal["requestor"] == "NOT VERIFIED", "EXACT_OBSERVED_JOURNAL_SCOPE_REQUIRED")
    return processes


def build_candidate(*, original_state: bytes, actual_network: dict, proof: dict,
                    pins: ReviewPins, observed_at: datetime) -> tuple[dict, list[dict], dict]:
    """Return a copy-only candidate. This does not authorize or execute a write."""
    try:
        _need(type(pins) is ReviewPins, "TYPED_EXTERNAL_REVIEW_PINS_REQUIRED")
        checked = ReviewPins(pins.state_sha256, pins.proof_sha256, pins.boot_id, pins.sources)
        at = _utc(observed_at)
        _need(type(original_state) is bytes and hashlib.sha256(original_state).hexdigest() == checked.state_sha256,
              "ORIGINAL_STATE_PIN_DIFFERS")
        state = _decode(original_state)
        canonical_bytes(actual_network)  # Validate finite JSON without mutating caller data.
        _need(state.get("role") == "sensor" and state.get("self_sha") == FROZEN_CONTROLLER and
              state.get("current") == "online" and state.get("phase") == "finalized" and
              state.get("armed") is False and type(state.get("generation")) is int and
              state["generation"] == 13, "EXACT_FROZEN_SENSOR_STATE_REQUIRED")
        processes = _proof(proof, checked, at)
        before = state.get("network")
        _need(type(before) is dict and type(actual_network) is dict and
              type(before.get("services")) is dict and type(actual_network.get("services")) is dict and
              set(before["services"]) == set(actual_network["services"]) == NETWORK_UNITS,
              "EXACT_EXISTING_NETWORK_SERVICE_SET_REQUIRED")
        masked = deepcopy(actual_network)
        changes = []
        for unit in UNITS:
            old, now = before["services"][unit], actual_network["services"][unit]
            _need(type(old) is dict and type(now) is dict and
                  all(type(old.get(key)) is str and old[key] == now.get(key) == value for key, value in (
                      ("LoadState", "loaded"), ("ActiveState", "active"), ("SubState", "running"))),
                  "TARGET_SERVICE_STATE_CHANGED")
            for key in FIELDS:
                previous, actual = EXPECTED[unit][key]
                _need(type(old.get(key)) is str and type(now.get(key)) is str and
                      old[key] == previous and now[key] == actual,
                      "EXACT_REVIEWED_FOUR_FIELD_DELTA_REQUIRED")
                proof_key = "pid" if key == "MainPID" else "start_monotonic"
                _need(str(processes[unit][proof_key]) == now[key], "ACTUAL_PROCESS_PROOF_DIFFERS")
                masked["services"][unit][key] = old[key]
                changes.append({"unit": unit, "field": key, "before": previous, "actual": actual})
        _need(masked == before, "CHANGE_OUTSIDE_EXACT_FOUR_IDENTITIES_REFUSED")
        candidate = deepcopy(state)
        candidate["network"] = deepcopy(actual_network)
        receipt = {"scope": "EXACT_FOUR_REVIEWED_SENSOR_SERVICE_IDENTITY_FIELDS_ONLY", "reason": REASON,
            "observed_at": _iso(at), "previous_state_sha256": checked.state_sha256,
            "review_proof_sha256": checked.proof_sha256, "current_boot_id": checked.boot_id,
            "reviewed_sources": dict(checked.sources), "changed_fields": deepcopy(changes),
            "service_restart_requestor": "NOT VERIFIED", "fresh_capture_acceptance": "BLOCKED",
            "full_frozen_guard_execution": "NOT VERIFIED", "runtime_or_state_write_performed": False}
        history = candidate.setdefault("measurement_refreshes", [])
        _need(type(history) is list, "MEASUREMENT_HISTORY_LIST_REQUIRED")
        history.append(deepcopy(receipt))
        return candidate, changes, receipt
    except ReconcileContractError:
        raise
    except Exception:
        raise ReconcileContractError("RECONCILIATION_CANDIDATE_REJECTED") from None
