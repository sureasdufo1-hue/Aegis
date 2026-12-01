"""Synthetic pure contract checks only; no actual guest/state/proc operations."""
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

PATH = Path(__file__).with_name("reconcile_contract_01.py")
SPEC = importlib.util.spec_from_file_location("sensor_reconcile_contract_01_tested", PATH)
M = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = M
SPEC.loader.exec_module(M)
NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
BOOT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
SOURCES = {name: str(i) * 64 for i, name in enumerate(sorted(M.REQUIRED_SOURCES), 1)}


@pytest.fixture
def fixture():
    services = {}
    for unit in M.NETWORK_UNITS:
        services[unit] = {"LoadState": "loaded", "ActiveState": "active",
                          "SubState": "running", "MainPID": "99",
                          "ExecMainStartTimestampMonotonic": "100000"}
    for unit in M.UNITS:
        for field in M.FIELDS:
            services[unit][field] = M.EXPECTED[unit][field][0]
    state = {"role": "sensor", "self_sha": M.FROZEN_CONTROLLER, "current": "online",
             "phase": "finalized", "armed": False, "generation": 13,
             "network": {"services": services, "addresses": [{"ifname": "ens38", "addr_info": []}],
                         "routes": [[], []], "forwarding": ["0", "0"]},
             "other_semantic": "a" * 64, "hashes": {"online": "b" * 64, "validation": "c" * 64},
             "measurement_refreshes": [{"retained": "prior history"}]}
    actual = deepcopy(state["network"])
    processes = {}
    for unit, binary in ((M.UNITS[0], "suricata_binary"), (M.UNITS[1], "networkd_binary")):
        for field in M.FIELDS:
            actual["services"][unit][field] = M.EXPECTED[unit][field][1]
        processes[unit] = {"pid": int(M.EXPECTED[unit]["MainPID"][1]),
                          "start_monotonic": int(M.EXPECTED[unit]["ExecMainStartTimestampMonotonic"][1]),
                          "proc_start_ticks": 12345, "cgroup_unit": unit,
                          "loaded_exe_sha256": SOURCES[binary], "installed_exe_sha256": SOURCES[binary]}
    proof = {"schema_version": 1, "observed_at": (NOW - timedelta(seconds=2)).isoformat(),
             "boot_id": BOOT, "sources": deepcopy(SOURCES), "processes": processes,
             "suricata": {"version": "8.0.6", "af_packet": True, "monitor_iface": "ens38", "monitor_l3": []},
             "journal": {"units_observed": list(M.UNITS), "suricata_graceful_stop_start": True,
                         "requestor": "NOT VERIFIED"}}
    return state, actual, proof


def invoke(fixture, *, observed_at=NOW, repin=True, pins=None):
    state, actual, proof = fixture
    original = (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode()
    pins = pins or M.ReviewPins(hashlib.sha256(original).hexdigest(), M.canonical_sha256(proof),
                              BOOT, tuple(sorted(SOURCES.items())))
    return M.build_candidate(original_state=original, actual_network=actual, proof=proof,
                             pins=pins, observed_at=observed_at)


def test_candidate_only_exact_four_fields_plus_receipt_and_inputs_unchanged(fixture):
    before = deepcopy(fixture)
    candidate, changes, receipt = invoke(fixture)
    assert fixture == before
    state, actual, _ = fixture
    expected = deepcopy(state)
    expected["network"] = deepcopy(actual)
    expected["measurement_refreshes"].append(receipt)
    assert candidate == expected and len(changes) == 4
    assert receipt["reason"] == M.REASON
    assert receipt["service_restart_requestor"] == "NOT VERIFIED"
    assert receipt["runtime_or_state_write_performed"] is False
    assert receipt["full_frozen_guard_execution"] == "NOT VERIFIED"
    candidate["network"]["forwarding"].append("mutated return")
    changes[0]["actual"] = "mutated return"
    receipt["changed_fields"][0]["actual"] = "another mutation"
    assert fixture == before


@pytest.mark.parametrize("field,value", [
    ("role", "gateway"), ("current", "validation"), ("phase", "transitioning"),
    ("armed", True), ("generation", 14), ("generation", True), ("self_sha", "0" * 64),
    ("measurement_refreshes", {}),
])
def test_invalid_frozen_state_rejected(fixture, field, value):
    fixture[0][field] = value
    with pytest.raises(M.ReconcileContractError):
        invoke(fixture)


@pytest.mark.parametrize("side,unit,field,value", [
    (0, "suricata.service", "MainPID", "25208"),
    (1, "suricata.service", "MainPID", "0"),
    (1, "suricata.service", "MainPID", "48709"),
    (1, "suricata.service", "MainPID", 48708),
    (1, "systemd-networkd.service", "ExecMainStartTimestampMonotonic", "0"),
    (1, "suricata.service", "ActiveState", "failed"),
    (1, "suricata.service", "UnitFileState", "disabled"),
    (1, "ssh.service", "MainPID", "100"),
    (1, "nftables.service", "ActiveState", "inactive"),
])
def test_service_change_outside_exact_reviewed_delta_rejected(fixture, side, unit, field, value):
    network = fixture[0]["network"] if side == 0 else fixture[1]
    network["services"][unit][field] = value
    with pytest.raises(M.ReconcileContractError):
        invoke(fixture)


@pytest.mark.parametrize("mutation", ["ip", "route", "forwarding", "qdisc", "unit_extra", "unit_missing", "network_extra"])
def test_no_other_network_change_or_exception_allowed(fixture, mutation):
    network = fixture[1]
    if mutation == "ip": network["addresses"][0]["addr_info"] = [{"local": "10.77.30.1"}]
    elif mutation == "route": network["routes"][0].append({"dst": "default", "dev": "ens38"})
    elif mutation == "forwarding": network["forwarding"] = ["1", "0"]
    elif mutation == "qdisc": network["addresses"][0]["qdisc"] = "noop"
    elif mutation == "unit_extra": network["services"]["other.service"] = {}
    elif mutation == "unit_missing": del network["services"]["ssh.service"]
    else: network["unexpected"] = True
    with pytest.raises(M.ReconcileContractError):
        invoke(fixture)


@pytest.mark.parametrize("mutation", [
    "stale", "future", "boot", "sources", "source_missing", "proc_pid0", "proc_bool",
    "proc_start", "proc_ticks", "cgroup", "loaded_exe", "installed_exe", "process_extra",
    "suricata_version", "af_packet", "iface", "l3", "journal_start", "journal_units",
    "journal_requestor", "extra_proof", "schema_bool", "non_utc",
])
def test_mutated_proof_refused_even_when_reviewer_hash_is_recomputed(fixture, mutation):
    proof = fixture[2]
    proc = proof["processes"]["suricata.service"]
    if mutation == "stale": proof["observed_at"] = (NOW - timedelta(seconds=301)).isoformat()
    elif mutation == "future": proof["observed_at"] = (NOW + timedelta(microseconds=1)).isoformat()
    elif mutation == "boot": proof["boot_id"] = "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee"
    elif mutation == "sources": proof["sources"]["suricata_yaml"] = "f" * 64
    elif mutation == "source_missing": del proof["sources"]["suricata_rules"]
    elif mutation == "proc_pid0": proc["pid"] = 0
    elif mutation == "proc_bool": proc["pid"] = True
    elif mutation == "proc_start": proc["start_monotonic"] += 1
    elif mutation == "proc_ticks": proc["proc_start_ticks"] = 0
    elif mutation == "cgroup": proc["cgroup_unit"] = "other.service"
    elif mutation == "loaded_exe": proc["loaded_exe_sha256"] = "f" * 64
    elif mutation == "installed_exe": proc["installed_exe_sha256"] = "f" * 64
    elif mutation == "process_extra": proc["unreviewed"] = True
    elif mutation == "suricata_version": proof["suricata"]["version"] = "8.0.7"
    elif mutation == "af_packet": proof["suricata"]["af_packet"] = False
    elif mutation == "iface": proof["suricata"]["monitor_iface"] = "ens33"
    elif mutation == "l3": proof["suricata"]["monitor_l3"] = ["10.77.30.9"]
    elif mutation == "journal_start": proof["journal"]["suricata_graceful_stop_start"] = False
    elif mutation == "journal_units": proof["journal"]["units_observed"] = [M.UNITS[0], M.UNITS[0]]
    elif mutation == "journal_requestor": proof["journal"]["requestor"] = "approved-maintenance"
    elif mutation == "extra_proof": proof["unreviewed"] = True
    elif mutation == "schema_bool": proof["schema_version"] = True
    else: proof["observed_at"] = "2026-11-25T21:00:00+09:00"
    with pytest.raises(M.ReconcileContractError):
        invoke(fixture)


def test_independent_proof_pin_required(fixture):
    state, _, proof = fixture
    original = (json.dumps(state, indent=2) + "\n").encode()
    pins = M.ReviewPins(hashlib.sha256(original).hexdigest(), M.canonical_sha256(proof), BOOT,
                        tuple(sorted(SOURCES.items())))
    proof["observed_at"] = NOW.isoformat()
    with pytest.raises(M.ReconcileContractError, match="REVIEWED_PROOF_HASH_DIFFERS"):
        M.build_candidate(original_state=original, actual_network=fixture[1], proof=proof,
                          pins=pins, observed_at=NOW)


@pytest.mark.parametrize("mutation", ["state_hash", "source_missing", "source_duplicate", "boot_syntax"])
def test_external_pin_contract_refuses_incomplete_review(fixture, mutation):
    state, actual, proof = fixture
    original = json.dumps(state).encode()
    pins = M.ReviewPins(hashlib.sha256(original).hexdigest(), M.canonical_sha256(proof),
                       BOOT, tuple(sorted(SOURCES.items())))
    with pytest.raises(M.ReconcileContractError):
        if mutation == "source_missing": pins = replace(pins, sources=pins.sources[:-1])
        elif mutation == "source_duplicate": pins = replace(pins, sources=(*pins.sources, pins.sources[0]))
        elif mutation == "boot_syntax": pins = replace(pins, boot_id="not-a-boot")
        else: pins = replace(pins, state_sha256="f" * 64)
        M.build_candidate(original_state=original, actual_network=actual, proof=proof, pins=pins, observed_at=NOW)


@pytest.mark.parametrize("raw", [b'{"role":"sensor","role":"sensor"}', b'{"n":NaN}', b'{"n":Infinity}', b'\xff'])
def test_strict_original_json_refuses_duplicate_nonfinite_and_invalid_utf8(fixture, raw):
    pins = M.ReviewPins(hashlib.sha256(raw).hexdigest(), M.canonical_sha256(fixture[2]), BOOT,
                       tuple(sorted(SOURCES.items())))
    with pytest.raises(M.ReconcileContractError):
        M.build_candidate(original_state=raw, actual_network=fixture[1], proof=fixture[2], pins=pins, observed_at=NOW)
