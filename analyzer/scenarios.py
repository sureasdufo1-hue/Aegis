"""Expected-only replay catalogue for the existing Snort web corpus.

No PCAP, rule, deployed path or result reference is opened. The fixed loader
reads only its pinned repository spec. Schema consistency is not packet/hash/
checksum validation or a new test result, and historical PASS is not inherited.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from analyzer.evidence import decode_json_object

SPEC_REFERENCE = "evidence/EV-SNORT-009/spec-01-canonical.json"
SPEC_SHA256 = "08761128a825c230c069c3d9f56c09b396dc1b1296adb549e191cdcae839e5e3"
_INPUT_KEYS = ("normal", "sql", "synthetic", "boundary")
_ORIGINS = {"normal": "HISTORICAL_ACTUAL_LAB_CAPTURE", "sql": "HISTORICAL_ACTUAL_LAB_CAPTURE",
            "synthetic": "SYNTHETIC_OFFLINE_FIXTURE", "boundary": "SYNTHETIC_OFFLINE_FIXTURE"}
_FAMILIES = {9100010: "sql", 9100011: "xss", 9100012: "lfi",
             9100013: "jndi", 9100014: "jndi", 9100015: "jndi"}
_SELECTED = (9100010, 9100011, 9100012, 9100013)


class ScenarioCatalogueError(ValueError):
    """Content-free source/profile failure."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise ScenarioCatalogueError(code) from None


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)


class PcapInput(_Frozen):
    input_key: Literal["normal", "sql", "synthetic", "boundary"]
    repository_reference: str = Field(min_length=1, max_length=256)
    basename: str = Field(min_length=1, max_length=128)
    bytes: int = Field(ge=24, le=64 * 1024 * 1024)
    records: int = Field(ge=1, le=1000000)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    data_provenance: Literal["HISTORICAL_ACTUAL_LAB_CAPTURE", "SYNTHETIC_OFFLINE_FIXTURE"]
    integrity_status: Literal["NOT VERIFIED"] = "NOT VERIFIED"


class ExpectedCount(_Frozen):
    key: str = Field(min_length=1, max_length=16)
    count: int = Field(ge=0, le=32)


class ExpectedWireCount(_Frozen):
    gid: int = Field(ge=1, le=65535)
    sid: int = Field(ge=9100000, le=9199999)
    rev: int = Field(ge=1, le=65535)
    family: Literal["sql", "xss", "lfi", "jndi"]
    count: int = Field(ge=0, le=32)


class ReplayScenario(_Frozen):
    case_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    pcap: PcapInput
    source_ip: str
    source_port: int = Field(ge=1, le=65535)
    destination_ip: str
    destination_port: int
    protocol: Literal["TCP"]
    data_provenance: Literal["HISTORICAL_ACTUAL_LAB_CAPTURE", "SYNTHETIC_OFFLINE_FIXTURE"]
    expected_family_counts: tuple[ExpectedCount, ...]
    # Legacy selector 9100013 represents the JNDI family, not a wire SID match.
    expected_selected_counts: tuple[ExpectedCount, ...]
    expected_wire_counts: tuple[ExpectedWireCount, ...]
    acceptance_status: Literal["NOT VERIFIED"] = "NOT VERIFIED"


class ScenarioCatalogue(_Frozen):
    scope: Literal["EXPECTED_ONLY_REPLAY_PLAN_NOT_ACCEPTANCE"] = "EXPECTED_ONLY_REPLAY_PLAN_NOT_ACCEPTANCE"
    source_reference: str | None = None
    source_sha256: str | None = None
    inputs: tuple[PcapInput, ...] = Field(min_length=4, max_length=4)
    scenarios: tuple[ReplayScenario, ...] = Field(min_length=27, max_length=27)
    runtime_verified: Literal[False] = False
    acceptance_status: Literal["NOT VERIFIED"] = "NOT VERIFIED"


def _object(value: Any) -> dict[str, Any]:
    _need(type(value) is dict, "SPEC_OBJECT_REQUIRED")
    return value


def _integer(value: Any, low: int, high: int) -> int:
    _need(type(value) is int and low <= value <= high, "BOUNDED_SPEC_INTEGER_REQUIRED")
    return value


def _hash(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
          "EXPLICIT_PCAP_SHA256_REQUIRED")
    return value


def _counts(value: Any, keys: set[str]) -> dict[str, int]:
    value = _object(value)
    _need(set(value) == keys, "EXACT_EXPECTED_COUNT_KEYS_REQUIRED")
    return {key: _integer(value[key], 0, 32) for key in sorted(keys)}


def _build(spec: dict[str, Any], source_reference: str | None = None,
           source_sha256: str | None = None) -> ScenarioCatalogue:
    _object(spec)
    _need(set(spec) == {"profile", "inputs", "cases", "rules_inventory", "detection_expectations",
                        "selected_families", "deployed_files", "deployment_report_sha256"},
          "SUPPORTED_WEB_SPEC_REQUIRED")
    profile = _object(spec["profile"])
    _need(profile == {"kind": "GENERAL_WEB_VALIDATE", "detect_raw_tcp": False} and
          profile["detect_raw_tcp"] is False,
          "GENERAL_WEB_PROFILE_REQUIRED")
    descriptors = _object(spec["inputs"])
    _need(set(descriptors) == {"config", "rules", *_INPUT_KEYS}, "EXACT_INPUT_DESCRIPTOR_KEYS_REQUIRED")
    cases = spec["cases"]
    _need(type(cases) is list and len(cases) == 4, "FOUR_PCAP_DESCRIPTORS_REQUIRED")
    inputs = {}
    for item in cases:
        item = _object(item)
        _need(set(item) == {"key", "basename", "bytes", "sha256", "records", "provenance"},
              "EXACT_PCAP_CASE_DESCRIPTOR_REQUIRED")
        key = item["key"]
        _need(type(key) is str and key in _INPUT_KEYS and key not in inputs,
              "UNIQUE_PCAP_INPUT_KEY_REQUIRED")
        descriptor = _object(descriptors[key])
        _need(set(descriptor) == {"source", "basename", "bytes", "sha256"},
              "EXACT_PCAP_INPUT_DESCRIPTOR_REQUIRED")
        reference = descriptor["source"]
        _need(type(reference) is str and re.fullmatch(r"evidence/[A-Za-z0-9._/-]+\.pcap", reference) is not None
              and all(part not in {"", ".", ".."} for part in reference.split("/")),
              "RELATIVE_PCAP_REFERENCE_REQUIRED")
        _need(type(item["basename"]) is str and
              re.fullmatch(r"[A-Za-z0-9._-]+\.pcap", item["basename"]) is not None and
              all(descriptor[field] == item[field] and type(descriptor[field]) is type(item[field])
                  for field in ("basename", "bytes", "sha256")), "PCAP_DESCRIPTOR_FIELDS_DIFFER")
        _need(item["provenance"] == _ORIGINS[key], "PCAP_ORIGIN_LABEL_DIFFERS")
        inputs[key] = PcapInput(input_key=key, repository_reference=reference,
            basename=item["basename"], bytes=_integer(item["bytes"], 24, 64 * 1024 * 1024),
            records=_integer(item["records"], 1, 1000000), sha256=_hash(item["sha256"]),
            data_provenance=item["provenance"])
    _need(set(inputs) == set(_INPUT_KEYS), "ALL_PCAP_INPUTS_REQUIRED")

    inventory = spec["rules_inventory"]
    _need(type(inventory) is list and 1 <= len(inventory) <= 128, "BOUNDED_RULE_INVENTORY_REQUIRED")
    rules = {}
    for item in inventory:
        item = _object(item)
        _need(set(item) == {"gid", "sid", "rev"}, "RULE_IDENTITY_REQUIRED")
        sid = _integer(item["sid"], 9100000, 9199999)
        _need(sid not in rules, "UNIQUE_RULE_SID_REQUIRED")
        rules[sid] = (_integer(item["gid"], 1, 65535), _integer(item["rev"], 1, 65535))
    _need(spec["selected_families"] == {str(sid): family for sid, family in _FAMILIES.items()} and
          set(_FAMILIES).issubset(rules), "EXACT_WEB_FAMILY_WIRE_MAP_REQUIRED")
    expectations = spec["detection_expectations"]
    _need(type(expectations) is list and len(expectations) == 27, "TWENTY_SEVEN_WEB_FLOWS_REQUIRED")
    scenarios, seen = [], set()
    for item in expectations:
        item = _object(item)
        _need(set(item) == {"case_id", "input_key", "source", "source_port", "destination", "destination_port",
                           "protocol", "data_provenance", "expected_selected_counts", "expected_family_counts",
                           "expected_wire_counts"}, "EXACT_EXPECTATION_FIELDS_REQUIRED")
        case_id, key = item["case_id"], item["input_key"]
        _need(type(case_id) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", case_id) is not None and
              case_id not in seen, "UNIQUE_CASE_ID_REQUIRED")
        _need(type(key) is str and key in inputs and item["data_provenance"] == inputs[key].data_provenance,
              "CASE_PCAP_ORIGIN_DIFFERS")
        _need(item["source"] == "10.77.20.20" and item["destination"] == "10.77.30.20" and
              item["protocol"] == "TCP" and type(item["destination_port"]) is int and
              item["destination_port"] == 80, "CANONICAL_LAB_WEB_COORDINATES_REQUIRED")
        family = _counts(item["expected_family_counts"], {"sql", "xss", "lfi", "jndi"})
        selected = _counts(item["expected_selected_counts"], {str(sid) for sid in _SELECTED})
        wire = _counts(item["expected_wire_counts"], {str(sid) for sid in _FAMILIES})
        _need(all(family[name] == sum(wire[str(sid)] for sid, assigned in _FAMILIES.items() if assigned == name)
                  for name in family) and
              all(selected[str(sid)] == family[_FAMILIES[sid]] for sid in _SELECTED),
              "EXPECTED_FAMILY_WIRE_COUNTS_DIFFER")
        scenarios.append(ReplayScenario(case_id=case_id, pcap=inputs[key], source_ip=item["source"],
            source_port=_integer(item["source_port"], 1, 65535), destination_ip=item["destination"],
            destination_port=80, protocol="TCP", data_provenance=item["data_provenance"],
            expected_family_counts=tuple(ExpectedCount(key=name, count=family[name]) for name in sorted(family)),
            expected_selected_counts=tuple(ExpectedCount(key=name, count=selected[name]) for name in sorted(selected)),
            expected_wire_counts=tuple(ExpectedWireCount(gid=rules[sid][0], sid=sid, rev=rules[sid][1],
                family=_FAMILIES[sid], count=wire[str(sid)]) for sid in sorted(_FAMILIES))))
        seen.add(case_id)
    _need({key: sum(case.pcap.input_key == key for case in scenarios) for key in _INPUT_KEYS} ==
          {"normal": 1, "sql": 1, "synthetic": 17, "boundary": 8}, "CASE_INPUT_DISTRIBUTION_DIFFERS")
    return ScenarioCatalogue(source_reference=source_reference, source_sha256=source_sha256,
                             inputs=tuple(inputs[key] for key in _INPUT_KEYS), scenarios=tuple(scenarios))


def catalogue_from_spec(spec: dict[str, Any]) -> ScenarioCatalogue:
    """Pure source-profile projection. Caller data does not gain a source pin."""
    try:
        return _build(spec)
    except ScenarioCatalogueError:
        raise
    except Exception:  # noqa: BLE001 - Do not export malformed source content.
        raise ScenarioCatalogueError("WEB_CATALOGUE_SPEC_REJECTED") from None


def load_snort_web_catalogue() -> ScenarioCatalogue:
    """Read only the known repository spec, never any path contained inside it.

    The digest authenticates these spec bytes against the locally pinned value;
    it is not an official signature or a PCAP validation. Local volume mappings
    remain an operator responsibility; symlink/reparse ancestry is refused.
    """
    try:
        path = Path(__file__).absolute().parents[1] / SPEC_REFERENCE
        for current in (*reversed(path.parents), path):
            observed = current.lstat()
            _need(not stat.S_ISLNK(observed.st_mode) and
                  not getattr(observed, "st_file_attributes", 0) & 0x400,
                  "PINNED_SPEC_REPARSE_PATH_REFUSED")
            _need((stat.S_ISREG if current == path else stat.S_ISDIR)(observed.st_mode),
                  "REGULAR_PINNED_SPEC_PATH_REQUIRED")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as source:
            before = os.fstat(source.fileno())
            _need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 128 * 1024,
                  "PINNED_SPEC_BYTE_BOUND")
            raw = source.read(128 * 1024 + 1)
            after = os.fstat(source.fileno())
            named = path.lstat()
        _need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
              (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) and
              (after.st_dev, after.st_ino, after.st_size) == (named.st_dev, named.st_ino, named.st_size) and
              not stat.S_ISLNK(named.st_mode) and not getattr(named, "st_file_attributes", 0) & 0x400 and
              len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == SPEC_SHA256,
              "PINNED_SPEC_BYTES_OR_IDENTITY_DIFFER")
        return _build(decode_json_object(raw), SPEC_REFERENCE, SPEC_SHA256)
    except ScenarioCatalogueError:
        raise
    except Exception:  # noqa: BLE001
        raise ScenarioCatalogueError("PINNED_WEB_CATALOGUE_LOAD_REJECTED") from None
