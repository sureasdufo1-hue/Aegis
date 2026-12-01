"""Deferred catalogue projection checks; no packet/engine/runtime acceptance."""
import copy
import json
from pathlib import Path

import pytest

from analyzer import scenarios
from analyzer.scenarios import ScenarioCatalogueError, catalogue_from_spec, load_snort_web_catalogue


@pytest.fixture
def web_spec():
    # Only the existing public JSON contract is read; no PCAP/native input opens.
    return json.loads((Path(__file__).parents[1] / scenarios.SPEC_REFERENCE).read_bytes())


def test_catalogue_retains_four_inputs_twenty_seven_flows_and_declared_origins(web_spec):
    result = catalogue_from_spec(web_spec)
    assert len(result.inputs) == 4 and len(result.scenarios) == 27
    assert sum(case.data_provenance == "HISTORICAL_ACTUAL_LAB_CAPTURE" for case in result.scenarios) == 2
    assert sum(case.data_provenance == "SYNTHETIC_OFFLINE_FIXTURE" for case in result.scenarios) == 25
    assert sum(pcap.records for pcap in result.inputs) == 278
    assert sum(pcap.bytes for pcap in result.inputs) == 27130
    assert sum(row.count for case in result.scenarios for row in case.expected_wire_counts) == 11
    assert all(case.pcap in result.inputs for case in result.scenarios)
    assert all(pcap.sha256 and pcap.repository_reference.startswith("evidence/") for pcap in result.inputs)
    assert result.source_reference is result.source_sha256 is None
    assert result.runtime_verified is False and result.acceptance_status == "NOT VERIFIED"
    assert all(case.acceptance_status == "NOT VERIFIED" for case in result.scenarios)
    assert all(pcap.integrity_status == "NOT VERIFIED" for pcap in result.inputs)


def test_jndi_family_selector_is_distinct_from_exact_uri_wire_sid(web_spec):
    result = catalogue_from_spec(web_spec)
    case = next(value for value in result.scenarios if value.case_id == "jndi_uri")
    selected = {row.key: row.count for row in case.expected_selected_counts}
    wire = {row.sid: row for row in case.expected_wire_counts}
    assert selected["9100013"] == 1
    assert wire[9100013].count == 0
    assert wire[9100014].count == 1 and wire[9100014].rev == 1
    assert wire[9100014].family == "jndi"


@pytest.mark.parametrize("mutation", ["duplicate", "missing_hash", "missing_reference", "external_reference",
                                     "wrong_origin", "wrong_case_origin", "observed_values", "bool_count"])
def test_invalid_or_ambiguous_source_contract_is_rejected(web_spec, mutation):
    value = copy.deepcopy(web_spec)
    if mutation == "duplicate":
        value["detection_expectations"][1]["case_id"] = value["detection_expectations"][0]["case_id"]
    elif mutation == "missing_hash":
        del value["inputs"]["normal"]["sha256"]
    elif mutation == "missing_reference":
        del value["inputs"]["normal"]["source"]
    elif mutation == "external_reference":
        value["inputs"]["normal"]["source"] = "https://example.invalid/input.pcap"
    elif mutation == "wrong_origin":
        value["cases"][2]["provenance"] = "HISTORICAL_ACTUAL_LAB_CAPTURE"
    elif mutation == "wrong_case_origin":
        value["detection_expectations"][2]["data_provenance"] = "HISTORICAL_ACTUAL_LAB_CAPTURE"
    elif mutation == "observed_values":
        value["detection_expectations"][0]["observed_counts"] = {"9100010": 0}
    else:
        value["detection_expectations"][0]["expected_wire_counts"]["9100010"] = False
    with pytest.raises(ScenarioCatalogueError):
        catalogue_from_spec(value)


def test_family_and_wire_expectations_cannot_silently_disagree(web_spec):
    web_spec["detection_expectations"][1]["expected_family_counts"]["sql"] = 0
    with pytest.raises(ScenarioCatalogueError, match="EXPECTED_FAMILY_WIRE_COUNTS_DIFFER"):
        catalogue_from_spec(web_spec)


def test_caller_input_is_not_mutated_or_adopted_as_observed_results(web_spec):
    before = copy.deepcopy(web_spec)
    result = catalogue_from_spec(web_spec)
    assert web_spec == before
    rendered = result.model_dump_json()
    assert '"PASS"' not in rendered and "observed_counts" not in rendered
    web_spec["detection_expectations"][0]["case_id"] = "changed-after-projection"
    assert result.scenarios[0].case_id == "actual-normal"


def test_fixed_loader_reads_only_pinned_spec_and_not_pcap_or_deployed_paths(monkeypatch):
    opened = []
    original = scenarios.os.open

    def record_open(path, *args, **kwargs):
        opened.append(Path(path))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(scenarios.os, "open", record_open)
    result = load_snort_web_catalogue()
    assert opened == [Path(scenarios.__file__).absolute().parents[1] / scenarios.SPEC_REFERENCE]
    assert result.source_reference == scenarios.SPEC_REFERENCE
    assert result.source_sha256 == scenarios.SPEC_SHA256
    assert result.acceptance_status == "NOT VERIFIED"
    assert all(pcap.integrity_status == "NOT VERIFIED" for pcap in result.inputs)


def test_pinned_spec_bytes_must_match_the_separate_local_commitment(monkeypatch):
    monkeypatch.setattr(scenarios, "SPEC_SHA256", "0" * 64)
    with pytest.raises(ScenarioCatalogueError, match="PINNED_SPEC_BYTES_OR_IDENTITY_DIFFER"):
        load_snort_web_catalogue()
