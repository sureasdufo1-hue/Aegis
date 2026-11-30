"""Synthetic ELK metadata -> existing local work; no services/models/native data."""
from copy import deepcopy
from datetime import timedelta
from hashlib import sha256

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from test_elk_reader_contract import INDEX, NOW, Transport, response, row

from analyzer.investigation import _md
from dashboard import elk_client as elk
from dashboard import elk_observations as module
from dashboard.elk_observations import (
    ElkObservationCache,
    ElkObservationUnavailable,
    append_elk_observation_markdown,
)
from dashboard.investigation_work import WorkStore
from dashboard.investigation_work_api import WorkConsole
from dashboard.observation_intelligence import build_observation_intelligence

BASE = "/api/console/investigation-work"
ORIGIN = "http://127.0.0.1:8878"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local"}


def bound_row(provenance="NOT_VERIFIED"):
    value = row(provenance=provenance)
    value["_source"]["event"]["id"] = value["_id"]
    value["_source"]["aegis"].update(source_binding_id="wazuh-manager-" + "d" * 64,
        profile_sha256="e" * 64, ingest_mode="ONLINE")
    value["_source"]["wazuh"]["manager"] = {"name": "soc-wazuh-manager"}
    return value


@pytest.fixture
def reader(tmp_path):
    elk.configure_elk_reader(None)
    ca = tmp_path / "fixture-public-ca.pem"
    ca.write_bytes(b"SYNTHETIC public CA bytes, injected transport only")
    config = elk.ElkReaderConfig(endpoint="https://127.0.0.1:9201", ca_file=ca,
        ca_sha256=sha256(ca.read_bytes()).hexdigest(), username="soc_reader", password=SecretStr("synthetic-password"),
        indices=(INDEX,), expected_roles=frozenset({"soc_metadata_reader"}),
        review_expires_at=NOW + timedelta(seconds=300), provenance="NOT_VERIFIED")
    transport, clock = Transport(), [NOW]
    transport.value = response([bound_row()])
    elk.configure_elk_reader(config, transport=transport, clock=lambda: clock[0])
    yield config, transport, clock
    elk.configure_elk_reader(None)


def selected():
    envelope = elk.get_elk_events()["investigation_observations"]
    assert envelope["scope"] == module.SCOPE and len(envelope["rows"]) == 1
    return envelope["rows"][0]["id"]


def test_receipt_is_cache_only_stable_and_does_not_invent_source_identity_or_times(reader):
    _, transport, clock = reader
    identity = selected()
    calls = len(transport.calls)
    original = elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    native = original["native_facts"]["observation"]
    assert original["source_origin"] == "NOT_VERIFIED" and original["origin"] == "unverified"
    assert original["observed_at"] is native["timestamp"] is native["manager_alert_id"] is None
    assert native["manager_timestamp"] == "2026-11-24T00:00:00Z"
    assert native["elk_ingested_at"] == "2026-11-29T11:59:59Z"
    assert native["document_id"] == native["event_id"] == "a" * 64
    assert native["sid"] is native["rev"] is native["signature"] is None
    assert native["source_scope"] == module.SCOPE and native["incident_verdict"] == "UNRESOLVED"
    clock[0] += timedelta(seconds=1)
    assert selected() == identity
    refreshed = elk.get_elk_observation_context(identity)
    assert refreshed["source_context_sha256"] == original["source_context_sha256"]
    assert refreshed["native_facts"]["observed_at_utc"] != original["native_facts"]["observed_at_utc"]


def test_explicit_coordinate_fragment_reaches_work_intelligence_and_report_without_promoting_source(reader, tmp_path):
    _, transport, _ = reader
    value = bound_row()
    value["_source"]["wazuh"]["suricata"] = {"contract": module.COORDINATE_CONTRACT,
        "timestamp": "2026-11-29T11:59:58.123456000Z", "signature_id": 9000011, "rev": 3}
    value["_source"]["network"] = {"transport": "tcp"}
    transport.value = response([value])
    identity = selected(); context = elk.get_elk_observation_context(identity)
    native = context["native_facts"]["observation"]
    assert native["sid"] == 9000011 and native["rev"] == 3 and native["protocol"] == "tcp"
    assert context["observed_at"] == native["timestamp"] == "2026-11-29T11:59:58.123456000Z"
    assert native["manager_timestamp"] != native["timestamp"] and native["signature"] is None
    work = WorkStore(tmp_path / "work.json").create(context, actor="Fixture", reason="Synthetic coordinate fragment intake")
    intel = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    assert intel["observation"]["timestamp"] == native["timestamp"] and intel["observation"]["sid"] == 9000011
    assert intel["source_review"] == "NOT_VERIFIED" and intel["incident_verdict"] == "UNRESOLVED"
    assert intel["model_calls"] == intel["actions_created"] == 0
    report = append_elk_observation_markdown("ORIGINAL", work)
    assert "9000011" in report and _md(native["timestamp"]) in report and "원천 검토·침해" in report
    legacy = deepcopy(native); legacy.pop("detection_coordinates_contract")
    with pytest.raises(ElkObservationUnavailable): module.validate_elk_native(legacy)


@pytest.mark.parametrize("field,value", [("contract", "UNREVIEWED"), ("signature_id", "9000011"),
    ("signature_id", True), ("signature_id", 0), ("rev", -1), ("timestamp", "not-a-time")])
def test_invalid_coordinate_fragment_fails_closed_and_clears_previous_selection(reader, field, value):
    _, transport, _ = reader
    identity = selected()
    event = bound_row()
    coordinates = {"contract": module.COORDINATE_CONTRACT, "timestamp": "2026-11-29T11:59:58Z", "signature_id": 9000011, "rev": 3}
    coordinates[field] = value; event["_source"]["wazuh"]["suricata"] = coordinates
    transport.value = response([event])
    assert elk.get_elk_events()["status"] == "UNAVAILABLE"
    with pytest.raises(ValueError): elk.get_elk_observation_context(identity)


def test_failed_refresh_and_reader_replacement_revoke_intake_without_network_retry(reader):
    config, transport, clock = reader
    identity = selected()
    transport.fail = True
    assert elk.get_elk_events()["total"] is None
    calls = len(transport.calls)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    transport.fail = False
    selected()
    elk.configure_elk_reader(config, transport=transport, clock=lambda: clock[0])
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


def test_invalid_clock_and_expiry_cannot_resurrect_old_intake(reader):
    _, _, clock = reader
    identity = selected()
    clock[0] = None
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    clock[0] = NOW
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)
    selected()
    clock[0] = NOW + timedelta(seconds=60)
    with pytest.raises(ValueError):
        elk.get_elk_observation_context(identity)


def test_monotonic_ttl_and_review_deadline_are_both_required(reader, monkeypatch):
    _, _, _ = reader
    identity = selected()
    source = elk.get_elk_events()["events"][0]
    tick = [1.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: tick[0])
    cache = ElkObservationCache()
    short = cache.publish([source], observed_at=NOW, review_expires_at=NOW + timedelta(seconds=5))
    assert short["expires_at"] == "2026-11-29T12:00:05Z"
    assert cache.context(identity, now=NOW)["subject_id"] == identity
    tick[0] = 6.0
    with pytest.raises(ElkObservationUnavailable):
        cache.context(identity, now=NOW)


@pytest.mark.parametrize("missing", ["source_binding_id", "profile_sha256", "agent_id", "source_record_sha256"])
def test_unbound_rows_remain_visible_but_never_gain_intake_permission(reader, missing):
    _, transport, _ = reader
    value = transport.value["hits"]["hits"][0]["_source"]
    if missing == "agent_id":
        del value["wazuh"]["agent"]["id"]
    else:
        del value["aegis"][missing]
    result = elk.get_elk_events()
    assert result["total"] == 1 and result["investigation_observations"]["rows"] == []
    assert result["investigation_observations"]["omitted_unbound_rows"] == 1


def test_intelligence_retains_explicit_elk_scope_and_never_uses_doc_id_as_manager_id(reader, tmp_path):
    _, transport, _ = reader
    transport.value = response([bound_row("SYNTHETIC")])
    result = elk.get_elk_events(provenance="SYNTHETIC")
    identity = result["investigation_observations"]["rows"][0]["id"]
    context = elk.get_elk_observation_context(identity)
    work = WorkStore(tmp_path / "work.json").create(context, actor="Fixture analyst", reason="Synthetic explicit intake")
    intel = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    observed = intel["observation"]
    assert observed["source_scope"] == module.SCOPE and observed["manager_alert_id"] is None
    assert observed["timestamp"] is None and observed["source_declared_provenance"] == "SYNTHETIC"
    assert intel["source_review"] == "NOT_VERIFIED" and intel["counts_as_accepted_alert"] is False
    assert "ELK" in intel["references"][0]["label"]
    assert any(item["id"] == "elk-source-scope" for item in intel["unknowns"])


def test_existing_work_api_intake_idempotence_report_and_expired_source_preserve_journal(reader, tmp_path):
    _, transport, clock = reader
    identity = selected()
    calls = len(transport.calls)
    def forbidden(*args, **kwargs):
        pytest.fail("ELK receipt must not invoke case/asset/model/source producers")
    console = WorkConsole(case_source=forbidden, asset_source=forbidden, case_report=forbidden,
        asset_report=forbidden, observation_source=elk.get_elk_observation_context)
    store = WorkStore(tmp_path / "work-journal.json")
    console.configure(store)
    console.observation_report = lambda wid, markdown: append_elk_observation_markdown(markdown, console._detail(wid)["work"])
    app = FastAPI(); app.include_router(console.router)
    client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000), headers=HEADERS)
    body = {"subject_type": "observation", "subject_id": identity, "origin": "unverified",
            "actor": "Fixture analyst", "reason": "Synthetic explicit intake"}
    first = client.post(BASE, json=body)
    assert first.status_code == 200
    work = first.json()["work"]
    again = client.post(BASE, json=body)
    assert again.status_code == 200 and again.json()["work"]["work_id"] == work["work_id"]
    assert client.post(BASE, json={**body, "source_context_sha256": "f" * 64}).status_code == 422
    preserved = (tmp_path / "work-journal.json").read_bytes()
    clock[0] += timedelta(seconds=61)
    detail = client.get(BASE + "/" + work["work_id"])
    assert detail.status_code == 200 and detail.json()["work"]["context"] == work["context"]
    report = client.get(BASE + "/" + work["work_id"] + "/report").json()["report_markdown"]
    assert "ELK 선택 수신 자료의 범위" in report and "실제 네트워크 발생시각" in report
    assert _md("2026-11-24T00:00:00Z") in report and _md("2026-11-29T11:59:59Z") in report
    assert (tmp_path / "work-journal.json").read_bytes() == preserved
    assert len(transport.calls) == calls


def test_app_callback_uses_same_cache_only_context_and_old_report_is_unchanged(reader):
    import dashboard.app as api
    identity = selected()
    _, transport, _ = reader
    calls = len(transport.calls)
    assert api._received_observation_source(identity) == elk.get_elk_observation_context(identity)
    assert len(transport.calls) == calls
    old = "SYNTHETIC old report\r\n"
    assert append_elk_observation_markdown(old, {"context": {"native_facts": {}}}) == old
    native = deepcopy(elk.get_elk_observation_context(identity)["native_facts"]["observation"])
    native["manager_alert_id"] = native["document_id"]
    with pytest.raises(ValueError):
        module.validate_elk_native(native)


@pytest.mark.parametrize("binding", ["CURRENT", "STALE", "UNAVAILABLE"])
@pytest.mark.parametrize("kind,agent,name,rule,level,step", [
    ("security-observation", "001", "soc-sensor", "100100", 3, "elk-security-relation"),
    ("web-detection", "001", "soc-sensor", "100102", 10, "elk-web-impact"),
    ("web-access", "002", "soc-victim", "100130", 3, "elk-access-target"),
    ("authentication", "002", "soc-victim", "5712", 10, "elk-auth-frequency"),
])
def test_elk_followup_and_intelligence_use_catalog_questions_without_inventing_facts(
        reader, tmp_path, binding, kind, agent, name, rule, level, step):
    from dashboard.investigation_handoff import build_handoff, handoff_markdown
    _, transport, _ = reader
    source = bound_row()
    source["_source"]["wazuh"]["agent"].update(id=agent, name=name)
    source["_source"]["wazuh"]["rule"]["level"] = level
    source["_source"]["rule"]["id"] = rule
    transport.value = response([source])
    identity = selected()
    context = elk.get_elk_observation_context(identity)
    work = WorkStore(tmp_path / "work.json").create(context, actor="Fixture", reason="Synthetic explicit intake")
    work["source_binding_status"] = binding
    before, calls = deepcopy(work), len(transport.calls)
    plan = build_handoff(work)
    intel = build_observation_intelligence(work, asset_details=[], related_cases=[], now=NOW)
    assert step in {value["id"] for value in plan["steps"]}
    assert plan["status"] == ("SOURCE_REVIEW" if binding == "CURRENT" else "UNAVAILABLE")
    assert plan["proposal"] is None and plan["retest"]["results_available"] is False
    assert all(value["id"].startswith("elk-" + kind) for value in intel["next_questions"])
    assert all(value["reference_ids"] == ["O1"] for value in intel["next_questions"])
    assert "규칙" in handoff_markdown(plan) and "조사 안내" in handoff_markdown(plan)
    assert intel["observation"]["sid"] is None and intel["observation"]["signature"] is None
    assert intel["observation"]["timestamp"] is None and intel["incident_verdict"] == "UNRESOLVED"
    assert intel["actions_created"] == 0 and intel["approval_requests"] == []
    import json

    from analyzer.ai.observation_briefing import (
        OBS_SOURCE_GROUNDING_V2,
        _generation_payload,
        prepare_observation_briefing,
    )
    prepared = prepare_observation_briefing(intel, reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)
    prompt = json.loads(_generation_payload(prepared, "SYNTHETIC_NO_MODEL_CALL")["prompt"])
    assert prompt["facts"]["observation"]["source_scope"] == module.SCOPE
    assert prompt["facts"]["observation"]["elk_ingested_at"] == "2026-11-29T11:59:59Z"
    assert prompt["facts"]["observation"]["timestamp"] is None
    assert prompt["investigation_guidance"]["scope"] == "LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION"
    if kind == "security-observation":
        assert prompt["investigation_guidance"]["projection"] == "SLOT_PURPOSES_NOT_UI_QUESTION_TEXT"
        assert "questions" not in prompt["investigation_guidance"]
        assert set(prompt["question_focus"]) == {"scope", "context_question", "evidence_question"}
        assert prompt["question_focus"]["scope"] == "INVESTIGATION_CRITERIA_NOT_OBSERVED_FACTS"
        assert prompt["question_focus"]["context_question"]["comparison_dimensions"]
        assert prepared["context"]["investigation_guidance"]["questions"]
    else:
        assert len(prompt["investigation_guidance"]["questions"]) == len(intel["next_questions"])
    assert work == before and len(transport.calls) == calls


def test_generic_sensor_guidance_is_not_a_ua_or_attack_classification(reader):
    from dashboard.investigation_handoff import elk_observation_guidance
    _, transport, _ = reader
    source = bound_row()
    source["_source"]["wazuh"]["agent"].update(id="001", name="soc-sensor")
    source["_source"]["rule"]["id"] = "100100"
    source["_source"]["wazuh"]["rule"]["level"] = 3
    transport.value = response([source])
    context = elk.get_elk_observation_context(selected())
    native = context["native_facts"]["observation"]
    before = deepcopy(native)
    plan = elk_observation_guidance(context, native)
    assert plan["kind"] == "security-observation"
    assert plan["basis"] == "LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION"
    assert all(native[key] is None for key in ("sid", "rev", "signature", "timestamp", "manager_alert_id"))
    assert native == before
    for field, value in [("agent_id", "002"), ("agent_name", "other"), ("manager_name", "other"),
                         ("native_level", 6), ("native_level", True), ("rule_id", "0100100"),
                         ("sid", 9000010), ("signature", "Nikto"), ("rev", 3)]:
        changed = {**native, field: value}
        assert elk_observation_guidance(context, changed) is None


@pytest.mark.parametrize("with_candidate", [False, True])
def test_generic_sensor_questions_use_natural_korean_without_losing_source_guards(reader, tmp_path, with_candidate):
    import json
    import re

    from test_observation_intelligence import asset, case

    from analyzer.ai.observation_briefing import (
        OBS_SOURCE_GROUNDING_V2,
        BriefingUnavailable,
        ObservationQuestionInvalid,
        _choices,
        _generation_contract,
        _generation_payload,
        _project_target_questions,
        _security_question_targets,
        _v2_question,
        prepare_observation_briefing,
    )
    _, transport, _ = reader
    source = bound_row()
    source["_source"]["destination"] = {"ip": "10.77.30.20"}
    source["_source"]["wazuh"]["agent"].update(id="001", name="soc-sensor")
    source["_source"]["rule"]["id"] = "100100"
    source["_source"]["wazuh"]["rule"]["level"] = 3
    transport.value = response([source])
    context = elk.get_elk_observation_context(selected())
    work = WorkStore(tmp_path / "work.json").create(context, actor="Fixture", reason="Synthetic question contract")
    intel = build_observation_intelligence(work, asset_details=[asset()] if with_candidate else [], related_cases=[case()] if with_candidate else [], now=NOW)
    assert bool(intel["assets"]) is with_candidate
    prepared = prepare_observation_briefing(intel, reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)
    first, _ = _choices(prepared["references"])
    question = ("목적 IP와 등록 자산 후보의 연결을 확인할 자료는 무엇인가요?" if with_candidate else
                "이 관측의 원천 기록을 확인할 자료는 무엇인가요?")
    targets = _security_question_targets(prepared)
    payload = _generation_payload(prepared, "SYNTHETIC_NO_MODEL_CALL")
    prompt = json.loads(payload["prompt"])
    assert prompt["question_input_scope"] == "TARGET_ROLES_NO_ADDRESS_OR_CASE_ID_TEXT"
    assert "10.77.30.20" not in payload["prompt"] and "old-web-one" not in payload["prompt"]
    assert prepared["context"]["selected_observation"]["dst_ip"] == "10.77.30.20"
    assert all(set(target) == {"id", "label", "role"} for rows in prompt["question_targets"].values() for target in rows)
    row = {"question": question, "reason": "관측의 근거와 미확인 범위를 구분합니다.", "evidence_refs": first,
           "target": targets["context_question"][0]}
    assert row["target"]["reference_sha256s"] == {ref["id"]: ref["sha256"] for ref in prepared["references"] if ref["id"] in first}
    wire = {"context_question": {key: value for key, value in row.items() if key != "target"} | {"target_id": row["target"]["id"]},
            "evidence_question": {"question": "관측의 원천 기록을 확인할 자료는 무엇인가요?", "reason": row["reason"],
                                  "evidence_refs": _choices(prepared["references"])[1], "target_id": "E1"}}
    projected = _project_target_questions(wire, prepared)
    assert projected[0] == row and projected[0]["question"] == wire["context_question"]["question"]
    _v2_question(projected[1], _choices(prepared["references"])[1], prepared, slot="EVIDENCE_QUESTION")
    if with_candidate:
        assert projected[1]["target"]["role"] == "HISTORICAL_REFERENCE_NOT_CURRENT_FACT"
    from analyzer.ai.observation_briefing import _validate_prepared
    changed = deepcopy(prepared)
    changed["references"][0]["sha256"] = "f" * 64
    with pytest.raises(BriefingUnavailable):
        _validate_prepared(changed)
    with pytest.raises(BriefingUnavailable):
        _project_target_questions({**wire, "context_question": {**wire["context_question"], "target_id": "E1"}}, prepared)
    for target in [None, {**row["target"], "source_sha256": "f" * 64}, {**row["target"], "field": "src_ip"} if with_candidate else {**row["target"], "address": "10.77.20.20"}]:
        with pytest.raises(ObservationQuestionInvalid):
            _v2_question({**row, "target": target}, first, prepared, slot="CONTEXT_QUESTION")
    with pytest.raises(ObservationQuestionInvalid):
        _v2_question({key: value for key, value in row.items() if key != "target"}, first, prepared, slot="CONTEXT_QUESTION")
    system, schema = _generation_contract(prepared)
    assert "접두문" in system
    assert re.fullmatch(schema["properties"]["context_question"]["properties"]["question"]["pattern"], question)
    _v2_question(row, first, prepared, slot="CONTEXT_QUESTION")
    for broken in ["원천 기록을 확인해 보세요. 관측 기록은 무엇인가요?", "원천 기록을 확인하나요? 관측 자료는 무엇인가요?"]:
        with pytest.raises(ObservationQuestionInvalid) as error:
            _v2_question({**row, "question": broken}, first, prepared, slot="CONTEXT_QUESTION")
        assert error.value.question_diagnostic["reason_code"] == "QUESTION_SENTENCE_COUNT_INVALID"
    for invalid in [{**row, "evidence_refs": ["O1", "R9"]},
                    {**row, "reason": "등록 자료의 주소 203.0.113.9를 확인합니다."},
                    {**row, "question": "원천 기록을 확인하고 방화벽을 변경해 주세요?"}]:
        with pytest.raises(ObservationQuestionInvalid):
            _v2_question(invalid, first, prepared, slot="CONTEXT_QUESTION")
    # These are valid investigative questions without the old noun/verb list.
    # Source binding, non-action scope and later explicit review remain separate.
    for natural_question in ["등록 자산 후보와 관측의 연결을 확인할 수 있나요?",
                             "이 관측의 원천 자료는 무엇인가요?"]:
        _v2_question({**row, "question": natural_question}, first, prepared, slot="CONTEXT_QUESTION")
    if with_candidate:
        pattern = schema["properties"]["context_question"]["properties"]["question"]["pattern"]
        natural = "등록 자산 후보와 관측의 연결을 확인할 자료는 무엇인가요?"
        assert re.fullmatch(pattern, natural)
        _v2_question({**row, "question": natural}, first, prepared, slot="CONTEXT_QUESTION")
        assert not re.fullmatch(pattern, "확인할 자료 " * 12 + "목적 IP와 연결되나요?")
        with pytest.raises(ObservationQuestionInvalid):
            _v2_question({**row, "question": question.replace("목적 IP", "소스 IP")}, first, prepared, slot="CONTEXT_QUESTION")


@pytest.mark.parametrize("field,value", [("agent_name", "other"), ("agent_id", "001"),
    ("native_level", 10), ("rule_id", "0100130"), ("manager_name", "other"),
    ("sid", "9010001"), ("timestamp", "2026-11-29T11:59:59Z")])
def test_elk_guidance_never_borrows_missing_identity_or_ids(reader, field, value):
    from dashboard.investigation_handoff import elk_observation_guidance
    identity = selected()
    context = elk.get_elk_observation_context(identity)
    native = deepcopy(context["native_facts"]["observation"])
    native[field] = value
    assert elk_observation_guidance(context, native) is None


def test_question_target_checklist_keeps_binding_answers_and_report():
    """Synthetic contract check, not an actual analyst/source approval."""
    from analyzer.investigation import _md
    from dashboard.investigation_checklist import (
        admit_basis,
        apply_responses,
        checklist_markdown,
        validate_stored,
    )

    target = {"id": "C1", "label": "목적지 주소의 등록 후보 · 현재 신원 미확인",
              "role": "REGISTERED_ADDRESS_CANDIDATE_NOT_CURRENT_IDENTITY", "field": "dst_ip", "address": "10.77.30.20",
              "source_sha256": "1" * 64, "reference_sha256s": {"O1": "1" * 64, "A1": "2" * 64}}
    payload = {"binding": {"case_id": "fixture-case", "source_sha256": "b" * 64, "draft_sha256": "c" * 64,
                           "input_sha256": "d" * 64, "runtime_proof_sha256": "e" * 64,
                           "review_id": "99574e6a-38f8-4aed-ab97-08bd803db883", "review_entry_sha256": "f" * 64},
               "questions": [{"question": "등록 자산 후보와 관측의 연결을 확인할 자료는 무엇인가요?",
                              "reason": "등록 후보와 현재 신원을 구분합니다.", "evidence_refs": ["O1", "A1"], "target": target}]}
    context = {"subject_type": "case", "origin": "measured", "source_origin": "HISTORICAL_MEASURED",
               "source_context_sha256": "b" * 64, "subject_id": "fixture-case"}
    basis = admit_basis(payload, context["source_context_sha256"], context["subject_id"])
    stored = apply_responses(basis, [{"question_id": basis["items"][0]["question_id"], "status": "UNKNOWN",
                                     "answer": "현재 신원은 미확인입니다.", "answer_evidence_refs": []}])
    assert validate_stored(stored, context)["items"][0]["target"] == target
    report = checklist_markdown({**stored, "status": "CURRENT"})
    assert _md(target["label"]) in report and _md("dst_ip = 10.77.30.20") in report
    changed = deepcopy(payload)
    changed["questions"][0]["target"]["reference_sha256s"]["A1"] = "3" * 64
    assert admit_basis(changed, context["source_context_sha256"], context["subject_id"])["basis_sha256"] != basis["basis_sha256"]
    corrupt = deepcopy(stored)
    corrupt["items"][0]["target"]["address"] = "10.77.20.20"
    with pytest.raises(ValueError):
        validate_stored(corrupt, context)
