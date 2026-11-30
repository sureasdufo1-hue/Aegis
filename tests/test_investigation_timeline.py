"""Synthetic registered-work comparisons; no runtime, model or source authority proof."""
import hashlib
import json
from copy import deepcopy

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from dashboard.case_ai_review import _digest, _encode
from dashboard.investigation_checklist import admit_basis
from dashboard.investigation_timeline import (
    ASSESSMENT_SCOPE,
    SCOPE,
    append_timeline_markdown,
    project_work,
    timeline_view,
)
from dashboard.investigation_work import WorkConflict, WorkStore, WorkUnavailable
from dashboard.investigation_work_api import WorkConsole

ORIGIN = "http://127.0.0.1:8878"
BASE = "/api/console/investigation-work"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}


def context(identity="fixture-anchor", *, origin="measured", observed="2026-11-29T01:00:00Z"):
    return {"subject_type": "case" if origin == "measured" else "asset", "subject_id": identity,
            "origin": origin, "source_origin": {"measured": "HISTORICAL_MEASURED",
                "unverified": "NOT_VERIFIED", "synthetic": "SYNTHETIC"}[origin],
            "title": "SYNTHETIC registered fixture " + identity,
            "source_context_sha256": hashlib.sha256(identity.encode()).hexdigest(),
            "evidence_refs": [identity], "native_facts": {"incident_verdict": "BENIGN",
                "classification_verdict": None, "observed_rules": ["Suricata:9000005:1"]},
            "signals": [], "observed_at": observed}


def auth_context(identity="a"):
    value = context(origin="unverified", observed=None)
    value.update(subject_type="observation", subject_id="obs-" + identity * 64,
                 evidence_refs=["obs-" + identity * 64])
    value["native_facts"] = {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
        "incident_verdict": "UNRESOLVED", "observed_at_utc": "2026-11-29T01:04:00Z",
        "observation": {"timestamp": None, "manager_timestamp": "2026-11-29T01:03:54.684+0000",
            "source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "rule_id": "5760", "native_level": 5,
            "agent_id": "002", "agent_name": "soc-victim", "agent_ip": "10.77.30.20",
            "src_ip": "10.77.20.20", "dst_ip": None, "src_port": 37070,
            "auth_outcome": "FAILURE", "user_ref": "user-sha256:" + "c" * 64,
            "decoder": "sshd", "signature": None}}
    return value


def create(store, value, **fields):
    return store.create(value, actor="SYNTHETIC analyst", reason="Explicit synthetic work registration", **fields)


def selection(*rows):
    return [{"work_id": row["work_id"], "expected_revision": row["revision"], "note": None} for row in rows]


def assessment(*rows, verdict="UNRESOLVED", reason="Bounded synthetic comparison; missing facts remain unknown"):
    return {"verdict": verdict, "reason": reason, "evidence_work_ids": [row["work_id"] for row in rows]}


def save(store, anchor, others=(), opinion=None, **changes):
    return store.save_timeline(anchor["work_id"], expected_revision=anchor["revision"],
        actor="SYNTHETIC analyst", reason="Explicitly compare these retained registered rows",
        selected=selection(*others) if "selected" not in changes else changes.pop("selected"),
        analyst_assessment=opinion or assessment(anchor), **changes)


def test_legacy_nineteen_rows_keep_exact_hashes_and_no_optional_defaults(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor = create(store, auth_context())
    others = [create(store, context("fixture-" + str(index), origin="synthetic" if index % 2 else "unverified"))
              for index in range(18)]
    before = deepcopy(json.loads(store.path.read_bytes())["records"])
    old_bytes = [_encode(row) for row in before]
    changed = save(store, anchor, others[:2], assessment(anchor, others[0], verdict="BENIGN"))
    rows = json.loads(store.path.read_bytes())["records"]
    assert rows[:19] == before and [_encode(row) for row in rows[:19]] == old_bytes
    assert all("investigation_timeline" not in row for row in rows[:19])
    assert changed["revision"] == 2 and changed["sequence"] == 20
    assert changed["previous_entry_sha256"] == others[-1]["entry_sha256"]
    assert changed["previous_revision_sha256"] == anchor["entry_sha256"]
    assert changed["context"] == anchor["context"]
    assert changed["verdict_changed"] is changed["case_verdict_changed"] is changed["knowledge_promoted"] is False
    assert changed["actions_created"] == 0 and changed["approval_requests"] == []
    assert WorkStore(store.path).get(anchor["work_id"])["latest"] == changed


def test_selection_is_explicit_sorted_by_aware_time_and_keeps_provenance_roles(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor = create(store, auth_context())
    late = create(store, context("fixture-late", origin="synthetic", observed="2026-11-29T01:00:00Z"))
    early = create(store, context("fixture-early", observed="2026-11-29T02:00:00+02:00"))
    unknown = create(store, context("fixture-no-time", origin="unverified", observed=None))
    changed = save(store, anchor, (unknown, late, early), assessment(anchor, early))
    timeline = changed["investigation_timeline"]
    assert [row["work_id"] for row in timeline["selected"]] == [early["work_id"], late["work_id"], unknown["work_id"]]
    assert [row["source_origin"] for row in timeline["selected"]] == ["HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED"]
    projected = project_work(changed)
    assert projected["observed_at"] == "2026-11-29T01:03:54.684+0000"
    assert projected["observed_at_role"] == "MANAGER_RECORD_TIME" and projected["source_timestamp"] is None
    assert projected["metadata"]["agent_ip"] == "10.77.30.20" and "dst_ip" not in projected["metadata"]
    assert "signature" not in projected["metadata"] and projected["metadata"]["decoder"] == "sshd"
    assert projected["metadata"]["user_ref"].startswith("user-sha256:")
    assert timeline["analyst_assessment"]["scope"] == ASSESSMENT_SCOPE
    assert timeline["analyst_assessment"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert timeline["selection_sha256"] == _digest({key: value for key, value in timeline.items() if key != "selection_sha256"})


def test_observation_context_manager_fallback_is_never_promoted_to_source_time(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    value = auth_context()
    value["observed_at"] = value["native_facts"]["observation"]["manager_timestamp"]
    value["native_facts"]["observation"].update(synthetic_marker_present=True, unknown_marker_present=None)
    row = create(store, value)
    item = project_work(row)
    assert item["source_timestamp"] is None
    assert item["observed_at"] == value["observed_at"]
    assert item["observed_at_role"] == "MANAGER_RECORD_TIME"
    assert item["source_origin"] == "NOT_VERIFIED" and item["metadata"]["synthetic_marker_present"] is True
    assert item["metadata"]["unknown_marker_present"] is None


@pytest.mark.parametrize("kind", ["self", "duplicate", "stale-selection", "stale-anchor", "too-many",
                                  "unknown-evidence", "empty-evidence", "no-reason", "extra-facts"])
def test_invalid_selection_or_opinion_never_writes(tmp_path, kind):
    store = WorkStore(tmp_path / "work.json")
    anchor, other = create(store, context()), create(store, context("fixture-other"))
    selected, opinion, expected = selection(other), assessment(anchor), WorkUnavailable
    if kind == "self": selected = selection(anchor)
    elif kind == "duplicate": selected *= 2
    elif kind == "stale-selection": selected[0]["expected_revision"] += 1; expected = WorkConflict
    elif kind == "stale-anchor":
        store.update(anchor["work_id"], expected_revision=1, actor="SYNTHETIC", reason="A separate explicit edit", status="WAITING")
        expected = WorkConflict
    elif kind == "too-many": selected *= 9
    elif kind == "unknown-evidence": opinion["evidence_work_ids"] = [other["work_id"]]; selected = []
    elif kind == "empty-evidence": opinion["evidence_work_ids"] = []
    elif kind == "no-reason": opinion["reason"] = " "
    else: selected[0]["source_context"] = {"incident_verdict": "TRUE_POSITIVE"}
    before = store.path.read_bytes()
    with pytest.raises(expected):
        save(store, anchor, selected=selected, opinion=opinion)
    assert store.path.read_bytes() == before


def test_closed_needs_explicit_reopen_and_normal_update_retains_comparison(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor = create(store, context())
    closed = store.update(anchor["work_id"], expected_revision=1, actor="SYNTHETIC", reason="Bounded work closure",
                          status="CLOSED", closure_summary="Unknown facts retained; this work is closed")
    before = store.path.read_bytes()
    with pytest.raises(WorkConflict, match="CLOSED"):
        save(store, closed)
    assert store.path.read_bytes() == before
    reopened = store.update(anchor["work_id"], expected_revision=2, actor="SYNTHETIC", reason="Explicit reopen", status="IN_PROGRESS")
    compared = save(store, reopened)
    edited = store.update(anchor["work_id"], expected_revision=4, actor="SYNTHETIC", reason="Other local note", next_action="Wait for evidence")
    assert edited["investigation_timeline"] == compared["investigation_timeline"]
    assert store.get(anchor["work_id"])["history"][1]["closure_summary"] == closed["closure_summary"]


def test_changed_or_unavailable_related_work_preserves_frozen_comparison(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor, other = create(store, context()), create(store, context("fixture-other"))
    compared = save(store, anchor, (other,), assessment(anchor, other))
    frozen = deepcopy(compared["investigation_timeline"])
    changed = store.update(other["work_id"], expected_revision=1, actor="SYNTHETIC", reason="Other work changed", status="WAITING")
    view = timeline_view(compared, [compared, changed], {anchor["work_id"]: "CURRENT", other["work_id"]: "UNAVAILABLE"})
    assert view["timeline"]["status"] == "RETAINED_WITH_CHANGES" and view["timeline"]["writable"]
    item = view["timeline"]["selected"][0]
    assert item["work_revision"] == 1 and item["current_work_revision"] == 2
    assert item["selection_revision_status"] == "REVISION_CHANGED" and item["source_binding_status"] == "UNAVAILABLE"
    assert compared["investigation_timeline"] == frozen
    missing = timeline_view(compared, [compared], {anchor["work_id"]: "UNAVAILABLE"})
    assert missing["timeline"]["selected"][0]["selection_revision_status"] == "UNAVAILABLE"
    assert missing["timeline"]["analyst_assessment"] == frozen["analyst_assessment"]


def test_journal_rejects_rehashed_frozen_source_substitution(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor, other = create(store, context()), create(store, context("fixture-other"))
    save(store, anchor, (other,))
    document = json.loads(store.path.read_bytes())
    row = document["records"][-1]
    saved = row["investigation_timeline"]
    saved["selected"][0]["source_context_sha256"] = "f" * 64
    saved["selection_sha256"] = _digest({key: value for key, value in saved.items() if key != "selection_sha256"})
    row["entry_sha256"] = _digest({key: value for key, value in row.items() if key != "entry_sha256"})
    store.path.write_bytes(_encode(document) + b"\n")
    with pytest.raises(WorkUnavailable):
        store.list()


def test_checklist_and_timeline_preserve_each_other_across_existing_revision_paths(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor, other = create(store, context()), create(store, context("fixture-other"))
    binding = {key: "a" * 64 for key in ("source_sha256", "draft_sha256", "input_sha256",
                                        "runtime_proof_sha256", "review_entry_sha256")}
    binding.update(case_id=anchor["context"]["subject_id"], review_id=anchor["work_id"])
    basis = admit_basis({"binding": binding, "questions": [{"question": "Which source supports this fact?",
        "reason": "Synthetic accepted-question fixture only", "evidence_refs": ["E1"]}]},
        anchor["context"]["source_context_sha256"], anchor["context"]["subject_id"])
    with_questions = store.save_checklist(anchor["work_id"], expected_revision=1, actor="SYNTHETIC",
                                         reason="Explicit checklist fixture", checklist=basis)
    compared = save(store, with_questions, (other,))
    assert compared["investigation_checklist"] == with_questions["investigation_checklist"]
    after_questions = store.save_checklist(anchor["work_id"], expected_revision=3, actor="SYNTHETIC",
                                          reason="Explicit unchanged checklist fixture", checklist=basis)
    assert after_questions["investigation_timeline"] == compared["investigation_timeline"]
    after_note = store.update(anchor["work_id"], expected_revision=4, actor="SYNTHETIC",
                              reason="Independent work note", next_action="Retain both optional records")
    assert after_note["investigation_timeline"] == compared["investigation_timeline"]
    assert after_note["investigation_checklist"] == basis


def test_report_preserves_exact_prefix_and_escapes_multiline_notes(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    anchor, other = create(store, context()), create(store, context("fixture-other"))
    payload = selection(other)
    payload[0]["note"] = "line1 | <tag>\nline2"
    compared = save(store, anchor, selected=payload, opinion=assessment(anchor, reason="Line1 | <tag>\nLine2"))
    before = "ORIGINAL\r\n\n  preserved suffix  \n"
    empty = timeline_view(anchor, [anchor, other], {})
    assert append_timeline_markdown(before, empty) == before
    view = timeline_view(compared, [compared, other], {})
    rendered = append_timeline_markdown(before, view)
    assert rendered.encode().startswith(before.encode())
    assert "<tag>" not in rendered and "&lt;tag&gt;" in rendered
    assert "line2" in rendered and "LOCAL_SELF_REPORTED" in rendered
    assert "UNRESOLVED" in rendered and "원천 판정" in rendered


@pytest.fixture
def api_system(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    first, other = create(store, auth_context()), create(store, auth_context("b"))
    state = {"offline": False, "calls": []}
    def source(identity):
        state["calls"].append(identity)
        if state["offline"]:
            raise HTTPException(503, "Synthetic source unavailable")
        for row in store.list():
            if row["context"]["subject_id"] == identity:
                return deepcopy(row["context"])
        raise HTTPException(404)
    console = WorkConsole(case_source=lambda _: None, asset_source=lambda *_: None,
                          case_report=lambda _: "ORIGINAL", asset_report=lambda *_: "ORIGINAL",
                          observation_source=source)
    console.configure(store)
    from dashboard.service_boundary import SafeWriteBoundary
    app = FastAPI()
    app.add_middleware(SafeWriteBoundary)
    app.include_router(console.router)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        yield client, store, first, other, state


def request_body(anchor, other):
    return {"expected_revision": anchor["revision"], "actor": "SYNTHETIC analyst", "reason": "Compare selected work",
            "selected": selection(other), "analyst_assessment": assessment(anchor, other, verdict="BENIGN")}


def test_api_get_is_read_only_registered_candidates_and_explicit_save_returns_detail(api_system):
    client, store, anchor, other, state = api_system
    url = f"{BASE}/{anchor['work_id']}/timeline"
    before = store.path.read_bytes()
    response = client.get(url)
    assert response.status_code == 200
    view = response.json()
    assert view["scope"] == SCOPE and view["timeline"]["status"] == "NOT_RECORDED"
    assert view["anchor"]["work_id"] == anchor["work_id"] and len(view["candidates"]) == 1
    assert view["candidates"][0]["source_binding_status"] == "NOT_RECHECKED"
    assert state["calls"] == [anchor["context"]["subject_id"]]
    assert store.path.read_bytes() == before
    saved = client.post(url, json=request_body(anchor, other))
    assert saved.status_code == 200 and saved.json()["work"]["revision"] == 2
    assert "history" in saved.json() and saved.json()["authority"]["case_verdict_changed"] is False
    assert saved.json()["work"]["context"] == anchor["context"]
    state["offline"] = True
    retained = client.get(url).json()
    assert retained["timeline"]["status"] == "RETAINED_WITH_CHANGES"
    assert retained["timeline"]["analyst_assessment"]["verdict"] == "BENIGN"
    assert retained["anchor"]["source_verdict"] == "UNRESOLVED"
    assert retained["timeline"]["selected"][0]["source_binding_status"] == "UNAVAILABLE"
    comparison = retained["field_comparisons"][0]
    assert comparison["selected_work_id"] == other["work_id"] and comparison["same_incident"] == "NOT_ESTABLISHED"
    fields = {row["field"]: row for row in comparison["fields"]}
    assert fields["src_ip"]["relation"] == "SAME_VALUE"
    assert fields["source_timestamp"]["relation"] == "MISSING_BOTH"
    assert fields["manager_timestamp"]["delta_seconds"] == 0
    body = request_body(saved.json()["work"], other)
    body["analyst_assessment"]["reason"] = "Retained comparison only while source unavailable"
    assert client.post(url, json=body).status_code == 200


@pytest.mark.parametrize("change,status", [("stale", 409), ("source", 422), ("comparison", 422), ("approval", 422), ("origin", 403), ("query", 400)])
def test_api_rejects_facts_authority_conflicts_and_cross_origin_without_writing(api_system, change, status):
    client, store, anchor, other, _ = api_system
    url = f"{BASE}/{anchor['work_id']}/timeline"
    body, headers = request_body(anchor, other), {}
    if change == "stale": body["selected"][0]["expected_revision"] = 9
    elif change == "source": body["selected"][0]["source_context"] = {"verdict": "TRUE_POSITIVE"}
    elif change == "comparison": body["field_comparisons"] = [{"same_incident": "CONFIRMED"}]
    elif change == "approval": body["analyst_assessment"]["approved"] = True
    elif change == "origin": headers["Origin"] = "http://example.invalid"
    else: url += "?path=forbidden"
    before = store.path.read_bytes()
    response = client.post(url, json=body, headers=headers)
    assert response.status_code == status and store.path.read_bytes() == before


def test_api_optional_report_preserves_legacy_report_exactly(api_system, monkeypatch):
    client, store, anchor, other, _ = api_system
    url = f"{BASE}/{anchor['work_id']}"
    before = client.get(url + "/report").json()["report_markdown"]
    client.get(url + "/timeline")
    assert client.get(url + "/report").json()["report_markdown"] == before
    saved = client.post(url + "/timeline", json=request_body(anchor, other)).json()["work"]
    stored_after_save = store.get(anchor["work_id"])["latest"]
    assert all(saved[key] == value for key, value in stored_after_save.items())
    import dashboard.investigation_work_api as api
    with monkeypatch.context() as patch:
        patch.setattr(api, "append_timeline_markdown", lambda markdown, _: markdown)
        base = client.get(url + "/report").json()["report_markdown"]
    report = client.get(url + "/report").json()
    assert report["report_markdown"].encode().startswith(base.encode())
    assert report["report_sha256"] == hashlib.sha256(report["report_markdown"].encode()).hexdigest()
    assert store.get(anchor["work_id"])["latest"] == stored_after_save


def test_comparison_normalizes_addresses_and_time_roles_without_inventing_missing_values(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    first, second = auth_context(), auth_context("b")
    first["native_facts"]["observation"].update(src_ip="2001:db8::1", src_port=0, protocol="tcp",
        timestamp="2026-11-29T01:00:00+00:00", manager_timestamp="2026-11-29T01:00:02Z")
    second["native_facts"]["observation"].update(src_ip="2001:0db8:0:0:0:0:0:1", src_port=22, protocol="TCP",
        timestamp="2026-11-29T10:00:00+09:00", manager_timestamp=None)
    anchor, other = create(store, first), create(store, second)
    compared = save(store, anchor, [other])
    before = store.path.read_bytes()
    view = timeline_view(compared, [compared, other], {})
    comparison = view["field_comparisons"][0]
    fields = {row["field"]: row for row in comparison["fields"]}
    assert fields["src_ip"]["relation"] == fields["protocol"]["relation"] == "SAME_VALUE"
    assert fields["src_ip"]["anchor_value"] != fields["src_ip"]["selected_value"]
    assert fields["src_port"]["anchor_value"] == 0 and fields["src_port"]["relation"] == "DIFFERENT_VALUE"
    assert fields["dst_ip"]["relation"] == fields["dst_port"]["relation"] == "MISSING_BOTH"
    assert fields["source_timestamp"]["relation"] == "SAME_VALUE" and fields["source_timestamp"]["delta_seconds"] == 0
    assert fields["manager_timestamp"]["relation"] == "MISSING_SELECTED" and fields["manager_timestamp"]["delta_seconds"] is None
    assert comparison["anchor_source_context_sha256"] == compared["context"]["source_context_sha256"]
    assert comparison["selected_source_context_sha256"] == other["context"]["source_context_sha256"]
    assert comparison["same_incident"] == "NOT_ESTABLISHED"
    report = append_timeline_markdown("ORIGINAL", view)
    assert "보존 필드 비교" in report and "값 일치·시각 근접" in report
    assert store.path.read_bytes() == before


def test_comparison_preserves_selected_revision_and_never_substitutes_manager_time(tmp_path):
    store = WorkStore(tmp_path / "work.json")
    first, second = auth_context(), auth_context("b")
    second["native_facts"]["observation"].update(timestamp="2026-11-29T01:03:54.684Z", src_ip=None)
    anchor, other = create(store, first), create(store, second)
    compared = save(store, anchor, [other])
    changed = store.update(other["work_id"], expected_revision=other["revision"], actor="SYNTHETIC analyst",
                           reason="New work revision; preserved selection remains old", status="WAITING")
    view = timeline_view(compared, [compared, changed], {})
    comparison = view["field_comparisons"][0]
    fields = {row["field"]: row for row in comparison["fields"]}
    assert comparison["selected_work_revision"] == 1 and view["timeline"]["selected"][0]["current_work_revision"] == 2
    assert view["timeline"]["selected"][0]["selection_revision_status"] == "REVISION_CHANGED"
    assert fields["source_timestamp"]["relation"] == "MISSING_ANCHOR"
    assert fields["source_timestamp"]["anchor_value"] is None and fields["source_timestamp"]["delta_seconds"] is None
    assert fields["manager_timestamp"]["relation"] == "SAME_VALUE"
    assert fields["src_ip"]["relation"] == "MISSING_SELECTED"
    assert comparison["same_incident"] == "NOT_ESTABLISHED"
