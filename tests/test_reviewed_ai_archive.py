"""SYNTHETIC archive bytes in temporary files; never a native/model gate.

No private snapshots are copied. Approved identity strings are comparison-only
fixture data. The archive can read these bytes but must never execute a model.
"""
import hashlib
import json
from copy import deepcopy
from dataclasses import dataclass

import pytest

from analyzer.ai import reviewed_output
from analyzer.ai.providers import activation
from analyzer.ai.providers.ollama_provider import OllamaProvider
from analyzer.ai.schemas.analysis import AIIncidentAnalysis
from dashboard import reviewed_ai_archive as module
from dashboard.case_ai_review import CaseAIReviewStore, canonical_draft_sha256

WEB, DIAG = "web-sql-20261125", "diagnostic-20261124"
REF = "SYNTHETIC-EVIDENCE-ONLY"


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


@dataclass
class SyntheticArchive:
    directory: object
    case_id: str
    card: dict
    prepared: dict
    files: dict
    journal: CaseAIReviewStore
    row: object = None

    @property
    def draft(self):
        return self.files["draft"]["body"]["ai_draft"]

    def bind_draft(self):
        """Select new synthetic bytes while retaining independent source checks."""
        self.draft["draft_sha256"] = canonical_draft_sha256(self.draft)
        self.files["receipt"]["cases"][0].update(
            draft_sha256=self.draft["draft_sha256"], input_sha256=self.draft["input_sha256"])

    def repin(self):
        pins = {}
        for name, value in self.files.items():
            path = self.directory / (name + ".synthetic.json")
            raw = encode(value)
            path.write_bytes(raw)
            pins[name] = module.PinnedAIFile(path, len(raw), hashlib.sha256(raw).hexdigest())
        self.row = module.ArchivedAICase(
            self.case_id, pins["draft"], pins["response"], pins["request"],
            pins["receipt"], self.journal)
        return module.ReviewedAIArchive([self.row])

    def review(self, **changes):
        values = {
            "case_id": self.case_id, "draft_sha256": self.draft["draft_sha256"],
            "input_sha256": self.draft["input_sha256"],
            "runtime_proof_sha256": self.draft["runtime_identity"]["proof_sha256"],
            "decision": "ACCEPT", "reviewer": "SYNTHETIC local reviewer",
            "reason": "합성 fixture의 근거와 원 초안을 비교한 시험 의견입니다.",
        }
        values.update(changes)
        return self.journal.append(**values)

    def resolve(self, archive):
        return archive.resolve(self.case_id, card=self.card, prepared=self.prepared)


@pytest.fixture
def synthetic_archive(tmp_path, monkeypatch):
    # Tests fail immediately if this read-only path starts processes or HTTP.
    def no_execution(*_args, **_kwargs):
        pytest.fail("SYNTHETIC archive lookup attempted model/native execution")

    monkeypatch.setattr(activation.subprocess, "run", no_execution)
    monkeypatch.setattr(activation.subprocess, "Popen", no_execution)
    monkeypatch.setattr(OllamaProvider, "_request_json", no_execution)
    approved_calls = []
    monkeypatch.setattr(module, "_approved_sources", lambda: approved_calls.append("synthetic"))

    def build(case_id=WEB):
        directory = tmp_path / case_id
        directory.mkdir()
        card = {
            "case_id": case_id, "fixture_scope": "SYNTHETIC_NOT_RUNTIME_EVIDENCE",
            "facts": [{"text": "합성 경보를 근거 문장 선택 시험에 사용합니다.",
                       "evidence_refs": [REF]}],
            "hypotheses": [], "unknowns": ["합성 입력에서 현재 운영 상태는 확인되지 않았습니다."],
            "next_investigations": [{"text": "제공된 합성 경보의 원 근거를 읽기 전용으로 대조합니다.",
                                     "evidence_refs": [REF]}],
            "review": {"verdict": "BENIGN", "classification_verdict": (
                "FALSE_POSITIVE" if case_id == DIAG else None)},
        }
        policy = reviewed_output.build_contract(card, card["facts"], {REF})
        provider_input = {
            "incident_id": case_id,
            "system_prompt": (reviewed_output.DIAGNOSTIC_SYSTEM_PROMPT if case_id == DIAG
                              else reviewed_output.SYSTEM_PROMPT),
            "user_prompt": "SYNTHETIC fixture only",
            "evidence_context": encode({"kind": "HISTORICAL_REVIEWED_CASE_DATA",
                                        "reviewed_output_contract": policy}).decode(),
            "rag_context": "",
        }
        prepared = {"provider_input": provider_input, "reviewed_output_contract": policy,
                    "evidence_refs": [REF]}
        native_analysis = {
            "incident_id": case_id, "analysis_status": "partial",
            "summary": (policy["summary_choices"][0] if case_id == DIAG else
                        "제공된 합성 경보와 기존 검토를 구분한 미검토 조사 초안입니다."),
            "observed_facts": [card["facts"][0]["text"]], "hypotheses": [],
            "unknowns": list(card["unknowns"]), "risk_assessment": None,
            "attack_mapping": [], "evidence_refs": [REF], "knowledge_refs": [],
            "recommended_investigations": [card["next_investigations"][0]["text"]],
            "recommended_actions": [],
        }
        proof = {
            "fixture_scope": "SYNTHETIC_NOT_RUNTIME_PROOF", "proof_sha256": "3" * 64,
            "server_pid": 12345, "server_version": module.VERSION, "model_name": module.MODEL,
            "model_manifest_sha256": module.MANIFEST_SHA256,
            "executable_sha256": module.EXE_SHA256,
            "approved_lock_sha256": module.APPROVED_LOCK_SHA256,
            "adr_id": "ADR-019", "model_identity_verified": True,
        }
        input_sha = module.canonical_sha256(provider_input)
        draft = {
            "case_id": case_id, "fixture_scope": "SYNTHETIC_NOT_RUNTIME_EVIDENCE",
            "source_origin": "HISTORICAL_MEASURED", "model_executed": True,
            "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED",
            "input_sha256": input_sha, "runtime_identity": proof,
            "analysis": {**deepcopy(native_analysis), "model_info": {
                "model_executed": True, "model_identity_verified": True,
                "input_sha256": input_sha, "runtime_identity": deepcopy(proof)}},
        }
        schema = AIIncidentAnalysis.model_json_schema()
        for name in ("model_info", "generated_at"):
            schema["properties"].pop(name)
        reviewed_output.constrain_schema(schema, policy)
        files = {
            "draft": {"status_code": 200, "body": {"status": "draft", "ai_draft": draft}},
            "request": {
                "model": module.MODEL,
                "system": provider_input["system_prompt"] + "\n\n" + reviewed_output.SCHEMA_GUIDE,
                "prompt": provider_input["user_prompt"] + "\n\n[SECURITY EVIDENCE]\n"
                + provider_input["evidence_context"] + "\n\n[PLAYBOOK KNOWLEDGE]\n",
                "format": schema, "stream": False, "think": False, "keep_alive": 0,
                "options": {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024},
            },
            "response": {"scope": "DECODED_NATIVE_API_RESPONSE_NOT_WIRE_BYTES", "response": {
                "model": module.MODEL, "done": True, "done_reason": "stop",
                "response": encode(native_analysis).decode()}},
            "receipt": {"result": "PASS", "owned_model_server_pid": 12345,
                        "cases": [{"case_id": case_id, "status_code": 200}]},
        }
        value = SyntheticArchive(directory, case_id, card, prepared, files,
                                 CaseAIReviewStore(directory / "reviews.synthetic.json"))
        value.bind_draft()
        return value

    build.approved_calls = approved_calls
    return build


@pytest.mark.parametrize("case_id", [WEB, DIAG])
def test_pinned_historical_lookup_is_read_only_and_never_executes_model(synthetic_archive, case_id):
    fixture = synthetic_archive(case_id)
    archive = fixture.repin()
    before = deepcopy(fixture.files)
    result = fixture.resolve(archive)
    assert result["draft"] == fixture.draft and result["review"] is None
    assert result["origin"] == "HISTORICAL_MEASURED" and result["model_executed_now"] is False
    assert result["source_sha256"] == module.canonical_sha256(fixture.card)
    assert fixture.files == before and not fixture.journal.path.exists()
    assert archive.journal(case_id) is fixture.journal
    assert synthetic_archive.approved_calls == ["synthetic"]


@pytest.mark.parametrize("artifact", ["draft", "response", "request", "receipt"])
def test_byte_tamper_is_rejected_before_reusing_review(synthetic_archive, artifact):
    fixture = synthetic_archive()
    archive = fixture.repin()
    fixture.review()
    pin = getattr(fixture.row, {"response": "native_response", "request": "native_request"}.get(
        artifact, artifact))
    raw = pin.path.read_bytes()
    pin.path.write_bytes(b" " + raw[1:])  # Same length; only byte integrity changed.
    with pytest.raises(module.ArchivedAIUnavailable, match="^ARCHIVED_AI_SOURCE_UNAVAILABLE$"):
        fixture.resolve(archive)


@pytest.mark.parametrize("field", ["system_prompt", "user_prompt", "evidence_context", "rag_context"])
def test_freshly_prepared_input_must_match_original_input_digest(synthetic_archive, field):
    fixture = synthetic_archive()
    archive = fixture.repin()
    fixture.prepared["provider_input"][field] += " SYNTHETIC changed input"
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(archive)


@pytest.mark.parametrize("field,value", [("model", "SYNTHETIC-other-model"),
                                          ("system", "SYNTHETIC changed system"),
                                          ("prompt", "SYNTHETIC changed prompt")])
def test_selected_request_bytes_must_still_match_current_prompts(synthetic_archive, field, value):
    fixture = synthetic_archive()
    fixture.files["request"][field] = value
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


@pytest.mark.parametrize("changes", [{"done": False}, {"done_reason": "length"},
                                     {"model": "SYNTHETIC-other-model"},
                                     {"response": '{"incident_id":"duplicate","incident_id":"again"}'},
                                     {"response": "{}\nSYNTHETIC trailing output"}])
def test_incomplete_or_non_strict_native_response_is_not_repaired(synthetic_archive, changes):
    fixture = synthetic_archive()
    fixture.files["response"]["response"].update(changes)
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


def test_native_output_cannot_supply_execution_metadata(synthetic_archive):
    fixture = synthetic_archive()
    response = fixture.files["response"]["response"]
    values = json.loads(response["response"])
    values["model_info"] = {"model_executed": True}
    response["response"] = encode(values).decode()
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


def test_reselected_draft_cannot_replace_native_summary(synthetic_archive):
    fixture = synthetic_archive()
    fixture.draft["analysis"]["summary"] = "새로 선택한 합성 파일이 원 모델 요약을 덮어썼습니다."
    fixture.bind_draft()
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


def test_saved_analysis_cannot_add_conclusion_missing_from_native_output(synthetic_archive):
    fixture = synthetic_archive()
    response = fixture.files["response"]["response"]
    native = json.loads(response["response"])
    del native["attack_mapping"]
    response["response"] = encode(native).decode()
    fixture.draft["analysis"]["attack_mapping"] = [
        {"technique_id": "T1190", "grounded_in_evidence": [REF]}]
    fixture.bind_draft()
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


@pytest.mark.parametrize("field", ["server_version", "model_name", "model_manifest_sha256",
                                  "executable_sha256", "approved_lock_sha256", "adr_id"])
def test_historical_runtime_identity_is_compared_to_approved_baseline(synthetic_archive, field):
    fixture = synthetic_archive()
    fixture.draft["runtime_identity"][field] = "SYNTHETIC drift"
    fixture.bind_draft()
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


@pytest.mark.parametrize("changes", [{"result": "FAIL"}, {"owned_model_server_pid": 99999},
                                     {"cases": []}])
def test_receipt_must_bind_one_completed_case_and_owned_pid(synthetic_archive, changes):
    fixture = synthetic_archive()
    fixture.files["receipt"].update(changes)
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


@pytest.mark.parametrize("field,value", [("case_id", DIAG), ("status_code", 503),
                                          ("draft_sha256", "8" * 64),
                                          ("input_sha256", "9" * 64)])
def test_receipt_case_cannot_be_borrowed_from_another_draft_or_input(synthetic_archive, field, value):
    fixture = synthetic_archive()
    fixture.files["receipt"]["cases"][0][field] = value
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(fixture.repin())


def test_latest_review_is_read_afresh_and_old_accept_never_wins(synthetic_archive):
    fixture = synthetic_archive()
    archive = fixture.repin()
    first = fixture.review()
    assert fixture.resolve(archive)["review"] == first
    latest = fixture.review(decision="REJECT", previous_review_id=first["review_id"])
    result = fixture.resolve(archive)
    assert result["review"] == latest and result["review"]["decision"] == "REJECT"
    assert result["draft"] == fixture.draft and result["model_executed_now"] is False
    assert len(synthetic_archive.approved_calls) == 2


@pytest.mark.parametrize("field", ["input_sha256", "runtime_proof_sha256"])
def test_review_must_bind_same_input_and_recorded_runtime_proof(synthetic_archive, field):
    fixture = synthetic_archive()
    archive = fixture.repin()
    fixture.review(**{field: "7" * 64})
    with pytest.raises(module.ArchivedAIUnavailable):
        fixture.resolve(archive)


def test_approved_source_failure_is_content_free_and_does_not_execute(synthetic_archive, monkeypatch):
    fixture = synthetic_archive()
    archive = fixture.repin()

    def unavailable():
        raise activation.RuntimeActivationUnavailable("SYNTHETIC private source detail")

    monkeypatch.setattr(module, "_approved_sources", unavailable)
    with pytest.raises(module.ArchivedAIUnavailable, match="^ARCHIVED_AI_SOURCE_UNAVAILABLE$") as caught:
        fixture.resolve(archive)
    assert "private" not in str(caught.value)


def test_unselected_or_duplicate_case_has_no_implicit_fallback(synthetic_archive):
    fixture = synthetic_archive()
    archive = fixture.repin()
    with pytest.raises(module.ArchivedAIUnavailable):
        archive.resolve(DIAG, card={"case_id": DIAG}, prepared=fixture.prepared)
    with pytest.raises(module.ArchivedAIUnavailable):
        module.ReviewedAIArchive([fixture.row, fixture.row])
    with pytest.raises(module.ArchivedAIUnavailable):
        module.ReviewedAIArchive([])
