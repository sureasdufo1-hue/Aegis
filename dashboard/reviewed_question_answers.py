"""One pinned reviewed answer note over the existing work and candidate records.

This is a read-only presentation adapter, not an adoption engine or a store.
Artifact paths in the manifest are metadata and are never followed. A missing
or stale note must not hide its original case, candidate, or analyst history.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from copy import deepcopy
from datetime import datetime
from pathlib import PurePosixPath

from analyzer.investigation import _md
from dashboard.case_ai_review import ReviewUnavailable, _identity, _plain, _same_named_fd, _text
from dashboard.case_improvements import ROOT, FeedbackUnavailable, read_playbook
from dashboard.investigation_checklist import ChecklistInvalid, admit_basis, validate_stored

CASE_ID = "web-sql-20261126-01"
CANDIDATE_ID = "98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd"
MANIFEST_FILE = ROOT / "evidence/EV-INTEL-015/reviewed-answers.json"
MANIFEST_SHA256 = "3deace0a1328a5a3e33d7cc3db6d28776b5155451966f82487491ea5cfb6127a"
PLAYBOOK_ROUTE = "03-web-server-db-followup"
PLAYBOOK_PATH = "playbooks/supplements/03_web_server_db_followup_2026-11-28.md"
ORIGINAL_PLAYBOOK_PATH = "playbooks/03_web_attack_investigation.md"
ORIGINAL_PLAYBOOK_SHA256 = "3ac2fadcaefec2a3e61223eaa97eb11bc7d356b0a6ec589749c81acb58d078e1"
_KEYS = {"schema_version", "scope", "case_id", "candidate_id", "origin", "source_context_sha256",
         "basis_sha256", "binding", "work", "review", "answers", "playbook", "source_artifacts",
         "actions_created", "case_verdict_changed", "candidate_applied", "knowledge_promoted"}
_ANSWER = {"question_id", "question", "reason", "evidence_refs", "status", "answer", "answer_evidence_refs"}


def _need(value):
    if not value:
        raise ValueError("REVIEWED_ANSWERS_UNAVAILABLE")


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _safe(value, maximum):
    _need(_text(value, maximum) == value)


def _uuid(value):
    _need(type(value) is str)
    parsed = uuid.UUID(value)
    _need(parsed.version == 4 and str(parsed) == value)


def _path_metadata(value):
    _need(type(value) is str and 0 < len(value) <= 512 and "\\" not in value and ":" not in value)
    path = PurePosixPath(value)
    _need(not path.is_absolute() and ".." not in path.parts and str(path) == value)
    _safe(value, 512)


def _strings(values, *, minimum=0, maximum=8):
    _need(type(values) is list and minimum <= len(values) <= maximum and len(set(values)) == len(values))
    for value in values:
        _safe(value, 2000)


def _read_manifest():
    _sha(MANIFEST_SHA256)
    before = MANIFEST_FILE.lstat()
    _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= 65536)
    with MANIFEST_FILE.open("rb") as source:
        opened = os.fstat(source.fileno())
        _need(_same_named_fd(before, opened))
        raw = source.read(65537)
        after = os.fstat(source.fileno())
    named = MANIFEST_FILE.lstat()
    _need(_identity(before) == _identity(named) and _identity(opened) == _identity(after) and
          _plain(named) and _same_named_fd(named, after) and len(raw) == before.st_size and
          hashlib.sha256(raw).hexdigest() == MANIFEST_SHA256)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result)
            result[key] = value
        return result

    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique)


def _manifest(value):
    _need(type(value) is dict and set(value) == _KEYS and type(value["schema_version"]) is int and
          value["schema_version"] == 1 and value["scope"] == "REVIEWED_INVESTIGATION_ANSWERS" and
          value["case_id"] == CASE_ID and value["candidate_id"] == CANDIDATE_ID and
          value["origin"] == "HISTORICAL_MEASURED" and type(value["actions_created"]) is int and
          value["actions_created"] == 0 and value["case_verdict_changed"] is False and
          value["candidate_applied"] is False and value["knowledge_promoted"] is False)
    _sha(value["source_context_sha256"])
    _sha(value["basis_sha256"])
    work = value["work"]
    _need(type(work) is dict and set(work) == {"work_id", "revision", "entry_sha256"} and
          type(work["revision"]) is int and work["revision"] >= 1)
    _uuid(work["work_id"])
    _sha(work["entry_sha256"])
    review = value["review"]
    _need(type(review) is dict and set(review) == {"reviewer", "principal_trust", "reviewed_at_utc", "reason"} and
          review["principal_trust"] == "LOCAL_SELF_REPORTED")
    _safe(review["reviewer"], 80)
    _safe(review["reason"], 2000)
    _need(type(review["reviewed_at_utc"]) is str and len(review["reviewed_at_utc"]) <= 64)
    timestamp = datetime.fromisoformat(review["reviewed_at_utc"])
    _need(timestamp.tzinfo is not None and timestamp.utcoffset().total_seconds() == 0)
    playbook = value["playbook"]
    _need(type(playbook) is dict and set(playbook) == {"route_id", "path", "sha256"} and
          playbook["route_id"] == PLAYBOOK_ROUTE and playbook["path"] == PLAYBOOK_PATH)
    _sha(playbook["sha256"])
    artifacts = value["source_artifacts"]
    _need(type(artifacts) is list and 1 <= len(artifacts) <= 16)
    identifiers = set()
    for artifact in artifacts:
        _need(type(artifact) is dict and set(artifact) == {"id", "path", "sha256"})
        _safe(artifact["id"], 240)
        _need(artifact["id"] not in identifiers)
        identifiers.add(artifact["id"])
        _path_metadata(artifact["path"])
        _sha(artifact["sha256"])
    answers = value["answers"]
    _need(type(answers) is list and 1 <= len(answers) <= 8)
    for answer in answers:
        _need(type(answer) is dict and set(answer) == _ANSWER | {"verified_scope", "unknowns", "evidence_ids"})
        _strings(answer["verified_scope"], minimum=1)
        _strings(answer["unknowns"])
        _need(answer["evidence_ids"] == ["EV-INTEL-015"])
    return value


def load_reviewed_answers(envelope, question_payload, work_detail):
    """Return a bound note or None; this reads no referenced artifact or model."""
    try:
        note = _manifest(_read_manifest())
        _need(type(envelope) is dict and envelope.get("case_id") == CASE_ID and
              envelope.get("source_status") == "AVAILABLE" and type(envelope.get("candidates")) is list)
        matches = [row for row in envelope["candidates"] if type(row) is dict and row.get("candidate_id") == CANDIDATE_ID]
        _need(len(matches) == 1)
        candidate = matches[0]
        _need(candidate.get("case_id") == CASE_ID and candidate.get("kind") == "PLAYBOOK_UPDATE" and
              candidate.get("scope") == "REVIEWED_CASE_IMPROVEMENT_CANDIDATE" and
              candidate.get("origin") == "HISTORICAL_MEASURED" and candidate.get("binding_status") == "CURRENT" and
              candidate.get("status") == "PROPOSAL_ONLY" and candidate.get("applied") is False and
              type(candidate.get("actions_created")) is int and candidate["actions_created"] == 0 and
              "approval_requests" not in candidate and candidate.get("reviewer_trust") == "LOCAL_SELF_REPORTED" and
              candidate.get("case_verdict_changed") is False and candidate.get("knowledge_promoted") is False and
              candidate.get("playbook") == {"path": ORIGINAL_PLAYBOOK_PATH, "sha256": ORIGINAL_PLAYBOOK_SHA256})
        basis = admit_basis(question_payload, note["source_context_sha256"], CASE_ID)
        _need(basis["binding"] == note["binding"] and basis["basis_sha256"] == note["basis_sha256"])
        for name in ("source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_id", "review_entry_sha256"):
            _need(candidate.get(name) == note["binding"][name])
        candidate_basis = envelope.get("basis")
        _need(type(candidate_basis) is dict and candidate_basis.get("review_decision") == "ACCEPT" and
              candidate_basis.get("reviewer_trust") == "LOCAL_SELF_REPORTED" and
              candidate_basis.get("draft_sha256") == note["binding"]["draft_sha256"] and
              candidate_basis.get("review_id") == note["binding"]["review_id"])
        _need(type(work_detail) is dict and type(work_detail.get("work")) is dict and
              type(work_detail.get("history")) is list)
        work = work_detail["work"]
        context = work["context"]
        _need(work["work_id"] == note["work"]["work_id"] and work.get("source_binding_status") == "CURRENT" and
              context["subject_type"] == "case" and context["subject_id"] == CASE_ID and
              context["origin"] == "measured" and context["source_origin"] == "HISTORICAL_MEASURED" and
              context["source_context_sha256"] == note["source_context_sha256"])
        current = validate_stored(work["investigation_checklist"], context)
        expected_items = [{key: answer[key] for key in _ANSWER} for answer in note["answers"]]
        _need(current["binding"] == basis["binding"] and current["basis_sha256"] == basis["basis_sha256"] and
              current["items"] == expected_items)
        revisions = [row for row in work_detail["history"] if type(row) is dict and
                     row.get("work_id") == note["work"]["work_id"] and
                     type(row.get("revision")) is int and row["revision"] == note["work"]["revision"] and
                     row.get("entry_sha256") == note["work"]["entry_sha256"]]
        _need(len(revisions) == 1 and revisions[0].get("investigation_checklist") == current)
        _, supplement_sha = read_playbook(PLAYBOOK_PATH)
        _need(supplement_sha == note["playbook"]["sha256"])
        return {**deepcopy(note), "status": "AVAILABLE"}
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            ReviewUnavailable, FeedbackUnavailable, ChecklistInvalid):
        return None


def append_reviewed_answers_markdown(markdown, note):
    """Append a separate note while retaining the existing report bytes as prefix."""
    if note is None or note.get("status") != "AVAILABLE":
        return markdown
    lines = ["## 검토한 조사 답과 플레이북 보충자료", "",
             "보존 실측 자료를 대조한 LOCAL_SELF_REPORTED 검토 주석입니다. 새 탐지·현재 침해·운영 조치 승인·후보 적용·지식 승격을 뜻하지 않습니다.",
             f"- 원 사건: {_md(note['case_id'])}", f"- 연결된 기존 후보: {_md(note['candidate_id'])} / PROPOSAL_ONLY / applied=false",
             f"- 조사 업무: {_md(note['work']['work_id'])} / revision {note['work']['revision']}",
             f"- 업무 개정 SHA-256: {_md(note['work']['entry_sha256'])}",
             f"- 질문·원천·검토 묶음 SHA-256: {_md(note['basis_sha256'])}",
             f"- 검토자: {_md(note['review']['reviewer'])} / LOCAL_SELF_REPORTED",
             f"- 검토 시각: {_md(note['review']['reviewed_at_utc'])}",
             f"- 검토 사유: {_md(note['review']['reason'])}", "",
             f"[검토 답 플레이북 보충문서](/api/console/playbooks/{PLAYBOOK_ROUTE}?sha256={note['playbook']['sha256']})",
             f"보충문서 SHA-256: {_md(note['playbook']['sha256'])}"]
    for index, answer in enumerate(note["answers"], 1):
        lines.extend(["", f"### 검토 답 {index} · {_md(answer['status'])}",
                      f"- 질문: {_md(answer['question'])}", f"- 분석가 답: {_md(answer['answer'] or '미기록')}",
                      f"- 기존 브리핑 인용: {_md(', '.join(answer['answer_evidence_refs']) or '없음')}",
                      "- 확인된 범위: " + _md(" / ".join(answer["verified_scope"])),
                      "- 남은 미확인: " + _md(" / ".join(answer["unknowns"]) or "별도 기록 없음"),
                      "- 검토 근거: " + _md(", ".join(answer["evidence_ids"]))])
    lines.extend(["", "### 검토에 사용한 보존 자료", ""])
    for artifact in note["source_artifacts"]:
        lines.append(f"- {_md(artifact['id'])}: {_md(artifact['path'])} / SHA-256 {_md(artifact['sha256'])}")
    return markdown + ("\n" if not markdown.endswith("\n") else "") + "\n" + "\n".join(lines) + "\n"
