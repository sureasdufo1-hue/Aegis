"""Synthetic publication UI boundaries over the existing read-only shell harness."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard.investigation_followup import published_observation_followup

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_observation_feedback_shell.py"))
PUBLICATION = runpy.run_path(str(ROOT / "tests/test_published_observation_followup.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Node.js required")


def sample():
    record = BASE["fixture"](candidate=True)[0]
    envelope, _ = PUBLICATION["sample"]()
    envelope["questions"] = deepcopy(envelope["candidates"][0]["record"]["questions"])
    row = record["detail"]["work"]
    row.update(work_id=envelope["work_id"], revision=envelope["work_revision"])
    row["context"].update(subject_id=envelope["observation_id"],
                          source_context_sha256=envelope["source_context_sha256"])
    for history in record["detail"]["history"]:
        if "work_id" in history:
            history["work_id"] = envelope["work_id"]
    envelope["published_followup"] = published_observation_followup(envelope)
    assert envelope["published_followup"] is not None
    return record, envelope


def publication_sections(panel):
    return [item for item in BASE["nodes"](panel)
            if item.get("attributes", {}).get("aria-label") == "게시된 수동 조사 보충"]


def test_published_procedure_is_read_only_and_separate_from_candidate_application():
    record, envelope = sample()
    original = deepcopy((record, envelope))
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    sections = publication_sections(result["panel"])
    assert len(sections) == 1
    section, content = sections[0], BASE["text"](sections[0])
    assert "applied=false" in content and "신원/효과 UNKNOWN" in content
    assert "침해 UNRESOLVED" in content and "원 후보 적용 기록이 아닙니다" in content
    links = [item for item in BASE["nodes"](section) if item.get("tag") == "a"]
    assert len(links) == 1
    assert links[0]["attributes"]["href"] == (
        "/api/console/playbooks/04-observation-evidence-scope?sha256=" +
        envelope["published_followup"]["published_playbook"]["sha256"])
    assert not any(item.get("tag") in {"button", "input", "textarea", "select"}
                   for item in BASE["nodes"](section))
    assert result["work"] == record["detail"] and (record, envelope) == original
    assert all(request["method"] == "GET" for request in result["requests"])


@pytest.mark.parametrize("change", ["digest", "route", "approval", "candidate"])
def test_mismatched_publication_never_provides_a_trusted_download_or_approval(change):
    record, envelope = sample()
    publication = envelope["published_followup"]
    if change == "digest":
        publication["published_playbook"]["sha256"] = "f" * 64
    elif change == "route":
        publication["published_playbook"]["route_id"] = "https://example.invalid"
    elif change == "approval":
        publication["review"]["authenticated_approval"] = True
    else:
        publication["candidate_id"] = "e" * 64
    result = BASE["run"]("read", record=record, responses=[BASE["ok"](envelope)])
    assert publication_sections(result["panel"]) == []
    assert result["feedback"]["error"]
    assert result["work"] == record["detail"]
    assert all(request["method"] == "GET" for request in result["requests"])
