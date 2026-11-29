"""Synthetic V2 wire-scope disclosure; no model or source verification."""
from copy import deepcopy

import pytest
import test_observation_source_grounding_shell as shell

from analyzer.ai.observation_briefing import v2_input_reference_scope

pytestmark = shell.pytestmark


def sample():
    record, intelligence, envelope = shell.sample()
    draft = envelope["briefing_draft"]
    scope = v2_input_reference_scope(draft["references"])
    for info in (draft["model_info"], draft["context_summary"]):
        info.update(grounding_policy="OBS_SOURCE_GROUNDING_V2", input_reference_scope=deepcopy(scope))
    return record, intelligence, envelope


def test_v2_discloses_actual_model_reference_scope_without_changing_questions():
    record, intelligence, envelope = sample()
    result = shell.BASE["run"]("read", record=record, responses=[shell.BASE["ok"](intelligence), shell.BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is not None, result
    text = shell.BASE["text"](result["panel"])
    assert "이번 모델 전송에 포함한 참고" in text
    assert result["view"]["ai"]["data"]["draft"]["briefing"]["questions"] == envelope["briefing_draft"]["briefing"]["questions"]
    assert [row["method"] for row in result["requests"]] == ["GET", "GET"]


@pytest.mark.parametrize("change", [
    lambda info: info.update(input_reference_scope=None),
    lambda info: info["input_reference_scope"].update(omitted_reference_ids=["O1"]),
    lambda info: info["input_reference_scope"].update(prepared_references_preserved=False),
])
def test_v2_forged_or_missing_wire_scope_never_displays_a_current_draft(change):
    record, intelligence, envelope = sample()
    change(envelope["briefing_draft"]["model_info"])
    result = shell.BASE["run"]("read", record=record, responses=[shell.BASE["ok"](intelligence), shell.BASE["ok"](envelope)])
    assert result["view"]["ai"]["data"] is None
    assert result["work"] == record["detail"]
