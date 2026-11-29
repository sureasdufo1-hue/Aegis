"""Synthetic safe masking metadata UI; no native inference or raw PII export."""
import runpy
from pathlib import Path

import pytest

BASE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tests/test_case_briefing_shell.py"))
pytestmark = pytest.mark.skipif(BASE["NODE"] is None, reason="Existing Node DOM harness requires Node.js")


def test_optional_masking_counts_are_separate_from_source_approval_and_never_restore_plaintext():
    value = BASE["sample"].__wrapped__()
    value["envelope"]["briefing_draft"]["model_info"]["input_masking"] = {
        "policy_version": "ADR-020-MASK-PREPARATION-1", "request_pii_count": 1, "token_count": 1,
        "issued_tokens": ["[PII_EMAIL_1]"], "unmasked_projection_sha256": "a" * 64, "masked_projection_sha256": "b" * 64,
        "hash_scope": "LOGICAL_SYSTEM_PROMPT_FORMAT_BEFORE_MASKING_ANNOTATION", "restoration_permitted": False}
    result = BASE["run"](value)
    assert not result.get("rejected"), result
    content = BASE["text"](result["section"])
    assert "개인정보를 마스킹한 AI 입력" in content and "원문 자동 복원 없음" in content
    assert "원천 승인·전체 보안 정책 완료" in content
    value["envelope"]["briefing_draft"]["model_info"]["input_masking"]["issued_tokens"] = ["PRIVATE_UNEXPECTED_TEXT"]
    malformed = BASE["run"](value)
    assert "PRIVATE_UNEXPECTED_TEXT" not in BASE["text"](malformed["section"])
    assert "마스킹 입력의 결속 정보를 확인하지 못했습니다" in BASE["text"](malformed["section"])
