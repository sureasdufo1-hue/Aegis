"""Synthetic native completion metadata, not actual model execution evidence."""
import json

import pytest

from analyzer.ai.providers.owned_runtime import _native_completion


@pytest.mark.parametrize("reason", ["stop", "length", "load", "unload"])
def test_known_completion_markers_are_preserved_without_response_text(reason):
    result = _native_completion({"done": True, "done_reason": reason, "response": "합성 응답"})
    assert result == {"schema_version": 1, "scope": "NATIVE_COMPLETION_METADATA_ONLY", "done": True,
                      "done_reason": reason, "response_utf8_bytes": len("합성 응답".encode())}


def test_unknown_reason_and_unrelated_fields_are_never_reflected():
    marker = "PRIVATE_DYNAMIC_CONTENT_SENTINEL"
    result = _native_completion({"done": 1, "done_reason": marker, "response": marker, "context": [123456]})
    assert result["done"] is None and result["done_reason"] == "OTHER"
    assert marker not in json.dumps(result) and "123456" not in json.dumps(result)
    assert _native_completion({})["done_reason"] is None


@pytest.mark.parametrize("response", ["x" * 65537, "\ud800", None, 42],
                         ids=["oversized", "invalid-unicode", "missing", "nontext"])
def test_unbounded_or_invalid_response_never_becomes_a_text_metadata_field(response):
    result = _native_completion({"done": False, "response": response})
    assert result["done"] is False and result["response_utf8_bytes"] is None
