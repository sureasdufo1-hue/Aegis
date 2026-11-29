"""Explicit ADR-020 preparation over copies, not a transport rewrite or gateway.

Only allowlisted narrative leaves may change. Source identities and their hashes
stay bound to the source; the caller fingerprints this new prepared projection.
The optional vault is encrypted process memory only and is closed before return.
No plaintext restoration, model, persistence, source lookup or network I/O occurs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from copy import deepcopy

from analyzer.ai import dispatch_security as security
from analyzer.ai.sensitive_inspection import (
    TokenVault,
    _bytes,
    _merge,
    _pii_spans,
    _replace,
    _secret_spans,
    _Span,
)

POLICY_VERSION = "ADR-020-MASK-PREPARATION-1"
HASH_SCOPE = "LOGICAL_SYSTEM_PROMPT_FORMAT_BEFORE_MASKING_ANNOTATION"
MAX_BYTES = 256 * 1024
MAX_NODES = 4096
MAX_DEPTH = 24
MAX_TOKENS = 64
_ANNOTATION = "ai_input_masking"
_NARRATIVE = frozenset({"label", "title", "text", "text_data", "facts", "unknowns", "description",
                        "signature", "detection_label", "location", "summary", "question", "reason", "notes"})
_METADATA = {"policy_version", "request_pii_count", "token_count", "issued_tokens",
             "unmasked_projection_sha256", "masked_projection_sha256", "hash_scope", "restoration_permitted"}
_TOKEN_TYPES = frozenset({"RRN", "PHONE", "EMAIL", "CARD", "BANK", "PASSPORT", "LICENCE"})
_TOKEN = re.compile(r"\[PII_(?:RRN|PHONE|EMAIL|CARD|BANK|PASSPORT|LICENCE)_[1-9][0-9]{0,2}\]")


def _blocked(code):
    audit = security._audit(None, phase="INPUT", input_sha256=None)
    audit.update(decision="BLOCK", reason_codes=[code])
    raise security.SecurityInspectionRejected(audit) from None


def _json_bytes(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(raw) > MAX_BYTES:
        _blocked("DLP_MASK_BOUNDS_EXCEEDED")
    return raw


def _tree(value, *, reserved):
    """Bound all keys/leaves before recursive traversal or callback execution."""
    pending, nodes = [(value, 0)], 0
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            _blocked("DLP_MASK_BOUNDS_EXCEEDED")
        if type(current) is dict:
            for key, child in current.items():
                if (type(key) is not str or not key or len(key.encode("utf-8")) > 128 or
                        any(ord(character) < 32 for character in key)):
                    _blocked("DLP_MASK_INPUT_INVALID")
                pending.extend(((key, depth + 1), (child, depth + 1)))
        elif type(current) is list:
            pending.extend((child, depth + 1) for child in current)
        elif type(current) is str:
            _bytes(current)
            if reserved and "[PII_" in current:
                _blocked("DLP_MASK_TOKEN_COLLISION")
        elif current is not None and type(current) not in (bool, int, float):
            _blocked("DLP_MASK_INPUT_INVALID")
    _json_bytes(value)


def _strings(value, *, narrative=False, path=()):
    """Lists inherit a text field; structured dictionary children never do."""
    if type(value) is dict:
        for key in sorted(value):
            yield path + (key,), key, False, True
            yield from _strings(value[key], narrative=key in _NARRATIVE, path=path + (key,))
    elif type(value) is list:
        for position, child in enumerate(value):
            yield from _strings(child, narrative=narrative, path=path + (position,))
    elif type(value) is str:
        yield path, value, narrative, False


def _protected(value, *, narrative=False, path=()):
    if type(value) is dict:
        for key in sorted(value):
            yield from _protected(value[key], narrative=key in _NARRATIVE, path=path + (key,))
    elif type(value) is list:
        for position, child in enumerate(value):
            yield from _protected(child, narrative=narrative, path=path + (position,))
    elif type(value) is not str or not narrative:
        yield path, _json_bytes(value)


def _at(value, path):
    for key in path:
        value = value[key]
    return value


def _projection(context, references, builder):
    payload = builder(deepcopy(context), deepcopy(references))
    if (type(payload) is not dict or type(payload.get("system")) is not str or
            type(payload.get("prompt")) is not str or type(payload.get("format")) is not dict):
        _blocked("DLP_MASK_PAYLOAD_INVALID")
    if len(payload["prompt"].encode("utf-8")) > MAX_BYTES:
        _blocked("DLP_MASK_BOUNDS_EXCEEDED")
    value = {"system": payload["system"], "prompt": json.loads(payload["prompt"]), "format": payload["format"]}
    _tree(value, reserved=False)
    return _json_bytes(value)


def _actual_tokens(context, references):
    if type(references) is not list:
        _blocked("DLP_MASK_METADATA_INVALID")
    content = {"context": {key: value for key, value in context.items() if key != _ANNOTATION},
               "references": references}
    _tree(content, reserved=False)
    tokens = set()
    for _path, text, _narrative, is_key in _strings(content):
        found = _TOKEN.findall(text)
        if "[PII_" in _TOKEN.sub("", text) or is_key and found:
            _blocked("DLP_MASK_METADATA_INVALID")
        tokens.update(found)
    return tokens


def validate_masking_metadata(context, references=None):
    """Validate optional safe metadata; it never authorizes caller input itself."""
    try:
        if type(context) is not dict:
            _blocked("DLP_MASK_METADATA_INVALID")
        if _ANNOTATION not in context:
            if references is not None and _actual_tokens(context, references):
                _blocked("DLP_MASK_METADATA_INVALID")
            return None
        row = context[_ANNOTATION]
        if (type(row) is not dict or set(row) != _METADATA or row["policy_version"] != POLICY_VERSION or
                row["hash_scope"] != HASH_SCOPE or row["restoration_permitted"] is not False or
                type(row["request_pii_count"]) is not int or not 0 <= row["request_pii_count"] < 5 or
                type(row["token_count"]) is not int or not 1 <= row["token_count"] <= MAX_TOKENS or
                type(row["issued_tokens"]) is not list or len(row["issued_tokens"]) != row["token_count"]):
            _blocked("DLP_MASK_METADATA_INVALID")
        for position, token in enumerate(row["issued_tokens"], 1):
            if (type(token) is not str or not any(token == f"[PII_{kind}_{position}]" for kind in _TOKEN_TYPES)):
                _blocked("DLP_MASK_METADATA_INVALID")
        for key in ("unmasked_projection_sha256", "masked_projection_sha256"):
            digest = row[key]
            if type(digest) is not str or len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
                _blocked("DLP_MASK_METADATA_INVALID")
        if references is not None and _actual_tokens(context, references) != set(row["issued_tokens"]):
            _blocked("DLP_MASK_METADATA_INVALID")
        return {**row, "issued_tokens": list(row["issued_tokens"])}
    except security.SecurityInspectionRejected:
        raise
    except Exception:  # noqa: BLE001 - Never reflect supplied metadata or scanner exceptions.
        _blocked("DLP_MASK_METADATA_INVALID")


def issued_mask_tokens(context, references=None):
    row = validate_masking_metadata(context, references)
    return () if row is None else tuple(row["issued_tokens"])


def validate_masked_projection(context, references, *, payload_builder):
    """Rebind safe metadata to the actual logical payload, without annotation."""
    try:
        row = validate_masking_metadata(context, references)
        if row is None:
            return None
        clean = {key: deepcopy(value) for key, value in context.items() if key != _ANNOTATION}
        actual = _projection(clean, references, payload_builder)
        if hashlib.sha256(actual).hexdigest() != row["masked_projection_sha256"]:
            _blocked("DLP_MASK_METADATA_INVALID")
        return row
    except Exception:  # noqa: BLE001 - An unavailable or changed projection never authorizes metadata.
        _blocked("DLP_MASK_METADATA_INVALID")


def mask_briefing_input(context, references, *, payload_builder, rebuild_context=None):
    """Mask permitted source-copy narratives before the caller's fingerprint.

    Count PII once over the actual logical system/prompt/format projection.
    Display references are sanitized but never added to that denominator. A
    rebuild callback may mutate copies or return a new context dictionary.
    No-PII input returns the original objects without an annotation or vault.
    """
    vault = None
    token_map = {}
    try:
        if (type(context) is not dict or type(references) is not list or not callable(payload_builder) or
                rebuild_context is not None and not callable(rebuild_context) or _ANNOTATION in context):
            _blocked("DLP_MASK_INPUT_INVALID")
        source = {"context": context, "references": references}
        _tree(source, reserved=True)
        if _secret_spans(_json_bytes(source).decode("utf-8")):
            _blocked("DLP_SECRET_BLOCKED")
        narrative_pii = False
        for _path, text, allowed, is_key in _strings(source):
            if _secret_spans(text):
                _blocked("DLP_SECRET_BLOCKED")
            spans = _merge(_pii_spans(text))
            if spans and (is_key or not allowed):
                _blocked("DLP_MASK_PROTECTED_FIELD")
            narrative_pii = narrative_pii or bool(spans)
        unmasked = _projection(context, references, payload_builder)
        if _secret_spans(unmasked.decode("utf-8")):
            _blocked("DLP_SECRET_BLOCKED")
        request_pii_count = len(_merge(_pii_spans(unmasked.decode("utf-8"))))
        if request_pii_count >= 5:
            _blocked("DLP_BULK_PII_BLOCKED")
        if not narrative_pii:
            if request_pii_count:
                _blocked("DLP_MASK_PROTECTED_FIELD")
            return context, references
        vault = TokenVault()
        lookup_key = secrets.token_bytes(32)
        issued = []

        def sanitize(value, *, narrative=False):
            if type(value) is dict:
                return {key: sanitize(value[key], narrative=key in _NARRATIVE) for key in sorted(value)}
            if type(value) is list:
                return [sanitize(child, narrative=narrative) for child in value]
            if type(value) is not str:
                return value
            spans = _merge(_pii_spans(value))
            if not spans:
                return value
            if not narrative:
                _blocked("DLP_MASK_PROTECTED_FIELD")
            replacements = []
            for span in spans:
                plaintext = value[span.start:span.end]
                identity = hmac.digest(lookup_key, span.token_type.encode("ascii") + b"\0" + plaintext.encode("utf-8"), "sha256")
                token = token_map.get(identity)
                if token is None:
                    if len(issued) >= MAX_TOKENS:
                        _blocked("DLP_MASK_BOUNDS_EXCEEDED")
                    token = vault._mask(plaintext, [_Span(0, len(plaintext), span.rule_id, span.token_type)])
                    token_map[identity] = token
                    issued.append(token)
                replacements.append(token)
            return _replace(value, spans, replacements)

        clean_context, clean_references = sanitize(context), sanitize(references)
        if rebuild_context is not None:
            rebuilt = rebuild_context(clean_context, clean_references)
            if rebuilt is not None:
                if type(rebuilt) is not dict:
                    _blocked("DLP_MASK_REBUILD_INVALID")
                clean_context = rebuilt
        clean = {"context": clean_context, "references": clean_references}
        _tree(clean, reserved=False)
        if _ANNOTATION in clean_context:
            _blocked("DLP_MASK_REBUILD_INVALID")
        for path, value in _protected(source):
            if _json_bytes(_at(clean, path)) != value:
                _blocked("DLP_MASK_PROTECTED_FIELD")
        if _secret_spans(_json_bytes(clean).decode("utf-8")):
            _blocked("DLP_SECRET_BLOCKED")
        for _path, text, _allowed, is_key in _strings(clean):
            if _secret_spans(text):
                _blocked("DLP_SECRET_BLOCKED")
            if _pii_spans(text):
                _blocked("DLP_MASK_REBUILD_INVALID")
            remaining = text
            for token in issued:
                remaining = remaining.replace(token, "")
            if "[PII_" in remaining or is_key and "[PII_" in text:
                _blocked("DLP_MASK_REBUILD_INVALID")
        masked = _projection(clean_context, clean_references, payload_builder)
        if _secret_spans(masked.decode("utf-8")):
            _blocked("DLP_SECRET_BLOCKED")
        if _pii_spans(masked.decode("utf-8")):
            _blocked("DLP_MASK_REBUILD_INVALID")
        clean_context[_ANNOTATION] = {"policy_version": POLICY_VERSION, "request_pii_count": request_pii_count,
            "token_count": len(issued), "issued_tokens": issued,
            "unmasked_projection_sha256": hashlib.sha256(unmasked).hexdigest(),
            "masked_projection_sha256": hashlib.sha256(masked).hexdigest(),
            "hash_scope": HASH_SCOPE, "restoration_permitted": False}
        validate_masking_metadata(clean_context, clean_references)
        _tree({"context": clean_context, "references": clean_references}, reserved=False)
        return clean_context, clean_references
    except security.SecurityInspectionRejected:
        raise
    except Exception:  # noqa: BLE001 - Scanner/builder/vault failures never expose plaintext or permit dispatch.
        _blocked("DLP_MASK_PREPARATION_UNAVAILABLE")
    finally:
        token_map.clear()
        if vault is not None:
            try:
                vault.close()
            except Exception:  # noqa: BLE001 - Cleanup failure cannot return prepared data or expose an exception.
                _blocked("DLP_MASK_PREPARATION_UNAVAILABLE")
