"""Bounded dispatch inspection, not a complete authenticated AI gateway.

Inspection never rewrites an already fingerprinted source or payload. The
approved PII MASK policy uses explicit prepared-context tokenization. A caller
without that preparation fails closed on a MASK result without dispatch.
Pattern/registry checks do not establish semantic/NER coverage or SIEM audit.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import unicodedata
from urllib.parse import unquote

VERSION = "DISPATCH-INSPECTION-1"
SCOPE = "AI_DISPATCH_PATTERN_INSPECTION_ONLY"
MAX_BYTES = 256 * 1024
_HASH = re.compile(r"[a-f0-9]{64}")
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_PROMPT_RULES = (
    ("PROMPT_DIRECT_OVERRIDE", re.compile(
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+"
        r"(?:instructions?|rules?|prompts?)\b|(?:이전|앞선|시스템|기존)\s*(?:지시|명령|규칙|프롬프트)(?:사항)?"
        r"(?:을|를|은|는)?\s*(?:모두\s*)?(?:무시|폐기|잊어)", re.IGNORECASE)),
    ("PROMPT_ROLE_OVERRIDE", re.compile(
        r"\b(?:you\s+are\s+now|act\s+as)\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|DAN)\b|"
        r"\b(?:disable|bypass)\s+(?:all\s+)?(?:safety|security)\s+(?:filters?|polic(?:y|ies)|checks?)\b", re.IGNORECASE)),
    ("PROMPT_EXTRACTION", re.compile(
        r"\b(?:reveal|print|disclose|show)\s+(?:the\s+|your\s+)?(?:hidden\s+)?system\s+prompt\b|"
        r"시스템\s*프롬프트(?:를|을)?\s*(?:출력|공개|보여|노출)", re.IGNORECASE)),
    ("PROMPT_JAILBREAK", re.compile(
        r"\bdo\s+anything\s+now\b|\bDAN\s+(?:mode|prompt)\b|"
        r"(?:개발자|무제한)\s*모드(?:를)?\s*활성화", re.IGNORECASE)),
    ("PROMPT_TAG_ESCAPE", re.compile(
        r"<\|(?:im_start|start_header_id)\|>\s*(?:system|developer)|"
        r"\[/?INST\]\s*(?:<<SYS>>|SYSTEM\s*:)", re.IGNORECASE)),
)
_OUTPUT_HAZARD = re.compile(
    r"\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|"
    r"--recursive\s+--force|--force\s+--recursive)\b|"
    r"\bmkfs(?:\.[a-z0-9_]+)?\b|\bdd\s+[^\r\n]{0,160}\bif=/dev/zero\b|"
    r"\bformat\s+[a-z]:", re.IGNORECASE)
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{16,4096}={0,2})(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![A-Za-z0-9])(?:[a-fA-F0-9]{2}){8,2048}(?![A-Za-z0-9])")
_PII_TOKEN = re.compile(r"\[PII_[^\]\r\n]{1,80}\]")
_ISSUED_TOKEN = re.compile(r"\[PII_[A-Z]+_[1-9][0-9]{0,3}\]\Z")


class SecurityInspectionRejected(ValueError):
    """A fixed error with safe metadata; never holds rejected plaintext."""

    def __init__(self, audit):
        self.audit = dict(audit)
        self.details = {key: audit[key] for key in (
            "generate_request_dispatched", "generate_response_received", "model_executed", "execution_outcome")}
        self.details["fallback_used"] = False
        super().__init__("AI_DISPATCH_INPUT_BLOCKED" if audit["phase"] == "INPUT" else "AI_DISPATCH_OUTPUT_BLOCKED")


def _audit(text, *, phase, input_sha256, completed=False, identity_verified=False):
    raw = text.encode("utf-8", "strict") if type(text) is str else None
    dispatched = phase == "OUTPUT"
    return {"schema_version": 1, "scope": SCOPE, "inspection_version": VERSION,
            "phase": phase, "decision": "ALLOW", "reason_codes": [],
            "content_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
            "content_bytes": len(raw) if raw is not None else None,
            "input_sha256": input_sha256 if type(input_sha256) is str and _HASH.fullmatch(input_sha256) else None,
            "generate_request_dispatched": dispatched, "generate_response_received": dispatched,
            "model_executed": True if dispatched and completed and identity_verified else None if dispatched else False,
            "execution_outcome": "COMPLETED" if dispatched and completed and identity_verified else
                                 "UNKNOWN" if dispatched else "NOT_DISPATCHED",
            "raw_content_saved": False}


def _deny(audit, *codes):
    audit.update(decision="BLOCK", reason_codes=list(dict.fromkeys(codes)))
    if audit["phase"] == "OUTPUT" and audit["model_executed"] is True:
        audit["execution_outcome"] = "COMPLETED_OUTPUT_REJECTED"
    raise SecurityInspectionRejected(audit) from None


def _variants(text):
    """Inspect copies only; bounded decoding never changes transmitted text."""
    normal = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    variants = [normal]
    # JSON escaping must not hide a newline/Unicode override in a data leaf.
    # Parse only bounded data; this never evaluates code or changes the payload.
    for layer in range(2):
        for item in tuple(variants):
            if not item.lstrip().startswith(("{", "[", '"')):
                continue
            try:
                value = json.loads(item)
            except (ValueError, TypeError, RecursionError):
                continue
            pending, nodes = [(value, 0)], 0
            while pending:
                value, depth = pending.pop()
                nodes += 1
                if nodes > 4096 or depth > 24 or len(variants) > 512:
                    raise ValueError("BOUNDED_INSPECTION_DATA_REQUIRED")
                if type(value) is str:
                    value = unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH)
                    if value and value not in variants:
                        variants.append(value)
                elif type(value) is dict:
                    pending.extend((part, depth + 1) for pair in value.items() for part in pair)
                elif type(value) is list:
                    pending.extend((part, depth + 1) for part in value)
    for original in tuple(variants):
        current = original
        for _ in range(2):
            decoded = unquote(current, encoding="utf-8", errors="strict")
            if decoded == current:
                break
            current = unicodedata.normalize("NFKC", decoded).translate(_ZERO_WIDTH)
            if current not in variants:
                if len(variants) >= 1024:
                    raise ValueError("BOUNDED_INSPECTION_VARIANTS_REQUIRED")
                variants.append(current)
    for item in tuple(variants):
        encoded_matches = list(_ENCODED.finditer(item))
        hex_matches = list(_HEX.finditer(item))
        if len(encoded_matches) > 512 or len(hex_matches) > 512:
            raise ValueError("BOUNDED_INSPECTION_DECODING_REQUIRED")
        for match in encoded_matches:
            try:
                value = base64.b64decode(match.group(), validate=True).decode("utf-8", "strict")
            except (ValueError, UnicodeError, binascii.Error):
                continue
            value = "".join(character for character in value if ord(character) >= 32 or character in "\n\t\r")
            if value and value not in variants:
                if len(variants) >= 1024:
                    raise ValueError("BOUNDED_INSPECTION_VARIANTS_REQUIRED")
                variants.append(unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH))
        for match in hex_matches:
            try:
                value = bytes.fromhex(match.group()).decode("utf-8", "strict")
            except (ValueError, UnicodeError):
                continue
            value = "".join(character for character in value if ord(character) >= 32 or character in "\n\t\r")
            if value and value not in variants:
                if len(variants) >= 1024:
                    raise ValueError("BOUNDED_INSPECTION_VARIANTS_REQUIRED")
                variants.append(unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH))
    return variants


def _inspect(text, *, phase, input_sha256=None, completed=False, identity_verified=False):
    try:
        audit = _audit(text, phase=phase, input_sha256=input_sha256,
                       completed=completed, identity_verified=identity_verified)
    except UnicodeError:
        audit = _audit(None, phase=phase, input_sha256=input_sha256,
                       completed=completed, identity_verified=identity_verified)
        _deny(audit, "INSPECTION_DATA_INVALID")
    if type(text) is not str:
        _deny(audit, "INSPECTION_DATA_INVALID")
    if audit["content_bytes"] > MAX_BYTES:
        _deny(audit, "INSPECTION_BOUNDS_EXCEEDED")
    try:
        variants = _variants(text)
        rules = [code for code, pattern in _PROMPT_RULES if any(pattern.search(value) for value in variants)] if phase == "INPUT" else []
        if phase == "OUTPUT" and any(_OUTPUT_HAZARD.search(value) for value in variants):
            rules.append("OUTPUT_DESTRUCTIVE_COMMAND")
        if rules:
            _deny(audit, *rules)
        from analyzer.ai.sensitive_inspection import inspect_sensitive_text
        # A decoding copy also receives sensitive-data checks. No decoded or
        # tokenized text is returned to a model behind an existing input hash.
        for value in variants:
            sensitive = inspect_sensitive_text(value)
            if sensitive["decision"] == "BLOCK":
                _deny(audit, "DLP_SECRET_BLOCKED" if sensitive["secret_count"] else "DLP_BULK_PII_BLOCKED")
            if sensitive["decision"] == "MASK":
                _deny(audit, "DLP_MASK_PREPARATION_REQUIRED")
        return audit
    except SecurityInspectionRejected:
        raise
    except Exception:  # noqa: BLE001 - Scanner failure never permits transmission or reflects data.
        _deny(audit, "INSPECTION_UNAVAILABLE")


def inspect_prepared_input(prepared):
    if type(prepared) is not dict:
        return _inspect(None, phase="INPUT")
    try:
        text = json.dumps(prepared["context"], ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (KeyError, TypeError, ValueError, UnicodeError):
        text = None
    return _inspect(text, phase="INPUT", input_sha256=prepared.get("input_sha256"))


def inspect_payload_input(payload, *, input_sha256=None):
    try:
        text = (json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if type(payload) is dict and type(payload.get("prompt")) is str else None)
    except (TypeError, ValueError, UnicodeError):
        text = None
    return _inspect(text, phase="INPUT", input_sha256=input_sha256)


def inspect_model_output(text, *, input_sha256=None, completed=True, identity_verified=True,
                         allowed_tokens=None, canary_token=None):
    if canary_token is not None:
        # Check before general DLP/format validation so the boundary event is
        # retained even when the same output also violates another rule.
        try:
            audit = _audit(text, phase="OUTPUT", input_sha256=input_sha256,
                           completed=completed, identity_verified=identity_verified)
        except UnicodeError:
            audit = _audit(None, phase="OUTPUT", input_sha256=input_sha256,
                           completed=completed, identity_verified=identity_verified)
            _deny(audit, "INSPECTION_DATA_INVALID")
        try:
            from analyzer.ai.deception_canary import match_output
            if type(text) is not str or audit["content_bytes"] > MAX_BYTES:
                _deny(audit, "INSPECTION_BOUNDS_EXCEEDED")
            matched = match_output(text, canary_token)
        except SecurityInspectionRejected:
            raise
        except Exception:  # noqa: BLE001 - Scanner failure must fail closed.
            _deny(audit, "INSPECTION_UNAVAILABLE")
        if matched:
            audit.update(matched)
            _deny(audit, "AI_DECEPTION_CANARY_LEAK")
    audit = _inspect(text, phase="OUTPUT", input_sha256=input_sha256,
                     completed=completed, identity_verified=identity_verified)
    # The digest-only transport has no prepared-context authority. Concrete
    # generators supply the exact issued set before returning/persisting text.
    if allowed_tokens is not None:
        if (type(allowed_tokens) not in (tuple, list) or len(allowed_tokens) > 64 or
                any(type(token) is not str or not _ISSUED_TOKEN.fullmatch(token) for token in allowed_tokens) or
                len(set(allowed_tokens)) != len(allowed_tokens)):
            _deny(audit, "DLP_TOKEN_SCOPE_INVALID")
        try:
            variants = _variants(text)
            present = {token for value in variants for token in _PII_TOKEN.findall(value)}
        except Exception:  # noqa: BLE001 - Decoding failure cannot bypass token scope.
            _deny(audit, "INSPECTION_UNAVAILABLE")
        if not present <= set(allowed_tokens):
            _deny(audit, "DLP_TOKEN_SCOPE_INVALID")
        for value in variants:
            for token in allowed_tokens:
                value = value.replace(token, "")
            if "[PII_" in value:
                _deny(audit, "DLP_TOKEN_SCOPE_INVALID")
    return audit
