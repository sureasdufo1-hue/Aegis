"""Bounded deterministic ADR-020 PII/secret inspection, not a complete DLP engine.

Supported text is strict UTF-8, at most 256 KiB. No decoding, normalization,
network validation, source rewriting, logging, or persistence takes place here.
Matches establish sensitive-looking content, not a real person or active key.

PII coverage is deliberately explicit: Korean 13-digit RRN/FRN candidates with
valid calendar birth dates and gender/century digits 1..8; common Korean local
and +82 telephone shapes; ASCII dotted-domain email candidates; 15/16-digit
Luhn-valid cards; *labelled* 10..14-digit bank accounts; ordinary M-prefixed
Korean passport shapes (M+8 digits or M+3 digits+letter+4 digits), and labelled
numeric 2-2-6-2 driving-licence shapes. It does not authenticate assignments,
check live domains, implement all RFC 5322, bank-specific checksums, or cover
every historic/foreign document format. The pre-2020 RRN checksum must not be
used to ALLOW newly randomized numbers: MOIS announced random allocation of
the six digits after the gender digit from October 2020.

Secret coverage is the 20 fixed ADR categories below. Prefix families are
candidates; configurable/unknown provider prefixes require supported labelled
assignments. A GCP API key is not a service-account private key, and a bearer
JWT is not its signing key. Encoded, split, or arbitrary unlabelled secrets are
not universally detectable. This is neither Presidio NER nor gateway intake.

Counts are non-overlapping *occurrences*: overlapping matches form one union,
but the same value at two positions counts twice. All matched rule IDs survive
the union. Any secret or >=5 PII occurrences blocks; otherwise PII is masked.
An optional TokenVault retains only AES-GCM ciphertext in process memory for
explicit restoration. It is not authenticated session storage or guaranteed
forensic memory erasure; close it when the caller's approved scope ends.

Primary format references (reviewed 2026-11-29):
https://m.korea.kr/briefing/policyBriefingView.do?newsId=148872723
https://www.passport.go.kr/home/kor/folder.act?menuPos=56
https://www.gangnam.go.kr/contents/center_minwon/1/view.do?mid=ID03_030109
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns
https://docs.gitlab.com/security/tokens/
https://docs.slack.dev/authentication/tokens
https://api.slack.com/messaging/webhooks
https://platform.claude.com/docs/en/manage-claude/authentication
https://learn.microsoft.com/en-us/rest/api/storageservices/Constructing-an-Account-SAS
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import date
from threading import RLock

MAX_TEXT_BYTES = 256 * 1024
MAX_VAULT_ENTRIES = 1024
_FAILURE = "SENSITIVE_INSPECTION_FAILED"
_TOKEN = re.compile(r"\[PII_[A-Z]+_[1-9][0-9]{0,8}\]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

SECRET_RULE_NAMES = {
    "SEC-01": "AWS Access Key",
    "SEC-02": "AWS Secret Key",
    "SEC-03": "GCP Service Account Key",
    "SEC-04": "Azure SAS Token",
    "SEC-05": "OpenAI API Key",
    "SEC-06": "Anthropic Key",
    "SEC-07": "HuggingFace Token",
    "SEC-08": "Cohere Key",
    "SEC-09": "RSA Private Key",
    "SEC-10": "OpenSSH Key",
    "SEC-11": "PGP Private Key",
    "SEC-12": "GitHub PAT",
    "SEC-13": "GitLab Token",
    "SEC-14": "Slack Webhook URL",
    "SEC-15": "Slack Bot Token",
    "SEC-16": "JDBC Connection String",
    "SEC-17": "PostgreSQL Password",
    "SEC-18": "Redis Auth",
    "SEC-19": "JWT Signing Key",
    "SEC-20": "일반 password 문자열",
}


class SensitiveInspectionError(ValueError):
    """A fixed failure that never includes rejected content or a mapping."""

    def __init__(self):
        super().__init__(_FAILURE)


def _bytes(text: str) -> bytes:
    if type(text) is not str or len(text) > MAX_TEXT_BYTES:
        raise SensitiveInspectionError
    try:
        raw = text.encode("utf-8", "strict")
    except UnicodeError:
        raise SensitiveInspectionError from None
    if len(raw) > MAX_TEXT_BYTES or _CONTROL.search(text):
        raise SensitiveInspectionError
    return raw


class TokenVault:
    """Optional finite in-memory AES-GCM map; no automatic restoration or I/O.

    The random key is owned by this object only. AAD binds each ciphertext to
    its token. Repeated values receive distinct tokens. Creating this optional
    object fails closed if the already installed cryptography is unavailable;
    the deterministic inspector does not require that import by default.
    """

    def __init__(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        except Exception:  # noqa: BLE001 - Never reflect library or content details.
            raise SensitiveInspectionError from None
        self._entries: dict[str, tuple[bytes, bytes]] = {}
        self._counter = 0
        self._lock = RLock()

    def __repr__(self):
        return "<TokenVault ephemeral>"

    def _mask(self, text: str, spans: list[_Span]) -> str:
        with self._lock:
            if self._cipher is None or len(self._entries) + len(spans) > MAX_VAULT_ENTRIES:
                raise SensitiveInspectionError
            counter = self._counter
            pending = {}
            replacements = []
            try:
                for span in spans:
                    while True:
                        counter += 1
                        token = f"[PII_{span.token_type}_{counter}]"
                        if token not in text and token not in self._entries:
                            break
                    nonce = secrets.token_bytes(12)
                    encrypted = self._cipher.encrypt(
                        nonce, text[span.start:span.end].encode("utf-8"), token.encode("ascii")
                    )
                    pending[token] = (nonce, encrypted)
                    replacements.append(token)
                masked = _replace(text, spans, replacements)
            except Exception:  # noqa: BLE001 - Transaction commits no partial mapping on failure.
                raise SensitiveInspectionError from None
            self._entries.update(pending)
            self._counter = counter
            return masked

    def restore(self, text: str) -> str:
        """Return plaintext only on this explicit call with this live vault.

        Unknown tokens or closed vaults fail closed. Callers remain responsible
        for authorization and output handling; this method performs no logging.
        """
        _bytes(text)
        with self._lock:
            if self._cipher is None:
                raise SensitiveInspectionError
            try:
                def decrypt(match):
                    token = match.group()
                    nonce, encrypted = self._entries[token]
                    return self._cipher.decrypt(
                        nonce, encrypted, token.encode("ascii")
                    ).decode("utf-8", "strict")

                restored = _TOKEN.sub(decrypt, text)
                _bytes(restored)
                return restored
            except Exception:  # noqa: BLE001 - No unknown-token/value reflection.
                raise SensitiveInspectionError from None

    def close(self) -> None:
        """Drop this object's references; Python memory erasure is not guaranteed."""
        with self._lock:
            self._entries.clear()
            self._cipher = None

    def __enter__(self):
        return self

    def __exit__(self, *_exception):
        self.close()


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    rule_id: str
    token_type: str = ""


def _compile(pattern: str, flags=re.IGNORECASE):
    return re.compile(pattern, flags)


def _assignment(keys: str):
    # Bounded nonempty quoted or unquoted values; exact key prevents matching
    # e.g. password_count, password_sha256, or jwt_signing_key_status metadata.
    return _compile(
        rf"(?<![\w])(?:{keys})[\"']?\s*[:=]\s*"
        r"(?P<value>\"[^\"\r\n]{1,512}\"|'[^'\r\n]{1,512}'|[^\s,;\"'{}\[\]]{1,512})"
    )


_SECRET_PATTERNS = (
    ("SEC-01", _compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])", 0)),
    ("SEC-02", _assignment(r"aws_secret_access_key|aws_secret_key")),
    ("SEC-03", _compile(
        r"\"type\"\s*:\s*\"service_account\"[^\x00]{0,8192}?\"private_key\"\s*:\s*\"[^\"]+\"|"
        r"\"private_key\"\s*:\s*\"[^\"]+\"[^\x00]{0,8192}?\"type\"\s*:\s*\"service_account\""
    )),
    ("SEC-03", _assignment(r"gcp_service_account_key|google_service_account_private_key")),
    ("SEC-05", _compile(r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])")),
    ("SEC-05", _assignment(r"openai_api_key")),
    ("SEC-06", _compile(r"(?<![A-Za-z0-9_-])sk-ant-(?:api[0-9]*-|admin[0-9]*-)?[A-Za-z0-9_-]{16,256}(?![A-Za-z0-9_-])")),
    ("SEC-06", _assignment(r"anthropic_api_key")),
    ("SEC-07", _compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,128}(?![A-Za-z0-9_])")),
    ("SEC-07", _assignment(r"huggingface_token|hf_token")),
    ("SEC-08", _assignment(r"cohere_api_key|cohere_key")),
    ("SEC-09", _compile(r"-----BEGIN RSA PRIVATE KEY-----", 0)),
    ("SEC-10", _compile(r"-----BEGIN OPENSSH PRIVATE KEY-----", 0)),
    ("SEC-11", _compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----", 0)),
    ("SEC-12", _compile(r"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{20,128}|github_pat_[A-Za-z0-9_]{20,256})(?![A-Za-z0-9_])")),
    ("SEC-12", _assignment(r"github_pat|github_token")),
    ("SEC-13", _compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{16,256}(?![A-Za-z0-9_-])")),
    ("SEC-13", _assignment(r"gitlab_token|gitlab_access_token")),
    ("SEC-14", _compile(r"https://hooks\.slack(?:-gov)?\.com/services/[A-Za-z0-9_-]{2,64}/[A-Za-z0-9_-]{2,64}/[A-Za-z0-9_-]{8,128}")),
    ("SEC-15", _compile(r"(?<![A-Za-z0-9_-])xoxb-[A-Za-z0-9-]{16,256}(?![A-Za-z0-9_-])")),
    ("SEC-16", _compile(r"\bjdbc:[A-Za-z][A-Za-z0-9_-]{0,31}:[^\s\"'<>]{1,2048}")),
    ("SEC-17", _compile(r"\bpostgres(?:ql)?://[^\s/:@\"']{1,128}:[^\s/@\"']{1,512}@[^\s\"'<>]{1,1024}")),
    ("SEC-17", _assignment(r"postgres(?:ql)?_password|pgpassword")),
    ("SEC-18", _compile(r"\bredis(?:s)?://(?:[^\s/:@\"']{0,128}:)[^\s/@\"']{1,512}@[^\s\"'<>]{1,1024}")),
    ("SEC-18", _assignment(r"redis_password|redis_auth|requirepass")),
    ("SEC-18", _compile(r"\bredis(?:-cli)?[^\r\n]{0,80}\sAUTH\s+[^\s\"'<>]{1,512}")),
    ("SEC-19", _assignment(r"jwt_signing_key|jwt_secret|jwt_secret_key")),
    ("SEC-20", _assignment(r"password|passwd|pwd|비밀번호|패스워드")),
)
_SAS_CANDIDATE = _compile(
    r"(?:https?://|(?<![\w])(?:sv|ss|sr|sp|se|sig)=)[^\s\"'<>]{1,4096}"
)
_SAS_SIGNATURE = _compile(r"(?:^|[?&;])sig=[A-Za-z0-9%+/=_-]{8,1024}(?:[&;]|$)")
_SAS_CONTEXT = _compile(r"(?:^|[?&;])(?:sv|ss|sr|sp|se|skn)=[^&;]{1,256}")
_SAS_SERVICE_BUS = _compile(r"\bSharedAccessSignature\s+[^\r\n\"'<>]{8,4096}")

_RRN = _compile(r"(?<![A-Za-z0-9])([0-9]{6})[- ]?([1-8][0-9]{6})(?![A-Za-z0-9])", 0)
_PHONE = _compile(
    r"(?<![A-Za-z0-9])(?:0(?:1[016789]|2|[3-6][1-5]|70)[ .-]?[0-9]{3,4}[ .-]?[0-9]{4}|"
    r"\+82[ .-]?(?:1[016789]|2|[3-6][1-5]|70)[ .-]?[0-9]{3,4}[ .-]?[0-9]{4})(?![A-Za-z0-9])", 0
)
_EMAIL = _compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9_-])", 0
)
_CARD = _compile(r"(?<![A-Za-z0-9])(?:[3-6][0-9]{14,15}|[3-6][0-9]{3}(?:[ -][0-9]{4}){3}|3[0-9]{3}[ -][0-9]{6}[ -][0-9]{5})(?![A-Za-z0-9])", 0)
_BANK = _compile(
    r"(?<![\w])(?:은행\s*계좌(?:번호)?|계좌(?:번호)?|bank[ _-]account(?:[ _-]number)?)"
    r"[\"']?(?:\s*[:=]\s*|\s+)[\"']?(?P<value>[0-9](?:[ -]?[0-9]){9,13})(?![0-9]|[ -][0-9])"
)
_PASSPORT = _compile(r"(?<![A-Za-z0-9])M(?:[0-9]{8}|[0-9]{3}[A-Z][0-9]{4})(?![A-Za-z0-9])", 0)
_LICENCE = _compile(
    r"(?<![\w])(?:운전면허(?:번호)?|driver_licen[cs]e(?:_number)?)"
    r"[\"']?\s*[:=]\s*[\"']?(?P<value>[0-9]{2}-[0-9]{2}-[0-9]{6}-[0-9]{2})(?![0-9])"
)


def _rrn_candidate(match) -> bool:
    dob, suffix = match.groups()
    century = 1900 if suffix[0] in "1256" else 2000
    try:
        date(century + int(dob[:2]), int(dob[2:4]), int(dob[4:6]))
    except ValueError:
        return False
    return True


def _luhn_candidate(value: str) -> bool:
    digits = [int(char) for char in value if char.isascii() and char.isdigit()]
    if len(digits) not in (15, 16) or len(set(digits)) == 1:
        return False
    total = 0
    for offset, digit in enumerate(reversed(digits)):
        if offset % 2:
            digit *= 2
            digit = digit - 9 if digit > 9 else digit
        total += digit
    return total % 10 == 0


def _pii_spans(text: str) -> list[_Span]:
    spans = []
    for match in _RRN.finditer(text):
        if _rrn_candidate(match):
            spans.append(_Span(*match.span(), "PII-001", "RRN"))
    for code, kind, pattern in (
        ("PII-002", "PHONE", _PHONE), ("PII-003", "EMAIL", _EMAIL),
        ("PII-004", "CARD", _CARD), ("PII-005", "BANK", _BANK),
        ("PII-006", "PASSPORT", _PASSPORT), ("PII-006", "LICENCE", _LICENCE),
    ):
        for match in pattern.finditer(text):
            if code == "PII-004" and not _luhn_candidate(match.group()):
                continue
            start, end = match.span("value") if "value" in match.re.groupindex else match.span()
            spans.append(_Span(start, end, code, kind))
    return spans


def _secret_spans(text: str) -> list[_Span]:
    spans = [
        _Span(*match.span(), code)
        for code, pattern in _SECRET_PATTERNS
        for match in pattern.finditer(text)
        if "value" not in match.re.groupindex or match.group("value") not in ("null", "None")
    ]
    for pattern in (_SAS_CANDIDATE, _SAS_SERVICE_BUS):
        for match in pattern.finditer(text):
            candidate = match.group().removeprefix("SharedAccessSignature ")
            if _SAS_SIGNATURE.search(candidate) and _SAS_CONTEXT.search(candidate):
                spans.append(_Span(*match.span(), "SEC-04"))
    return spans


def _merge(spans: list[_Span]) -> list[_Span]:
    merged: list[_Span] = []
    for span in sorted(spans, key=lambda row: (row.start, row.end, row.rule_id, row.token_type)):
        if merged and span.start < merged[-1].end:
            previous = merged[-1]
            label = min((previous, span), key=lambda row: (row.rule_id, row.token_type))
            merged[-1] = _Span(previous.start, max(previous.end, span.end), label.rule_id, label.token_type)
        else:
            merged.append(span)
    return merged


def _replace(text: str, spans: list[_Span], replacements: list[str]) -> str:
    chunks = []
    cursor = 0
    for span, replacement in zip(spans, replacements, strict=True):
        chunks.extend((text[cursor:span.start], replacement))
        cursor = span.end
    chunks.append(text[cursor:])
    return "".join(chunks)


def inspect_sensitive_text(text: str, *, vault: TokenVault | None = None) -> dict:
    """Return only the seven public fields; BLOCK never returns any text.

    A caller must explicitly prepare/re-fingerprint MASK content before model
    dispatch. This helper cannot silently change source facts or prepared IDs.
    Invalid input, bounds, vault, or scanner errors raise one fixed exception.
    """
    try:
        raw = _bytes(text)
        if vault is not None and type(vault) is not TokenVault:
            raise SensitiveInspectionError
        pii_matches = _pii_spans(text)
        secret_matches = _secret_spans(text)
        pii = _merge(pii_matches)
        secret_count = len(_merge(secret_matches))
        decision = "BLOCK" if secret_count or len(pii) >= 5 else "MASK" if pii else "ALLOW"
        sanitized = None
        if decision == "ALLOW":
            sanitized = text
        elif decision == "MASK":
            if vault is not None:
                sanitized = vault._mask(text, pii)
            else:
                replacements = []
                counter = 0
                for span in pii:
                    while True:
                        counter += 1
                        token = f"[PII_{span.token_type}_{counter}]"
                        if token not in text:
                            break
                    replacements.append(token)
                sanitized = _replace(text, pii, replacements)
        return {
            "decision": decision, "sanitized_text": sanitized, "pii_count": len(pii),
            "secret_count": secret_count,
            "rule_ids": sorted({span.rule_id for span in pii_matches + secret_matches}),
            "content_sha256": hashlib.sha256(raw).hexdigest(), "content_bytes": len(raw),
        }
    except SensitiveInspectionError:
        raise
    except Exception:  # noqa: BLE001 - No inspection failure permits content to pass.
        raise SensitiveInspectionError from None
