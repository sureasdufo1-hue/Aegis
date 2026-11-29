"""Opt-in, PII-only, one-use encrypted memory sessions.

No Redis, persistence, token issuance, automatic restoration or forensic memory
erasure is claimed. The HTTP caller must verify JWT signatures and recheck
authorization/audit before releasing any returned plaintext.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from analyzer.ai.dispatch_security import (
    SecurityInspectionRejected,
    inspect_model_output,
    inspect_payload_input,
)
from analyzer.ai.gateway.auth import AuthenticatedPrincipal
from analyzer.ai.sensitive_inspection import TokenVault, inspect_sensitive_text

_HASH = re.compile(r"[a-f0-9]{64}\Z")
_TOKEN = re.compile(r"\[PII_[A-Z]+_[1-9][0-9]{0,3}\]")
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
MAX_BYTES = 256 * 1024


class GatewayRestorationError(ValueError):
    def __init__(self):
        super().__init__("GATEWAY_RESTORATION_UNAVAILABLE")


def _need(value):
    if not value:
        raise GatewayRestorationError()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _uuid(value):
    _need(type(value) is str)
    parsed = uuid.UUID(value)
    _need(parsed.version == 4 and str(parsed) == value)


def _bytes(value):
    _need(type(value) is str)
    raw = value.encode("utf-8", "strict")
    _need(0 < len(raw) <= MAX_BYTES)
    return raw


def _identity(principal, now):
    _need(type(principal) is AuthenticatedPrincipal)
    principal.__post_init__()
    _need(now.timestamp() < principal.expires_at)
    return json.dumps({"issuer": principal.issuer, "subject": principal.subject,
        "tenant": principal.tenant_id, "roles": sorted(principal.roles)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True, slots=True)
class RestoreDescriptor:
    request_id: str
    input_sha256: str
    output_sha256: str
    expires_at: int


@dataclass(slots=True)
class _Session:
    owner_sha256: str
    input_sha256: str
    expires_at: datetime
    monotonic_deadline: float
    generation: str
    vault: TokenVault | None = field(repr=False)
    tokens: tuple[str, ...] = field(repr=False)
    timer: threading.Timer | None = field(default=None, repr=False)
    cipher: object | None = field(default=None, repr=False)
    nonce: bytes | None = field(default=None, repr=False)
    ciphertext: bytes | None = field(default=None, repr=False)
    output_sha256: str | None = None
    committed: bool = False
    consumed: bool = False

    def retire(self):
        if self.vault is not None:
            self.vault.close()
        self.vault, self.cipher, self.nonce, self.ciphertext = None, None, None, None
        self.tokens, self.committed, self.consumed = (), False, True


class PreparedPrompt:
    """A prepared copy; only successful context exit commits a descriptor."""

    def __init__(self, store, value, decision, tokens, request_id, input_sha256,
                 owner_sha256, principal_expires_at, generation):
        self._store, self._value, self._decision, self._tokens = store, value, decision, tokens
        self._request_id, self._input_sha256 = request_id, input_sha256
        self._owner, self._principal_expiry, self._generation = owner_sha256, principal_expires_at, generation
        self._entered = self._finished = self._closed = False

    def __repr__(self):
        return "<PreparedPrompt inspected copy>"

    def _discard(self):
        self._store._discard_generation(self._request_id, self._generation)

    @property
    def value(self):
        return self._value

    @property
    def decision(self):
        return self._decision

    @property
    def issued_tokens(self):
        return self._tokens

    @property
    def input_sha256(self):
        return self._input_sha256

    def __enter__(self):
        try:
            with self._store._lock:
                now = self._store._observe()
                _need(not self._closed and not self._entered and now.timestamp() < self._principal_expiry)
                if self._generation is not None:
                    self._store._pending(self)
                self._entered = True
            return self
        except Exception:  # noqa: BLE001 - Discard crypto and expose only a fixed public error.
            self._discard()
        raise GatewayRestorationError()

    def finish(self, masked_output):
        try:
            _need(self._entered and not self._closed and not self._finished)
            _bytes(masked_output)
            inspect_model_output(masked_output, completed=False, identity_verified=False,
                                 allowed_tokens=self.issued_tokens)
            with self._store._lock:
                now = self._store._observe()
                _need(now.timestamp() < self._principal_expiry)
                self._finished = True
                if self._generation is None:
                    return None
                entry = self._store._pending(self)
                _need(len(_TOKEN.findall(masked_output)) < 5)
                if not _TOKEN.search(masked_output):
                    self._store._drop(self._request_id)
                    self._generation = None
                    return None
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                raw = _bytes(masked_output)
                output_sha256 = _sha(raw)
                cipher, nonce = AESGCM(AESGCM.generate_key(bit_length=256)), secrets.token_bytes(12)
                aad = self._store._aad(self._request_id, entry, output_sha256)
                ciphertext = cipher.encrypt(nonce, raw, aad)
                entry.cipher, entry.nonce, entry.ciphertext = cipher, nonce, ciphertext
                entry.output_sha256 = output_sha256
                return RestoreDescriptor(self._request_id, self.input_sha256, output_sha256,
                                         int(entry.expires_at.timestamp()))
        except SecurityInspectionRejected:
            self._discard()
            raise
        except Exception:  # noqa: BLE001 - Cipher/model content must never enter error details.
            self._discard()
        raise GatewayRestorationError()

    def __exit__(self, exception_type, _exception, _traceback):
        try:
            with self._store._lock:
                if exception_type is not None or not self._finished:
                    self._discard()
                elif self._generation is not None:
                    self._store._observe()
                    entry = self._store._sessions.get(self._request_id)
                    _need(entry is not None and entry.generation == self._generation)
                    if not entry.consumed:
                        _need(entry.cipher is not None and entry.output_sha256 is not None)
                        entry.committed = True
                self._closed = True
        except Exception:  # noqa: BLE001 - Failed context exit must discard its encrypted session.
            self._closed = True
            self._discard()
            if exception_type is None:
                raise GatewayRestorationError() from None
        return False


class RestorationStore:
    """Server-selected TTL/capacity/roles; all omitted means disabled.

    Active and consumed tombstones share the hard session bound. Tombstones
    expire at the original TTL; request UUIDs are generated by the HTTP server,
    not client-selected global replay identities. Timers drop crypto references
    while idle. Closing drops references, not a forensic memory-erasure proof.
    """

    def __init__(self, *, ttl_seconds=None, max_sessions=None, allowed_roles=None, clock=None):
        enabled = any(value is not None for value in (ttl_seconds, max_sessions, allowed_roles))
        _need(not enabled or type(ttl_seconds) is int and 1 <= ttl_seconds <= 900 and
              type(max_sessions) is int and 1 <= max_sessions <= 64 and
              type(allowed_roles) is frozenset and 1 <= len(allowed_roles) <= 16 and
              all(type(role) is str and 0 < len(role) <= 80 and role == role.strip() and role.isprintable()
                  for role in allowed_roles))
        _need(clock is None or callable(clock))
        self.enabled, self._ttl, self._capacity = enabled, ttl_seconds, max_sessions
        self._allowed_roles = allowed_roles if enabled else frozenset()
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock, self._sessions, self._last_now, self._closed = threading.RLock(), {}, None, False

    def _drop(self, request_id):
        entry = self._sessions.pop(request_id, None)
        if entry is not None:
            if entry.timer is not None:
                entry.timer.cancel()
            entry.retire()

    def _observe(self):
        try:
            _need(not self._closed)
            now = self._clock()
            _need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None)
            now = now.astimezone(UTC)
            _need(self._last_now is None or now >= self._last_now)
            self._last_now = now
            for request_id, entry in tuple(self._sessions.items()):
                if now >= entry.expires_at or time.monotonic() >= entry.monotonic_deadline:
                    self._drop(request_id)
            return now
        except Exception:  # noqa: BLE001 - Clock failure closes every retained crypto reference.
            for request_id in tuple(self._sessions):
                self._drop(request_id)
        raise GatewayRestorationError()

    def _expire(self, request_id, generation):
        with self._lock:
            entry = self._sessions.get(request_id)
            if entry is not None and entry.generation == generation:
                self._drop(request_id)

    def _discard_generation(self, request_id, generation):
        with self._lock:
            entry = self._sessions.get(request_id)
            if generation is not None and entry is not None and entry.generation == generation:
                self._drop(request_id)

    def _pending(self, prepared):
        entry = self._sessions.get(prepared._request_id)
        _need(entry is not None and entry.generation == prepared._generation and not entry.consumed and
              entry.owner_sha256 == prepared._owner and entry.input_sha256 == prepared.input_sha256 and
              _sha(_bytes(prepared.value)) == entry.input_sha256)
        return entry

    @staticmethod
    def _aad(request_id, entry, output_sha256):
        # owner_sha256 commits to exact issuer/sub/tenant/roles without keeping
        # those potentially identifying strings in the retained session object.
        return json.dumps({"request_id": request_id, "owner_sha256": entry.owner_sha256,
            "input_sha256": entry.input_sha256, "output_sha256": output_sha256,
            "expires_at": entry.expires_at.isoformat()}, sort_keys=True,
            separators=(",", ":")).encode("ascii")

    def prepare(self, principal, request_id, original_text):
        vault = None
        generation = None
        try:
            _uuid(request_id)
            with self._lock:
                now = self._observe()
                owner = _sha(_identity(principal, now))
                _need(request_id not in self._sessions)
            _bytes(original_text)
            value = unicodedata.normalize("NFKC", original_text).translate(_ZERO_WIDTH)
            _need("[PII_" not in value)
            try:
                inspect_payload_input({"prompt": value})
                decision, tokens = "ALLOW", ()
            except SecurityInspectionRejected as error:
                if error.audit["reason_codes"] != ["DLP_MASK_PREPARATION_REQUIRED"]:
                    raise
                vault = TokenVault()
                checked = inspect_sensitive_text(value, vault=vault)
                _need(checked["decision"] == "MASK" and checked["secret_count"] == 0 and checked["pii_count"] < 5)
                value, decision = checked["sanitized_text"], "MASK"
                inspect_payload_input({"prompt": value})
                tokens = tuple(dict.fromkeys(_TOKEN.findall(value)))
                _need(0 < len(tokens) <= 64)
            input_sha256 = _sha(_bytes(value))
            with self._lock:
                now = self._observe()
                _need(_sha(_identity(principal, now)) == owner and request_id not in self._sessions)
                if decision == "MASK" and self.enabled and principal.roles & self._allowed_roles:
                    _need(len(self._sessions) < self._capacity)
                    expires = min(now + timedelta(seconds=self._ttl),
                                  datetime.fromtimestamp(principal.expires_at, UTC)).replace(microsecond=0)
                    delay = (expires - now).total_seconds()
                    _need(delay > 0)
                    generation = str(uuid.uuid4())
                    entry = _Session(owner, input_sha256, expires, time.monotonic() + delay, generation, vault, tokens)
                    timer = threading.Timer(delay, self._expire, (request_id, generation));timer.daemon = True
                    entry.timer = timer
                    self._sessions[request_id] = entry
                    timer.start()
                    vault = None  # The bounded store now owns the encrypted map.
            result = PreparedPrompt(self, value, decision, tokens, request_id, input_sha256,
                                    owner, principal.expires_at, generation)
            if vault is not None:
                vault.close()
            return result
        except SecurityInspectionRejected:
            if vault is not None:
                vault.close()
            raise
        except Exception:  # noqa: BLE001 - No input, key or inspection-library error is reflected.
            if vault is not None:
                vault.close()
            if generation is not None:
                self._discard_generation(request_id, generation)
        raise GatewayRestorationError()

    def restore(self, principal, request_id, input_sha256, output_sha256):
        entry = None
        owned = False
        try:
            _uuid(request_id)
            with self._lock:
                now = self._observe()
                _need(self.enabled and principal.roles & self._allowed_roles)
                owner = _sha(_identity(principal, now))
                entry = self._sessions.get(request_id)
                _need(entry is not None and entry.owner_sha256 == owner)
                owned = True
                _need(not entry.consumed and entry.committed and
                      type(input_sha256) is str and _HASH.fullmatch(input_sha256) and
                      type(output_sha256) is str and _HASH.fullmatch(output_sha256) and
                      input_sha256 == entry.input_sha256 and output_sha256 == entry.output_sha256)
                raw = entry.cipher.decrypt(entry.nonce, entry.ciphertext, self._aad(request_id, entry, output_sha256))
                _need(_sha(raw) == output_sha256)
                masked = raw.decode("utf-8", "strict")
                _need(len(_TOKEN.findall(masked)) < 5)
                inspect_model_output(masked, completed=False, identity_verified=False, allowed_tokens=entry.tokens)
                restored = entry.vault.restore(masked)
                checked = inspect_sensitive_text(restored)
                _need(checked["secret_count"] == 0 and checked["pii_count"] < 5 and checked["decision"] != "BLOCK")
                finished = self._observe()
                _identity(principal, finished)
                _need(self._sessions.get(request_id) is entry and not entry.consumed and
                      finished < entry.expires_at)
                entry.retire()  # One-use even if the caller's later audit fails.
                return restored
        except Exception:  # noqa: BLE001 - Plaintext/decryption failures expose only a fixed error.
            if owned:
                with self._lock:
                    if self._sessions.get(request_id) is entry:
                        entry.retire()
        raise GatewayRestorationError()

    def discard(self, request_id):
        try:
            _uuid(request_id)
            with self._lock:
                self._drop(request_id)
            return
        except Exception:  # noqa: BLE001, S110 - Never log identifiers or sensitive internal errors.
            pass
        raise GatewayRestorationError()

    def check_release(self, principal, request_id, input_sha256, output_sha256):
        """Recheck a consumed lease after caller audit, without decrypting again.

        The caller must run this immediately before releasing plaintext. A
        consumed tombstone has no vault/key and is never made active again.
        """
        try:
            _uuid(request_id)
            with self._lock:
                now = self._observe()
                _need(self.enabled and principal.roles & self._allowed_roles)
                owner = _sha(_identity(principal, now))
                entry = self._sessions.get(request_id)
                _need(entry is not None and entry.owner_sha256 == owner and
                      entry.consumed and not entry.committed and
                      entry.vault is None and entry.cipher is None and
                      entry.nonce is None and entry.ciphertext is None and
                      type(input_sha256) is str and _HASH.fullmatch(input_sha256) and
                      type(output_sha256) is str and _HASH.fullmatch(output_sha256) and
                      input_sha256 == entry.input_sha256 and output_sha256 == entry.output_sha256 and
                      now < entry.expires_at and time.monotonic() < entry.monotonic_deadline)
                _uuid(entry.generation)
            return
        except Exception:  # noqa: BLE001, S110 - Release refusal never logs identity or plaintext.
            pass
        raise GatewayRestorationError()

    def cancel(self, principal, request_id, input_sha256, output_sha256):
        """Authenticated explicit close; foreign requests cannot delete a session."""
        try:
            _uuid(request_id)
            with self._lock:
                now = self._observe()
                _need(self.enabled and principal.roles & self._allowed_roles)
                owner = _sha(_identity(principal, now))
                entry = self._sessions.get(request_id)
                _need(entry is not None and entry.owner_sha256 == owner and
                      (entry.committed or entry.consumed) and
                      type(input_sha256) is str and _HASH.fullmatch(input_sha256) and
                      type(output_sha256) is str and _HASH.fullmatch(output_sha256) and
                      input_sha256 == entry.input_sha256 and output_sha256 == entry.output_sha256)
                self._drop(request_id)
            return
        except Exception:  # noqa: BLE001, S110 - Failed close cannot log owner or private session data.
            pass
        raise GatewayRestorationError()

    def cleanup_expired(self):
        with self._lock:
            before = len(self._sessions)
            self._observe()
            return before - len(self._sessions)

    def close(self):
        with self._lock:
            self._closed = True
            timers = [entry.timer for entry in self._sessions.values() if entry.timer is not None]
            for request_id in tuple(self._sessions):
                self._drop(request_id)
        for timer in timers:
            if timer is not threading.current_thread():
                timer.join(timeout=1)
