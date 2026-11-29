"""Bounded, server-selected HS256 JWT verification, without token issuance.

RFC 8725 sections 3.1, 3.5 and 3.8-3.12 require fixed algorithms, adequate
keys and issuer/audience validation. This application profile requires all
eight claims below and a single audience; it does not implement IdP discovery,
revocation, rotation, mTLS, authorization for actions or human identity proof.
https://www.rfc-editor.org/rfc/rfc8725.html
https://www.rfc-editor.org/rfc/rfc7519.html
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

_SEGMENT = re.compile(r"[A-Za-z0-9_-]+\Z")
_CLAIMS = frozenset({"iss", "aud", "sub", "tenant_id", "roles", "iat", "nbf", "exp"})
_MAX_AUTHORIZATION = 8192
_MAX_NUMERIC_DATE = 253402300799


class GatewayAuthenticationError(ValueError):
    """A fixed public failure, carrying neither token nor key nor claims."""

    def __init__(self):
        super().__init__("GATEWAY_AUTHENTICATION_FAILED")


def _need(condition):
    if not condition:
        raise GatewayAuthenticationError()


def _text(value, maximum):
    return (type(value) is str and 0 < len(value) <= maximum and
            value == value.strip() and value.isprintable())


def _roles(value):
    return (type(value) is frozenset and 0 < len(value) <= 16 and
            all(_text(role, 80) for role in value))


def _date(value):
    return type(value) is int and 0 <= value <= _MAX_NUMERIC_DATE


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Verifier result, not a self-reported actor or an action approval."""

    subject: str
    tenant_id: str
    roles: frozenset[str]
    issuer: str
    expires_at: int

    def __post_init__(self):
        _need(_text(self.subject, 128) and _text(self.tenant_id, 128) and
              _roles(self.roles) and _text(self.issuer, 256) and _date(self.expires_at))


@dataclass(frozen=True, slots=True)
class JwtTrust:
    """Trusted host configuration only; never selected by a request or JWT."""

    issuer: str
    audience: str
    key: bytes = field(repr=False)
    allowed_roles: frozenset[str]
    max_token_lifetime_seconds: int = 3600

    def __post_init__(self):
        _need(_text(self.issuer, 256) and _text(self.audience, 256) and
              type(self.key) is bytes and len(self.key) >= 32 and
              _roles(self.allowed_roles) and type(self.max_token_lifetime_seconds) is int and
              1 <= self.max_token_lifetime_seconds <= 3600)


def _decode(segment, maximum):
    _need(type(segment) is str and 0 < len(segment) <= maximum * 2 and
          _SEGMENT.fullmatch(segment) is not None and len(segment) % 4 != 1)
    raw = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    _need(len(raw) <= maximum and
          base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == segment)
    return raw


def _object(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result)
        result[key] = value
    return result


def _reject_number(_value):
    raise GatewayAuthenticationError()


def _json(raw):
    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_object,
                       parse_constant=_reject_number)
    _need(type(value) is dict)
    return value


def _verify(authorization, trust, now):
    _need(type(trust) is JwtTrust)
    trust.__post_init__()
    _need(type(authorization) is str and len(authorization) <= _MAX_AUTHORIZATION)
    parts = authorization.split(" ")
    _need(len(parts) == 2 and parts[0].lower() == "bearer" and parts[1])
    token = parts[1]
    pieces = token.split(".")
    _need(len(pieces) == 3)
    encoded_header, encoded_claims, encoded_signature = pieces
    header = _json(_decode(encoded_header, 256))
    _need(header == {"alg": "HS256", "typ": "JWT"})
    signature = _decode(encoded_signature, 32)
    _need(len(signature) == 32)
    _need(_SEGMENT.fullmatch(encoded_claims) is not None)
    signed = (encoded_header + "." + encoded_claims).encode("ascii")
    expected = hmac.new(trust.key, signed, hashlib.sha256).digest()
    _need(hmac.compare_digest(signature, expected))
    claims = _json(_decode(encoded_claims, 4096))
    _need(set(claims) == _CLAIMS and claims["iss"] == trust.issuer and
          type(claims["iss"]) is str and claims["aud"] == trust.audience and
          type(claims["aud"]) is str and _text(claims["sub"], 128) and
          _text(claims["tenant_id"], 128))
    roles = claims["roles"]
    _need(type(roles) is list and 0 < len(roles) <= 16 and
          all(_text(role, 80) for role in roles))
    roles = frozenset(roles)
    _need(len(roles) == len(claims["roles"]) and roles <= trust.allowed_roles)
    issued, not_before, expires = (claims[key] for key in ("iat", "nbf", "exp"))
    _need(all(_date(value) for value in (issued, not_before, expires)))
    current = datetime.now(UTC) if now is None else now
    _need(type(current) is datetime and current.tzinfo is not None and current.utcoffset() is not None)
    seconds = current.timestamp()
    _need(math.isfinite(seconds) and 0 <= seconds <= _MAX_NUMERIC_DATE and
          issued <= not_before <= seconds < expires and
          0 < expires - issued <= trust.max_token_lifetime_seconds)
    return AuthenticatedPrincipal(subject=claims["sub"], tenant_id=claims["tenant_id"],
                                  roles=roles, issuer=trust.issuer, expires_at=expires)


def verify_bearer(authorization: str, trust: JwtTrust, *, now: datetime | None = None) -> AuthenticatedPrincipal:
    """Verify one compact JWS; malformed or unavailable trust always refuses.

    No clock-skew allowance, external key selector, extra claim, token issuing
    API, role alias or model/backend call is provided by this narrow profile.
    """
    try:
        return _verify(authorization, trust, now)
    except (ValueError, TypeError, OverflowError, RecursionError, AttributeError, OSError):
        pass
    # Raise outside the handler so a parser exception cannot retain plaintext
    # token bytes as the public error's chained context.
    raise GatewayAuthenticationError()
