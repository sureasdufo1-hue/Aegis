"""Source rule identities, not proof that a configured signature was loaded.

Native alert_json prints three uint32 values as a gid:sid:rev string. Bounded
zero-padded decimal components are also accepted without rewriting the raw input.
Zero is preserved only when explicitly supplied; absent SID is never invented.
The scalar-only legacy profile retains the historical gid=1/rev=1 defaults when
those keys are absent. They are compatibility choices, not native observations.
Rule authoring/custom SID allocation constraints are separate from wire values.
"""

import re
from typing import Any

_UINT32_MAX = (1 << 32) - 1
_DECIMAL = r"[0-9]{1,10}"
_COMPOUND_RULE = re.compile(rf"{_DECIMAL}:{_DECIMAL}:{_DECIMAL}")
_KEYS = ("gid", "sid", "rev")


def _uint32(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= _UINT32_MAX:
        raise ValueError("INVALID_SNORT_ID_COMPONENT")
    return value


def parse_snort_identity(record: dict[str, Any]) -> tuple[int, int, int]:
    """Resolve native/legacy fields without masking bad or conflicting values.

    A present native rule must be valid even when scalar fields are usable. Each
    present scalar must independently be a uint32 and agree with the compound ID.
    Error codes never include original field content. This validates syntax and
    consistency; it does not attest origin, signature validity or runtime gates.
    """
    if "rule" in record:
        value = record["rule"]
        if type(value) is not str or _COMPOUND_RULE.fullmatch(value) is None:
            raise ValueError("INVALID_SNORT_RULE_ID")
        gid, sid, rev = (_uint32(int(part)) for part in value.split(":"))
        identity = (gid, sid, rev)
        for key, component in zip(_KEYS, identity):
            if key in record and _uint32(record[key]) != component:
                raise ValueError("SNORT_RULE_ID_MISMATCH")
        return identity

    if "sid" not in record:
        raise ValueError("SNORT_RULE_ID_REQUIRED")
    return (_uint32(record.get("gid", 1)), _uint32(record["sid"]),
            _uint32(record.get("rev", 1)))
