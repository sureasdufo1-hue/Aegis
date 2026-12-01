"""Private input evidence, separate from normalized values and runtime attestation."""
import hashlib
import json
import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("NONFINITE_JSON_NUMBER")
    return number


def _nonfinite(value: str) -> Any:
    raise ValueError("NONFINITE_JSON_NUMBER")


def decode_json_object(raw: bytes) -> dict[str, Any]:
    """Strict UTF-8/JSON interpretation; original bytes must be retained separately."""
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                       parse_float=_finite_float, parse_constant=_nonfinite)
    if not isinstance(value, dict):
        raise TypeError("JSON_OBJECT_REQUIRED")
    return value


def same_json_values(left: Any, right: Any) -> bool:
    """Do not equate bool/int or int/rounded float when binding supplied evidence."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_json_values(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(same_json_values(a, b) for a, b in zip(left, right))
    return left == right


class RawEventEvidence(BaseModel):
    """Exact reader input, including line framing; not proof of its upstream origin.

    This envelope is excluded from normal alert serialization. An explicit export
    is for a caller that has already enforced access and the approved PII policy;
    opting in here is not an authorization or masking control.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    original: StrictStr = Field(repr=False, exclude=True)
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    byte_length: StrictInt = Field(ge=0)
    source_path: StrictStr | None = None
    byte_offset: StrictInt | None = Field(default=None, ge=0)
    source_device: StrictInt | None = Field(default=None, ge=0)
    source_inode: StrictInt | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def validate_bytes_and_reference(self) -> "RawEventEvidence":
        raw = self.original.encode("utf-8", errors="strict")
        if len(raw) != self.byte_length or hashlib.sha256(raw).hexdigest() != self.sha256:
            raise ValueError("ORIGINAL_BYTE_COMMITMENT_DIFFERS")
        if self.byte_offset is not None and not self.source_path:
            raise ValueError("SOURCE_PATH_REQUIRED_FOR_OFFSET")
        if (self.source_device is None) != (self.source_inode is None):
            raise ValueError("DEVICE_AND_INODE_MUST_BE_OBSERVED_TOGETHER")
        return self

    @classmethod
    def from_bytes(cls, raw: bytes, **reference: Any) -> "RawEventEvidence":
        return cls(original=raw.decode("utf-8", errors="strict"), byte_length=len(raw),
                   sha256=hashlib.sha256(raw).hexdigest(), **reference)

    def assert_record(self, record: dict[str, Any]) -> None:
        self.validate_bytes_and_reference()
        if not same_json_values(decode_json_object(self.original.encode("utf-8")), record):
            raise ValueError("ORIGINAL_AND_PARSED_RECORD_DIFFER")

    def model_copy(self, *, update: dict[str, Any] | None = None,
                   deep: bool = False) -> "RawEventEvidence":
        # Pydantic's normal trusted-update shortcut would skip commitment checks.
        values = {name: getattr(self, name) for name in type(self).model_fields}
        values.update(update or {})
        return type(self).model_validate(values)

    def export_evidence(self, *, include_original: bool = False) -> dict[str, Any]:
        """Internal evidence export, not an ECS document or authorization check.

        The approved schema has conflicting scalar/object raw_event_ref shapes.
        This reader does not choose a wire mapping or claim storage acceptance.
        """
        self.validate_bytes_and_reference()
        reference = self.model_dump(exclude_none=True)
        result: dict[str, Any] = {"reference": reference}
        if include_original:
            result["original"] = self.original
        return result
