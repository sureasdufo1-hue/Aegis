"""Safe numeric timings for one native response; never model or SLA approval.

Only six Ollama counters and three explicit caller measurements are selected.
Original duration integers are nanoseconds; missing/null remains unknown.
Supplied zero is retained and converts to 0.0 ms. A token rate needs a known
count and a positive duration (a known zero count yields a zero rate).

The pinned 0.33.3 API declares these fields in api/types.go, Metrics:
https://raw.githubusercontent.com/ollama/ollama/v0.33.3/api/types.go
Nanosecond units are documented at https://docs.ollama.com/api/generate .
No response text, model name, context token IDs, prompt, or arbitrary field is
retained. Client intervals are caller measurements, not native stage counters;
the owned transport records its more precise boundary outside this DTO.
"""

from __future__ import annotations

import math

SCHEMA_VERSION = 1
SCOPE = "SINGLE_LOCAL_NATIVE_GENERATION_TIMING_ONLY"
MAX_DURATION_NS = 2**63 - 1
MAX_TOKEN_COUNT = 2**31 - 1
MAX_CLIENT_MS = 86_400_000.0
NATIVE_FIELDS = (
    "total_duration", "load_duration", "prompt_eval_count", "prompt_eval_duration",
    "eval_count", "eval_duration",
)
CLIENT_FIELDS = ("client_request_ms", "identity_before_ms", "identity_after_ms")
_DURATION_FIELDS = ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration")
_TOP_FIELDS = {
    "schema_version", "scope", "status", "native", "derived", "client", "units",
    "measurement_boundaries", "limitations",
}
_INVALID_FIELDS = frozenset({
    "NATIVE_RESPONSE", "PERFORMANCE_DTO",
    *("NATIVE_" + field.upper() for field in NATIVE_FIELDS),
    *(field.upper() for field in CLIENT_FIELDS),
})


class NativePerformanceError(ValueError):
    """Fixed content-free failure; field names come only from this enum."""

    def __init__(self, *invalid_fields):
        self.invalid_fields = tuple(dict.fromkeys(
            field if type(field) is str and field in _INVALID_FIELDS else "PERFORMANCE_DTO"
            for field in invalid_fields
        )) or ("PERFORMANCE_DTO",)
        super().__init__("NATIVE_PERFORMANCE_METADATA_INVALID")


def _milliseconds(value):
    return None if value is None else value / 1_000_000.0


def _rate(count, duration):
    return None if count is None or duration is None or duration <= 0 else count * 1_000_000_000.0 / duration


def native_performance(native, *, client_request_ms=None, identity_before_ms=None,
                       identity_after_ms=None):
    """Project strictly bounded counters; malformed values never become zero.

    Native durations are exact int 0..2**63-1; counts are exact int 0..2**31-1.
    Caller milliseconds are finite int/float 0..one day, excluding bool.
    Availability describes metadata only. It is unrelated to runtime identity,
    source admission, output quality, end-to-end latency, or acceptance gates.
    """
    if type(native) is not dict:
        raise NativePerformanceError("NATIVE_RESPONSE")
    selected = {}
    invalid = []
    for field in NATIVE_FIELDS:
        value = native.get(field)
        maximum = MAX_DURATION_NS if field in _DURATION_FIELDS else MAX_TOKEN_COUNT
        if value is not None and (type(value) is not int or not 0 <= value <= maximum):
            invalid.append("NATIVE_" + field.upper())
        selected[field] = value
    client = {
        "client_request_ms": client_request_ms, "identity_before_ms": identity_before_ms,
        "identity_after_ms": identity_after_ms,
    }
    for field, value in client.items():
        if value is not None and (
            type(value) not in (int, float) or not 0 <= value <= MAX_CLIENT_MS or not math.isfinite(value)
        ):
            invalid.append(field.upper())
    if invalid:
        raise NativePerformanceError(*invalid)
    client = {field: None if value is None else float(value) for field, value in client.items()}
    complete = all(value is not None for value in selected.values())
    provided = any(value is not None for value in (*selected.values(), *client.values()))
    return {
        "schema_version": SCHEMA_VERSION, "scope": SCOPE,
        "status": "AVAILABLE" if complete else "PARTIAL" if provided else "UNAVAILABLE",
        "native": selected,
        "derived": {
            "total_ms": _milliseconds(selected["total_duration"]),
            "load_ms": _milliseconds(selected["load_duration"]),
            "prompt_eval_ms": _milliseconds(selected["prompt_eval_duration"]),
            "eval_ms": _milliseconds(selected["eval_duration"]),
            "prompt_tokens_per_second": _rate(selected["prompt_eval_count"], selected["prompt_eval_duration"]),
            "eval_tokens_per_second": _rate(selected["eval_count"], selected["eval_duration"]),
        },
        "client": client,
        "units": {
            "native_duration": "nanoseconds", "native_count": "tokens",
            "derived_duration": "milliseconds", "client_duration": "milliseconds",
            "rate": "tokens_per_second",
        },
        "measurement_boundaries": {
            "native": "OLLAMA_REPORTED_STAGES_NOT_CLIENT_WALL_CLOCK",
            "client_request_ms": "CALLER_MEASURED_REQUEST_INTERVAL_EXCLUDES_SEPARATE_IDENTITY_CHECKS",
            "identity_before_ms": "CALLER_MEASURED_PRE_REQUEST_IDENTITY_CHECK_ONLY",
            "identity_after_ms": "CALLER_MEASURED_POST_REQUEST_IDENTITY_CHECK_ONLY",
        },
        "limitations": [
            "SINGLE_GENERATION_NOT_END_TO_END_SLA",
            "METADATA_AVAILABILITY_NOT_PERFORMANCE_ACCEPTANCE",
            "NO_MODEL_QUALITY_SOURCE_OR_ACTION_APPROVAL",
        ],
    }


def validate_native_performance(value):
    """Strictly rederive a supplied DTO and return a fresh safe copy.

    No caller-provided extra keys, text, calculated rates, units, or status are
    copied through. Recomputed equality is necessary after structural checks;
    bool is never accepted as the schema version or as a numeric measurement.
    """
    if (type(value) is not dict or set(value) != _TOP_FIELDS or
            type(value.get("schema_version")) is not int or value["schema_version"] != SCHEMA_VERSION or
            type(value.get("native")) is not dict or set(value["native"]) != set(NATIVE_FIELDS) or
            type(value.get("client")) is not dict or set(value["client"]) != set(CLIENT_FIELDS)):
        raise NativePerformanceError("PERFORMANCE_DTO")
    expected = native_performance(value["native"], **value["client"])
    # Python equates bool with 0/1, so inspect numeric derived leaves before
    # equality rather than accidentally accepting True as a measured 1.0.
    derived = value.get("derived")
    if (type(derived) is not dict or set(derived) != set(expected["derived"]) or
            any(item is not None and (type(item) not in (int, float) or not 0 <= item <= 1e24 or
                                      not math.isfinite(item)) for item in derived.values())):
        raise NativePerformanceError("PERFORMANCE_DTO")
    if (type(value.get("scope")) is not str or type(value.get("status")) is not str or
            any(type(value.get(field)) is not dict or set(value[field]) != set(expected[field]) or
                any(type(item) is not str for item in value[field].values())
                for field in ("units", "measurement_boundaries")) or
            type(value.get("limitations")) is not list or
            any(type(item) is not str for item in value["limitations"])):
        raise NativePerformanceError("PERFORMANCE_DTO")
    if value != expected:
        raise NativePerformanceError("PERFORMANCE_DTO")
    return expected
