"""Strict source coordinates for existing network parsers, not ECS ingestion.

No collection-time substitution or current-year inference is performed here.
Raw input remains separate from these interpreted datetime/IP values.
"""

import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

_ISO_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])"
)
_SNORT_DISPLAY = re.compile(
    r"(?P<month>[0-9]{2})/(?P<day>[0-9]{2})-"
    r"(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"\.(?P<microsecond>[0-9]{6})"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def parse_source_timestamp(value: Any) -> datetime:
    """Accept a complete timestamp with known minute-resolution UTC offset.

    This input profile deliberately rejects unknown negative-zero offsets,
    timezone-naive strings and fractions that datetime would silently truncate.
    Error messages contain fixed codes only, never source content.
    """
    if type(value) is not str or not value:
        raise ValueError("SOURCE_TIMESTAMP_REQUIRED")
    if _ISO_TIMESTAMP.fullmatch(value) is None:
        raise ValueError("INVALID_SOURCE_TIMESTAMP")
    if value.endswith(("-00:00", "-0000")):
        raise ValueError("UNKNOWN_SOURCE_OFFSET")
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ValueError("INVALID_SOURCE_TIMESTAMP") from None


def _packet_seconds(record: dict[str, Any]) -> int:
    if "seconds" not in record:
        raise ValueError("SNORT_PACKET_SECONDS_REQUIRED")
    seconds = record["seconds"]
    if type(seconds) is not int:
        raise ValueError("INVALID_SNORT_PACKET_SECONDS")
    return seconds


def parse_snort_timestamp(record: dict[str, Any]) -> datetime:
    """Read ISO input or native Snort packet seconds plus six fraction digits.

    Native alert_json seconds is packet tv_sec; the six displayed fraction
    digits are tv_usec. The year comes from that integer epoch, never today.
    Native calendar display can use a local timezone. Its fields are checked for
    plausibility, not interpreted as UTC or assigned a year. The displayed text
    remains in raw input; it does not attest the logger's timezone setting.
    """
    value = record.get("timestamp")
    if type(value) is not str or not value:
        raise ValueError("SOURCE_TIMESTAMP_REQUIRED")
    native = _SNORT_DISPLAY.fullmatch(value)
    if native is None:
        parsed = parse_source_timestamp(value)
        if "seconds" in record:
            seconds = _packet_seconds(record)
            delta = parsed - _EPOCH
            if seconds != delta.days * 86400 + delta.seconds:
                raise ValueError("SNORT_TIMESTAMP_SECONDS_MISMATCH")
        return parsed

    seconds = _packet_seconds(record)
    fraction = int(native["microsecond"])
    try:
        parsed = _EPOCH + timedelta(seconds=seconds, microseconds=fraction)
    except OverflowError:
        raise ValueError("INVALID_SNORT_PACKET_SECONDS") from None
    displayed = tuple(int(native[field]) for field in
                      ("month", "day", "hour", "minute", "second"))
    try:
        # Validation-only leap year permits any real MM/DD. UTC here is only
        # for this discarded validation object, not a source timezone inference.
        datetime(2000, *displayed, tzinfo=UTC)
    except ValueError:
        raise ValueError("INVALID_SNORT_DISPLAY") from None
    return parsed


def required_ip(record: dict[str, Any], key: str) -> str:
    """Validate a required literal IPv4/IPv6 address without rewriting its text."""
    value = record.get(key)
    if type(value) is not str or not value:
        raise ValueError("REQUIRED_NETWORK_IP")
    # Scoped addresses are not plain IP values for the downstream schema.
    if "%" in value:
        raise ValueError("INVALID_NETWORK_IP")
    try:
        ip_address(value)
    except ValueError:
        raise ValueError("INVALID_NETWORK_IP") from None
    return value


def eve_destination_ip(record: dict[str, Any]) -> str:
    """Use the legacy alias only when the canonical key is actually absent."""
    if "dest_ip" not in record:
        return required_ip(record, "dst_ip")
    primary = required_ip(record, "dest_ip")
    if "dst_ip" in record:
        alias = required_ip(record, "dst_ip")
        if ip_address(primary) != ip_address(alias):
            raise ValueError("CONFLICTING_DESTINATION_IP")
    return primary
