"""Binary JSON-line reader with explicit, non-content error diagnostics."""
import hashlib
import logging
import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from analyzer.evidence import RawEventEvidence, decode_json_object

LOG = logging.getLogger(__name__)
MAX_RECORD_BYTES = 1024 * 1024


@dataclass(frozen=True)
class RawJSONRecord:
    data: dict[str, Any] = field(repr=False)
    evidence: RawEventEvidence = field(repr=False)


@dataclass(frozen=True)
class RawJSONError:
    source_path: str
    byte_offset: int
    byte_length: int
    sha256: str
    reason: str
    # Private callback data only; oversized records retain a reference/hash instead.
    raw_bytes: bytes | None = field(default=None, repr=False)


ErrorHandler = Callable[[RawJSONError], None]


def report_error(error: RawJSONError, on_error: ErrorHandler | None) -> None:
    if on_error is not None:
        on_error(error)
    else:
        LOG.warning("JSON record rejected: reason=%s offset=%d bytes=%d sha256=%s",
                    error.reason, error.byte_offset, error.byte_length, error.sha256)


def stream_raw_json(file_path: Path | str, *, on_error: ErrorHandler | None = None,
                    max_record_bytes: int = MAX_RECORD_BYTES) -> Iterator[RawJSONRecord]:
    """Read an initial-length range; don't follow rotation or manufacture bytes.

    Appends beyond its initial length are left for a later reader. File identity
    checks describe this local reader, not a guest identity or immutable store.
    Parse errors can be retained by a private DLQ callback; this is not a DLQ writer.
    """
    if type(max_record_bytes) is not int or max_record_bytes < 1:
        raise ValueError("POSITIVE_RECORD_BYTE_LIMIT_REQUIRED")
    path = Path(file_path)
    if not path.exists():
        return
    if path.is_symlink():
        raise ValueError("SYMLINK_SOURCE_REFUSED")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        initial = os.fstat(source.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError("REGULAR_JSON_SOURCE_REQUIRED")
        end = initial.st_size
        offset = 0

        def intact() -> bool:
            current = os.fstat(source.fileno())
            try:
                named = path.lstat()
            except OSError:
                return False
            return stat.S_ISREG(named.st_mode) and (current.st_dev, current.st_ino) == (named.st_dev, named.st_ino) == (
                initial.st_dev, initial.st_ino) and current.st_size >= end

        while offset < end:
            if not intact():
                report_error(RawJSONError(str(path), offset, 0, hashlib.sha256(b"").hexdigest(),
                                          "SOURCE_REPLACED_OR_TRUNCATED"), on_error)
                return
            raw = source.readline(min(max_record_bytes + 1, end - offset))
            start = offset
            digest = hashlib.sha256(raw)
            length = len(raw)
            oversized = length > max_record_bytes
            if oversized:
                last = raw
                while last and not last.endswith(b"\n") and start + length < end:
                    last = source.readline(min(65536, end - start - length))
                    digest.update(last)
                    length += len(last)
            offset += length
            if not raw or not intact():
                report_error(RawJSONError(str(path), start, length, digest.hexdigest(),
                                          "SOURCE_REPLACED_OR_TRUNCATED"), on_error)
                return
            if oversized:
                report_error(RawJSONError(str(path), start, length, digest.hexdigest(),
                                          "RECORD_BYTE_LIMIT_EXCEEDED"), on_error)
                continue
            if not raw.strip(b" \t\r\n"):
                continue
            try:
                evidence = RawEventEvidence.from_bytes(raw, source_path=str(path), byte_offset=start,
                                                       source_device=initial.st_dev,
                                                       source_inode=initial.st_ino)
                record = decode_json_object(raw)
            except (ValueError, TypeError, UnicodeError) as error:
                reason = "INVALID_UTF8" if isinstance(error, UnicodeError) else "INVALID_JSON_OBJECT"
                report_error(RawJSONError(str(path), start, length, digest.hexdigest(), reason, raw),
                             on_error)
                continue
            yield RawJSONRecord(record, evidence)
