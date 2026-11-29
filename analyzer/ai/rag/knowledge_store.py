"""Explicit reviewed knowledge admission; no filesystem discovery or approval.

Admissions come from a trusted caller's already reviewed decision. Metadata
does not authenticate a reviewer. Defaults admit nothing. Every search rechecks
time/access and original bytes; cached chunks never authorize changed sources.
"""
import hashlib
import os
import re
import stat
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator, model_validator

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text

MAX_DOCUMENT_BYTES = 262144
MAX_ADMISSIONS = 16
MAX_TOTAL_BYTES = 2 * 1024**2
MAX_CHUNKS = 128
MAX_CHUNK_CHARS = 16384


class KnowledgeAdmission(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    document_id: StrictStr = Field(pattern=r"^[a-z][a-z0-9-]{0,79}$")
    source_root: Literal["playbooks", "detection"]
    relative_path: StrictStr
    byte_length: int = Field(ge=1, le=MAX_DOCUMENT_BYTES, strict=True)
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    source_version: StrictStr = Field(min_length=1, max_length=128)
    review_status: Literal["CANDIDATE", "APPROVED", "REJECTED"] = "CANDIDATE"
    reviewed_by: StrictStr | None = Field(default=None, max_length=256)
    review_reference: StrictStr | None = Field(default=None, max_length=256)
    reviewed_at: datetime | None = None
    valid_from: datetime
    valid_until: datetime
    access_scopes: tuple[StrictStr, ...] = ()

    @field_validator("relative_path")
    @classmethod
    def relative_markdown_only(cls, value: str) -> str:
        parts = PurePosixPath(value).parts
        if (not value or "\\" in value or ":" in value or value.startswith("/") or
                not value.endswith(".md") or not parts or any(part in (".", "..") for part in value.split("/")) or
                len(value) > 240 or not all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts)):
            raise ValueError("KNOWLEDGE_RELATIVE_MARKDOWN_REQUIRED")
        return value

    @field_validator("reviewed_at", "valid_from", "valid_until")
    @classmethod
    def aware_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("KNOWLEDGE_TIMEZONE_REQUIRED")
        return value

    @model_validator(mode="after")
    def consistent_window(self):
        if self.valid_from >= self.valid_until:
            raise ValueError("KNOWLEDGE_VALIDITY_WINDOW_REQUIRED")
        if (len(self.access_scopes) > 16 or len(set(self.access_scopes)) != len(self.access_scopes) or
                any(not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", item) for item in self.access_scopes)):
            raise ValueError("KNOWLEDGE_ACCESS_SCOPE_INVALID")
        for value in (self.source_version, self.reviewed_by, self.review_reference):
            if value is not None and (not value.strip() or bounded_analysis_text(value, max_chars=256) == WITHHELD_TEXT):
                raise ValueError("KNOWLEDGE_REVIEW_METADATA_UNAVAILABLE")
        return self


class KnowledgeChunk(BaseModel):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    chunk_id: str
    document_title: str
    file_path: str = Field(description="Logical reviewed relative reference, never a private filesystem path")
    content: str
    sha256: str = Field(description="SHA-256 of complete original source bytes, not normalized text or chunk")
    keywords: tuple[str, ...] = ()
    source_version: str | None = None
    review_reference: str | None = None
    valid_until: datetime | None = None


def _identity(value: os.stat_result) -> tuple:
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _cross_api_identity(value: os.stat_result) -> tuple:
    # Windows lstat/fstat can report different ctime meanings for one unchanged
    # inode. Each API's full identity (including ctime) stays checked separately.
    identity = _identity(value)
    return identity[:-1] if os.name == "nt" else identity


class KnowledgeStore:
    def __init__(self, playbooks_dir: Path | None = None, docs_dir: Path | None = None, *,
                 admissions: Sequence[KnowledgeAdmission] = (), access_scope: str | None = None,
                 clock: Callable[[], datetime] | None = None, load_initial: bool = True):
        self.playbooks_dir = Path(playbooks_dir) if playbooks_dir is not None else Path("playbooks")
        self.docs_dir = Path(docs_dir) if docs_dir is not None else Path("docs/06-detection")
        if (not isinstance(admissions, (tuple, list)) or len(admissions) > MAX_ADMISSIONS or
                not all(type(item) is KnowledgeAdmission for item in admissions) or
                len({item.document_id for item in admissions}) != len(admissions) or
                len({(item.source_root, item.relative_path) for item in admissions}) != len(admissions)):
            raise ValueError("EXPLICIT_UNIQUE_KNOWLEDGE_ADMISSIONS_REQUIRED")
        if access_scope is not None and (type(access_scope) is not str or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", access_scope)):
            raise ValueError("KNOWLEDGE_ACCESS_SCOPE_INVALID")
        if type(load_initial) is not bool:
            raise ValueError("KNOWLEDGE_INITIAL_LOAD_FLAG_INVALID")
        self._admissions = tuple(admissions)
        self.access_scope = access_scope
        self._clock = clock or (lambda: datetime.now(UTC))
        self._chunks: tuple[KnowledgeChunk, ...] = ()
        self.rejections: dict[str, str] = {}
        self._load_initial, self._index_load_attempted = load_initial, False
        if load_initial:
            self._load_and_index()

    def _eligible(self, item: KnowledgeAdmission, now: datetime) -> bool:
        return (item.review_status == "APPROVED" and bool(item.reviewed_by and item.review_reference) and
                item.reviewed_at is not None and item.reviewed_at <= now and
                item.valid_from <= now < item.valid_until and self.access_scope is not None and
                self.access_scope in item.access_scopes)

    def _read(self, item: KnowledgeAdmission) -> bytes:
        root = (self.playbooks_dir if item.source_root == "playbooks" else self.docs_dir).resolve(strict=True)
        path = root
        parts = PurePosixPath(item.relative_path).parts
        for index, component in enumerate(parts):
            path = path / component
            observed = path.lstat()
            if stat.S_ISLNK(observed.st_mode) or getattr(observed, "st_file_attributes", 0) & 0x400:
                raise ValueError("KNOWLEDGE_SYMLINK_OR_REPARSE_UNAVAILABLE")
            if index < len(parts) - 1 and not stat.S_ISDIR(observed.st_mode):
                raise ValueError("KNOWLEDGE_PARENT_UNAVAILABLE")
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size != item.byte_length:
            raise ValueError("KNOWLEDGE_SOURCE_BYTES_UNAVAILABLE")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if _cross_api_identity(opened) != _cross_api_identity(before):
                raise ValueError("KNOWLEDGE_SOURCE_IDENTITY_CHANGED")
            raw = stream.read(item.byte_length + 1)
            final = os.fstat(stream.fileno())
        final_path = path.lstat()
        if (_identity(opened) != _identity(final) or _identity(before) != _identity(final_path) or
                _cross_api_identity(final) != _cross_api_identity(final_path) or
                len(raw) != item.byte_length or hashlib.sha256(raw).hexdigest() != item.sha256):
            raise ValueError("KNOWLEDGE_SOURCE_BYTES_UNAVAILABLE")
        return raw

    def _load_and_index(self) -> None:
        self._index_load_attempted = True
        self._chunks, self.rejections = (), {}
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            return
        chunks, total_bytes = [], 0
        for item in self._admissions:
            if not self._eligible(item, now):
                self.rejections[item.document_id] = "KNOWLEDGE_NOT_ADMITTED_FOR_CURRENT_TIME_AND_ACCESS"
                continue
            try:
                raw = self._read(item)
                total_bytes += len(raw)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError("KNOWLEDGE_TOTAL_BYTE_BOUND")
                text = raw.decode("utf-8", "strict").replace("\r\n", "\n").replace("\r", "\n")
                match = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
                title = match.group(1).strip() if match else PurePosixPath(item.relative_path).stem
                if bounded_analysis_text(title, max_chars=256) == WITHHELD_TEXT:
                    raise ValueError("KNOWLEDGE_TITLE_UNAVAILABLE")
                document_chunks = []
                for index, section in enumerate(re.split(r"\n(?=##\s+)", text)):
                    content = section.strip()
                    if not content:
                        continue
                    if bounded_analysis_text(content, max_chars=MAX_CHUNK_CHARS) == WITHHELD_TEXT:
                        continue
                    prefix = "playbooks/" if item.source_root == "playbooks" else "docs/06-detection/"
                    document_chunks.append(KnowledgeChunk(chunk_id=f"{item.document_id}-sec{index + 1}",
                        document_title=title, file_path=prefix + item.relative_path, content=content,
                        sha256=item.sha256, source_version=item.source_version, review_reference=item.review_reference,
                        valid_until=item.valid_until,
                        keywords=tuple(sorted(set(re.findall(r"\b[A-Za-z0-9_-]{3,}\b", content.lower()))))))
                if len(chunks) + len(document_chunks) > MAX_CHUNKS:
                    raise ValueError("KNOWLEDGE_CHUNK_BOUND")
                chunks.extend(document_chunks)
            except (OSError, UnicodeError, ValueError):
                self.rejections[item.document_id] = "KNOWLEDGE_SOURCE_OR_CONTENT_UNAVAILABLE"
        finished = self._clock()
        if (not isinstance(finished, datetime) or finished.tzinfo is None or finished.utcoffset() is None or
                finished < now):
            self._chunks = ()
        else:
            self._chunks = tuple(chunk for chunk in chunks if chunk.valid_until is not None and finished < chunk.valid_until)

    @property
    def chunks(self) -> list[KnowledgeChunk]:
        self._load_and_index()
        return list(self._chunks)

    def search(self, query: str, top_k: int = 3) -> list[tuple[KnowledgeChunk, float]]:
        """Keyword overlap relevance, never confidence or evidence truth."""
        if type(query) is not str or len(query) > 4096 or type(top_k) is not int or not 1 <= top_k <= 8:
            raise ValueError("KNOWLEDGE_QUERY_BOUND_INVALID")
        self._load_and_index()
        words = set(re.findall(r"\b[A-Za-z0-9_-]{3,}\b", query.lower()))
        if not words:
            return []
        scored = [(chunk, len(words.intersection(chunk.keywords)) / len(words))
                  for chunk in self._chunks if words.intersection(chunk.keywords)]
        scored.sort(key=lambda item: (-item[1], item[0].chunk_id))
        return scored[:top_k]
