"""Local byte fixtures; no model, network or knowledge approval is exercised."""
import hashlib
from pathlib import Path

import pytest
from test_ai_rag import NOW, fixture_admission

from analyzer.ai.rag.knowledge_store import KnowledgeStore

TEXT = "# Response\nIntro scanner.\n## Verify\nNmap alert bytes.\n## Decide\nRecord verdict.\n"
SECTIONS = [
    "# Response\nIntro scanner.",
    "## Verify\nNmap alert bytes.",
    "## Decide\nRecord verdict.",
]
UNICODE = "# 대응\n조사 ✓ alpha.\n## Verify\nNmap 바이트 alert.\n"


def load_document(tmp_path: Path, raw: bytes) -> KnowledgeStore:
    books = tmp_path / "books"
    books.mkdir()
    (books / "guide.md").write_bytes(raw)
    admissions = (fixture_admission('guide.md', raw),) if raw else ()
    return KnowledgeStore(playbooks_dir=books, docs_dir=tmp_path / "no-documents",
                          admissions=admissions, access_scope='unit-test', clock=lambda: NOW)


@pytest.mark.parametrize(
    "raw,title,sections",
    [
        (TEXT.encode(), "Response", SECTIONS),
        (TEXT.replace("\n", "\r\n").encode(), "Response", SECTIONS),
        (TEXT.replace("\n", "\r").encode(), "Response", SECTIONS),
        (
            b"# Response\r\nIntro scanner.\r## Verify\nNmap alert bytes.\r\n## Decide\rRecord verdict.\n",
            "Response",
            SECTIONS,
        ),
        (
            UNICODE.encode(),
            "대응",
            ["# 대응\n조사 ✓ alpha.", "## Verify\nNmap 바이트 alert."],
        ),
        (
            UNICODE.replace("\n", "\r\n").encode(),
            "대응",
            ["# 대응\n조사 ✓ alpha.", "## Verify\nNmap 바이트 alert."],
        ),
        (
            b"\xef\xbb\xbf" + TEXT.replace("\n", "\r\n").encode(),
            "guide",
            ["\ufeff# Response\nIntro scanner.", *SECTIONS[1:]],
        ),
    ],
    ids=("lf", "crlf", "cr", "mixed-newlines", "unicode-lf", "unicode-crlf", "utf8-bom-crlf"),
)
def test_source_digest_matches_original_document_bytes(tmp_path, raw, title, sections):
    store = load_document(tmp_path, raw)

    assert [chunk.content for chunk in store.chunks] == sections
    assert [chunk.chunk_id for chunk in store.chunks] == [
        f"guide-sec{index + 1}" for index in range(len(sections))
    ]
    assert {chunk.document_title for chunk in store.chunks} == {title}
    assert {chunk.sha256 for chunk in store.chunks} == {hashlib.sha256(raw).hexdigest()}


def test_newline_only_change_updates_digest_without_changing_search(tmp_path):
    lf_dir = tmp_path / "lf"
    crlf_dir = tmp_path / "crlf"
    lf_dir.mkdir()
    crlf_dir.mkdir()
    lf = load_document(lf_dir, TEXT.encode())
    crlf = load_document(crlf_dir, TEXT.replace("\n", "\r\n").encode())

    assert [chunk.content for chunk in lf.chunks] == [chunk.content for chunk in crlf.chunks]
    assert [set(chunk.keywords) for chunk in lf.chunks] == [
        set(chunk.keywords) for chunk in crlf.chunks
    ]
    assert lf.chunks[0].sha256 != crlf.chunks[0].sha256
    assert [(chunk.chunk_id, score) for chunk, score in lf.search("nmap alert")] == [
        ("guide-sec2", 1.0)
    ]
    assert [(chunk.chunk_id, score) for chunk, score in crlf.search("nmap alert")] == [
        ("guide-sec2", 1.0)
    ]


def test_sha_is_for_whole_document_not_each_normalized_chunk(tmp_path):
    raw = b"# Full document\r\nfirst text\r\n## Second\r\nother content\r\n"
    store = load_document(tmp_path, raw)

    assert len(store.chunks) == 2
    assert len({chunk.content for chunk in store.chunks}) == 2
    assert {chunk.sha256 for chunk in store.chunks} == {hashlib.sha256(raw).hexdigest()}
    assert all(
        chunk.sha256 != hashlib.sha256(chunk.content.encode()).hexdigest()
        for chunk in store.chunks
    )


@pytest.mark.parametrize("raw", [b"", b"\r\n\t \r", b" \n\n"])
def test_empty_or_whitespace_document_remains_unindexed(tmp_path, raw):
    store = load_document(tmp_path, raw)

    assert store.chunks == []
    assert store.search("nmap alert") == []


def test_invalid_utf8_skips_only_that_document(tmp_path):
    books = tmp_path / "books"
    books.mkdir()
    (books / "invalid.md").write_bytes(b"# Invalid\n\xff\xfe")
    valid = b"# Valid\nNmap alert.\n"
    (books / "valid.md").write_bytes(valid)

    store = KnowledgeStore(playbooks_dir=books, docs_dir=tmp_path / "absent", access_scope='unit-test', clock=lambda: NOW,
        admissions=(fixture_admission('invalid.md', b"# Invalid\n\xff\xfe"), fixture_admission('valid.md', valid)))

    assert [chunk.chunk_id for chunk in store.chunks] == ["valid-sec1"]
    assert store.chunks[0].sha256 == hashlib.sha256(valid).hexdigest()


def test_read_error_skips_only_unreadable_document(tmp_path, monkeypatch):
    books = tmp_path / "books"
    books.mkdir()
    unreadable = books / "unreadable.md"
    unreadable.write_bytes(b"# Unreadable\nNot indexed.\n")
    (books / "valid.md").write_bytes(b"# Valid\nNmap alert.\n")
    admissions = (fixture_admission('unreadable.md', b"# Unreadable\nNot indexed.\n"),
                  fixture_admission('valid.md', b"# Valid\nNmap alert.\n"))
    original_open = Path.open

    def denied_open(path, *args, **kwargs):
        if path == unreadable:
            raise PermissionError("Deliberate local fixture read denial")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied_open)

    store = KnowledgeStore(playbooks_dir=books, docs_dir=tmp_path / "absent", admissions=admissions,
                           access_scope='unit-test', clock=lambda: NOW)

    assert [chunk.chunk_id for chunk in store.chunks] == ["valid-sec1"]


def test_markdown_directory_is_not_indexed_as_a_file(tmp_path):
    books = tmp_path / "books"
    books.mkdir()
    (books / "directory.md").mkdir()
    (books / "valid.md").write_bytes(b"# Valid\nNmap alert.\n")

    store = KnowledgeStore(playbooks_dir=books, docs_dir=tmp_path / "absent", access_scope='unit-test', clock=lambda: NOW,
        admissions=(fixture_admission('directory.md', b'x'), fixture_admission('valid.md', b"# Valid\nNmap alert.\n")))

    assert [chunk.chunk_id for chunk in store.chunks] == ["valid-sec1"]


def test_missing_knowledge_directories_remain_empty(tmp_path):
    store = KnowledgeStore(
        playbooks_dir=tmp_path / "absent-books", docs_dir=tmp_path / "absent-documents"
    )

    assert store.chunks == []
    assert store.search("nmap") == []


def test_repository_documents_are_not_approved_by_presence_or_a_local_hash():
    """Actual repository sources receive no invented review or approval here."""
    root = Path(__file__).resolve().parents[1]
    books = root / "playbooks"
    documents = root / "docs/06-detection"
    paths = sorted([*books.glob("*.md"), *documents.glob("*.md")])
    store = KnowledgeStore(playbooks_dir=books, docs_dir=documents)

    assert paths
    assert store.chunks == [] and store.search('nmap alert') == []
