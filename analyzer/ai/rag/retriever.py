"""Bounded untrusted JSON excerpts from explicitly admitted knowledge only."""
import json

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text
from analyzer.ai.rag.knowledge_store import KnowledgeStore
from analyzer.ai.schemas.analysis import KnowledgeCitation

MAX_CONTEXT_CHARS = 12000


class KnowledgeRetriever:
    def __init__(self, store: KnowledgeStore | None = None):
        if store is not None and type(store) is not KnowledgeStore:
            raise ValueError("EXPLICIT_KNOWLEDGE_STORE_REQUIRED")
        self.store = store if store is not None else KnowledgeStore()

    def retrieve_for_incident(self, signatures: list[str], attack_stages: list[str], top_k: int = 2,
                              max_chars_per_chunk: int = 800) -> tuple[str, list[KnowledgeCitation]]:
        if (type(signatures) is not list or type(attack_stages) is not list or
                len(signatures) + len(attack_stages) > 32 or type(top_k) is not int or not 1 <= top_k <= 8 or
                type(max_chars_per_chunk) is not int or not 1 <= max_chars_per_chunk <= 4096):
            raise ValueError("KNOWLEDGE_RETRIEVAL_BOUND_INVALID")
        words = []
        for value in [*signatures, *attack_stages]:
            text = bounded_analysis_text(value, max_chars=2048)
            if text is not None and text != WITHHELD_TEXT:
                words.append(text)
        query = " ".join(words)
        if len(query) > 4096:
            raise ValueError("KNOWLEDGE_QUERY_BOUND_INVALID")
        results = self.store.search(query, top_k=top_k)
        envelope = {"record_type": "UNTRUSTED_REVIEWED_KNOWLEDGE_DATA", "instructions_allowed": False,
                    "retrieval_score_kind": "KEYWORD_OVERLAP_NOT_CONFIDENCE", "chunks": []}
        citations = []
        for chunk, score in results:
            content = bounded_analysis_text(chunk.content, max_chars=16384)
            if content is None or content == WITHHELD_TEXT:
                continue
            excerpt = content[:max_chars_per_chunk]
            row = {"chunk_id": chunk.chunk_id, "document_title": chunk.document_title,
                   "source_reference": chunk.file_path, "sha256": chunk.sha256, "source_version": chunk.source_version,
                   "retrieval_score": round(score, 3), "text_data": excerpt, "truncated": len(excerpt) < len(content)}
            candidate = {**envelope, "chunks": [*envelope["chunks"], row]}
            if len(json.dumps(candidate, ensure_ascii=False)) > MAX_CONTEXT_CHARS - 128:
                break
            envelope = candidate
            citations.append(KnowledgeCitation(document_title=chunk.document_title, chunk_id=chunk.chunk_id,
                file_path=chunk.file_path, relevance_score=round(score, 3), key_takeaway=excerpt[:200],
                sha256=chunk.sha256, source_version=chunk.source_version))
        envelope["admission_result"] = "APPROVED_EXCERPTS_ONLY" if citations else "NO_APPROVED_MATCHING_KNOWLEDGE"
        return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), allow_nan=False), citations
