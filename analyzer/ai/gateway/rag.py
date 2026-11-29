"""Principal-bound ACL filtering before the existing local knowledge reader.

JWT signature verification belongs to the caller's authentication boundary.
An AuthenticatedPrincipal constructor alone is not cryptographic attestation.
This service is local keyword retrieval, not an Elasticsearch/kNN deployment.
"""
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text
from analyzer.ai.gateway.auth import AuthenticatedPrincipal
from analyzer.ai.rag.knowledge_store import MAX_ADMISSIONS, KnowledgeStore

SCORE_KIND = "KEYWORD_OVERLAP_NOT_CONFIDENCE"
MAX_EXCERPT_CHARS = 800


class GatewayRagError(ValueError):
    """Fixed errors contain neither caller text nor private source details."""


class _PrincipalExpired(GatewayRagError):
    """Internal signal; returned as the same empty access denial."""


def _text(value, maximum):
    return (type(value) is str and 0 < len(value) <= maximum and value == value.strip() and
            value.isprintable())


@dataclass(frozen=True, slots=True)
class GatewayDocumentPolicy:
    """Server-supplied exact role/tenant policy; never constructed from HTTP facts."""

    document_id: str
    tenant_id: str
    allowed_roles: frozenset[str]

    def __post_init__(self):
        if not (type(self.document_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", self.document_id) and
                _text(self.tenant_id, 128) and type(self.allowed_roles) is frozenset and
                1 <= len(self.allowed_roles) <= 16 and all(_text(role, 80) for role in self.allowed_roles)):
            raise GatewayRagError("GATEWAY_RAG_POLICY_INVALID")


def _utc_now():
    return datetime.now(UTC)


def _aware(value):
    return type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None


def _active_principal(value, now):
    # The route must obtain this type from verify_bearer; do not accept a dict
    # or a shape-compatible object as a trusted identity.
    return (type(value) is AuthenticatedPrincipal and _text(value.subject, 128) and
            _text(value.tenant_id, 128) and _text(value.issuer, 256) and
            type(value.roles) is frozenset and 1 <= len(value.roles) <= 16 and
            all(_text(role, 80) for role in value.roles) and type(value.expires_at) is int and
            0 < value.expires_at <= 253402300799 and _aware(now) and now.timestamp() < value.expires_at)


def _reply(status, documents=None):
    return {"status": status, "documents": [] if documents is None else documents, "score_kind": SCORE_KIND}


class GatewayRagService:
    """Read only selected, reviewed admissions permitted for this request.

    The source store must be deferred and never searched/indexed beforehand.
    It is not mutated or reused as an unfiltered search cache. No ACL-denied
    source is opened, indexed or scored by this service, even for a strong match.
    """

    def __init__(self, store, policies):
        if (type(store) is not KnowledgeStore or getattr(store, "_load_initial", True) is not False or
                getattr(store, "_index_load_attempted", True) is not False):
            raise GatewayRagError("GATEWAY_RAG_DEFERRED_STORE_REQUIRED")
        if policies is None:
            policies = ()
        if (type(policies) not in (tuple, list) or len(policies) > MAX_ADMISSIONS or
                any(type(policy) is not GatewayDocumentPolicy for policy in policies)):
            raise GatewayRagError("GATEWAY_RAG_POLICY_INVALID")
        known = {item.document_id for item in store._admissions}
        if (len({item.document_id for item in policies}) != len(policies) or
                any(item.document_id not in known for item in policies)):
            raise GatewayRagError("GATEWAY_RAG_POLICY_INVALID")
        self._store = store
        self._configuration = (store.playbooks_dir, store.docs_dir, store.access_scope, store._admissions)
        self._policies = {item.document_id: item for item in policies}

    def search(self, principal, query, *, top_k=3, now=None, clock=None):
        """Return safe excerpts only; no query, denied document or policy metadata.

        Missing ACL is deny. Unreviewed/expired/scope-ineligible or changed source
        is unavailable, distinct from an authorized query without matches.
        HTTP callers must pass a trusted server clock callable, not a captured
        now value. Explicit now freezes only static replay/tests for compatibility.
        Supplying both modes is invalid. Request, store and return boundaries
        re-observe the same callable and reject expiry or clock rollback.
        """
        if (now is not None and clock is not None) or (clock is not None and not callable(clock)):
            raise GatewayRagError("GATEWAY_RAG_CLOCK_INVALID")
        selected_clock = clock if clock is not None else _utc_now if now is None else lambda: now
        last_observed, principal_admitted = None, False

        def request_clock():
            nonlocal last_observed
            try:
                observed = selected_clock()
            except Exception:  # noqa: BLE001 - Clock failure reveals no provider exception or data.
                raise GatewayRagError("GATEWAY_RAG_CLOCK_UNAVAILABLE") from None
            if not _aware(observed) or last_observed is not None and observed < last_observed:
                raise GatewayRagError("GATEWAY_RAG_CLOCK_INVALID")
            last_observed = observed
            if principal_admitted and not _active_principal(principal, observed):
                raise _PrincipalExpired("GATEWAY_RAG_IDENTITY_EXPIRED")
            return observed

        try:
            started = request_clock()
        except GatewayRagError:
            return _reply("UNAVAILABLE")
        if not _active_principal(principal, started):
            return _reply("DENIED")
        principal_admitted = True
        if (type(query) is not str or not 0 < len(query) <= 4096 or not query.strip() or
                type(top_k) is not int or not 1 <= top_k <= 8):
            raise GatewayRagError("GATEWAY_RAG_QUERY_INVALID")
        try:
            query.encode("utf-8", "strict")
        except UnicodeError:
            raise GatewayRagError("GATEWAY_RAG_QUERY_INVALID") from None
        if (self._store._index_load_attempted is not False or self._configuration !=
                (self._store.playbooks_dir, self._store.docs_dir, self._store.access_scope, self._store._admissions)):
            return _reply("UNAVAILABLE")
        authorized = []
        for item in self._configuration[3]:
            policy = self._policies.get(item.document_id)
            if (policy is not None and policy.tenant_id == principal.tenant_id and
                    not policy.allowed_roles.isdisjoint(principal.roles)):
                authorized.append(item)
        if not authorized:
            return _reply("DENIED")
        eligible = [item for item in authorized if self._store._eligible(item, started)]
        if not eligible:
            return _reply("UNAVAILABLE")
        try:
            scoped = KnowledgeStore(playbooks_dir=self._configuration[0], docs_dir=self._configuration[1],
                admissions=eligible, access_scope=self._configuration[2], clock=request_clock, load_initial=False)
            results = scoped.search(query, top_k=top_k)
            if scoped.rejections:
                return _reply("UNAVAILABLE")
            documents = []
            owners = {(("playbooks/" if item.source_root == "playbooks" else "docs/06-detection/") + item.relative_path,
                       item.sha256, item.source_version): item for item in eligible}
            for chunk, score in results:
                owner = owners.get((chunk.file_path, chunk.sha256, chunk.source_version))
                if owner is None:
                    return _reply("UNAVAILABLE")
                title = bounded_analysis_text(chunk.document_title, max_chars=512)
                content = bounded_analysis_text(chunk.content, max_chars=16384)
                if title in (None, WITHHELD_TEXT) or content in (None, WITHHELD_TEXT):
                    return _reply("UNAVAILABLE")
                documents.append({"document_id": owner.document_id, "chunk_id": chunk.chunk_id, "title": title,
                    "source_reference": chunk.file_path, "source_sha256": chunk.sha256,
                    "source_version": chunk.source_version, "excerpt": content[:MAX_EXCERPT_CHARS],
                    "relevance_score": round(score, 3)})
            finished = request_clock()
            if not _aware(finished) or finished < started:
                return _reply("UNAVAILABLE")
            if not _active_principal(principal, finished):
                return _reply("DENIED")
            if any(finished >= item.valid_until for item in eligible):
                return _reply("UNAVAILABLE")
            return _reply("AVAILABLE", documents)
        except _PrincipalExpired:
            return _reply("DENIED")
        except (OSError, ValueError, TypeError, KeyError, RuntimeError):
            return _reply("UNAVAILABLE")
