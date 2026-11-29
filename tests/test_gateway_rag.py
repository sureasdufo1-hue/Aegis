"""Synthetic local authorization fixtures, not JWT/native/ES/model attestation.

The HTTP boundary verifies bearer signatures. These tests exercise the typed
principal handoff, exact ACL, pre-read filtering and the existing reviewed store.
"""
import hashlib
import json
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from analyzer.ai.gateway import rag
from analyzer.ai.gateway.auth import AuthenticatedPrincipal
from analyzer.ai.gateway.rag import GatewayDocumentPolicy, GatewayRagError, GatewayRagService
from analyzer.ai.rag.knowledge_store import KnowledgeAdmission, KnowledgeStore

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)
TEXTS = {
    "public-guide": b"# Public guide\nsharedtopic ordinary local investigation.\n",
    "admin-guide": b"# Admin guide\nadminneedle sharedtopic restricted synthetic knowledge.\n",
    "other-tenant": b"# Other tenant\notherneedle sharedtopic tenant-local synthetic knowledge.\n",
}


def principal(*, tenant="tenant-a", roles=frozenset({"tier1_analyst"}), expires_at=None):
    return AuthenticatedPrincipal(subject="synthetic-analyst", tenant_id=tenant, roles=roles,
        issuer="https://issuer.example.invalid", expires_at=int((NOW + timedelta(minutes=5)).timestamp()) if expires_at is None else expires_at)


def repository(tmp_path, *, changes=None, load_initial=False, texts=None):
    texts = TEXTS if texts is None else texts
    books = tmp_path / "books"
    books.mkdir()
    admissions = []
    for name, raw in texts.items():
        (books / (name + ".md")).write_bytes(raw)
        values = {"document_id": name, "source_root": "playbooks", "relative_path": name + ".md",
            "byte_length": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "source_version": "synthetic-fixture-v1",
            "review_status": "APPROVED", "reviewed_by": "SYNTHETIC_LOCAL_REVIEW_NOT_AUTHENTICATED_APPROVAL",
            "review_reference": "UNIT-TEST-ONLY", "reviewed_at": NOW - timedelta(hours=1),
            "valid_from": NOW - timedelta(hours=1), "valid_until": NOW + timedelta(days=1),
            "access_scopes": ("gateway-fixture",)}
        values.update((changes or {}).get(name, {}))
        admissions.append(KnowledgeAdmission(**values))
    store = KnowledgeStore(playbooks_dir=books, docs_dir=tmp_path / "absent",
        admissions=admissions, access_scope="gateway-fixture", clock=lambda: NOW, load_initial=load_initial)
    return store, books


def policies():
    return (
        GatewayDocumentPolicy("public-guide", "tenant-a", frozenset({"tier1_analyst", "tier3_admin"})),
        GatewayDocumentPolicy("admin-guide", "tenant-a", frozenset({"tier3_admin"})),
        GatewayDocumentPolicy("other-tenant", "tenant-b", frozenset({"tier1_analyst", "tier3_admin"})),
    )


def observe_reads(monkeypatch):
    calls = []
    original = KnowledgeStore._read

    def counted(store, item):
        calls.append(item.document_id)
        return original(store, item)

    monkeypatch.setattr(KnowledgeStore, "_read", counted)
    return calls


def test_deferred_store_and_service_do_not_read_sources_before_identity_acl(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    GatewayRagService(store, policies())
    assert calls == [] and store._index_load_attempted is False and store._chunks == ()


def test_default_store_eager_behavior_is_preserved_but_gateway_rejects_it(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path, load_initial=True)
    assert set(calls) == set(TEXTS) and store._index_load_attempted is True
    with pytest.raises(GatewayRagError, match="^GATEWAY_RAG_DEFERRED_STORE_REQUIRED$"):
        GatewayRagService(store, policies())


def test_previously_searched_deferred_store_cannot_be_adopted_as_acl_clean(tmp_path):
    store, _ = repository(tmp_path)
    assert store.search("sharedtopic")
    with pytest.raises(GatewayRagError, match="^GATEWAY_RAG_DEFERRED_STORE_REQUIRED$"):
        GatewayRagService(store, policies())


def test_admin_match_is_excluded_before_read_or_keyword_scoring(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    service = GatewayRagService(store, policies())
    result = service.search(principal(), "adminneedle", now=NOW)
    assert result == {"status": "AVAILABLE", "documents": [], "score_kind": "KEYWORD_OVERLAP_NOT_CONFIDENCE"}
    assert calls == ["public-guide"]
    assert all(value not in json.dumps(result) for value in ("admin-guide", "other-tenant", "adminneedle", "tenant-a", "tier1_analyst"))
    assert store._chunks == () and store._index_load_attempted is False


@pytest.mark.parametrize("policy_value", [None, (), []], ids=["unconfigured", "empty-tuple", "empty-list"])
def test_missing_server_acl_denies_without_source_read(monkeypatch, tmp_path, policy_value):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    result = GatewayRagService(store, policy_value).search(principal(), "sharedtopic", now=NOW)
    assert result["status"] == "DENIED" and result["documents"] == [] and calls == []
    assert "denied_count" not in result


@pytest.mark.parametrize("actor", [principal(tenant="tenant-z"), principal(roles=frozenset({"TIER1_ANALYST"})),
    principal(roles=frozenset({"tier1"})), principal(roles=frozenset({"SOC_ANALYST"}))],
    ids=["wrong-tenant", "case-is-exact", "no-short-alias", "no-lld-alias"])
def test_no_implicit_role_or_tenant_aliases(monkeypatch, tmp_path, actor):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    result = GatewayRagService(store, policies()).search(actor, "sharedtopic", now=NOW)
    assert result["status"] == "DENIED" and result["documents"] == [] and calls == []


def test_cross_user_and_tenant_results_do_not_reuse_previously_authorized_chunks(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    service = GatewayRagService(store, policies())
    high = service.search(principal(roles=frozenset({"tier3_admin"})), "adminneedle", now=NOW)
    assert [row["document_id"] for row in high["documents"]] == ["admin-guide"]
    calls.clear()
    low = service.search(principal(), "adminneedle", now=NOW)
    assert low["documents"] == [] and calls == ["public-guide"]
    calls.clear()
    other = service.search(principal(tenant="tenant-b"), "sharedtopic", now=NOW)
    assert [row["document_id"] for row in other["documents"]] == ["other-tenant"]
    assert calls == ["other-tenant"] and store._chunks == ()


@pytest.mark.parametrize("actor", [None, {}, SimpleNamespace(subject="synthetic-analyst", tenant_id="tenant-a",
    roles=frozenset({"tier1_analyst"}), issuer="https://issuer.example.invalid", expires_at=int(NOW.timestamp()) + 300),
    principal(expires_at=int(NOW.timestamp())), principal(expires_at=int(NOW.timestamp()) - 1)],
    ids=["no-principal", "request-object", "shape-is-not-type", "exact-expiry", "expired"])
def test_invalid_or_expired_identity_is_rejected_before_read(monkeypatch, tmp_path, actor):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    result = GatewayRagService(store, policies()).search(actor, "sharedtopic", now=NOW)
    assert result["status"] == "DENIED" and result["documents"] == [] and calls == []


def test_rechecks_identity_expiry_before_returning_content(monkeypatch, tmp_path):
    store, _ = repository(tmp_path)
    clock = iter([NOW, NOW, NOW, NOW + timedelta(seconds=1)])
    monkeypatch.setattr(rag, "_utc_now", lambda: next(clock))
    result = GatewayRagService(store, policies()).search(principal(expires_at=int(NOW.timestamp()) + 1), "sharedtopic")
    assert result["status"] == "DENIED" and result["documents"] == []


@pytest.mark.parametrize("changes", [{"review_status": "CANDIDATE"}, {"review_status": "REJECTED"},
    {"valid_until": NOW}, {"valid_from": NOW + timedelta(seconds=1)}, {"reviewed_at": NOW + timedelta(seconds=1)},
    {"access_scopes": ("another-scope",)}], ids=["candidate", "rejected", "expired", "future", "future-review", "scope"])
def test_existing_review_time_and_scope_remain_required_before_read(monkeypatch, tmp_path, changes):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path, changes={"public-guide": changes})
    result = GatewayRagService(store, policies()).search(principal(), "sharedtopic", now=NOW)
    assert result["status"] == "UNAVAILABLE" and result["documents"] == [] and calls == []


def test_changed_authorized_source_fails_closed_without_reading_denied_sources(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, books = repository(tmp_path)
    service = GatewayRagService(store, policies())
    assert service.search(principal(), "sharedtopic", now=NOW)["documents"]
    (books / "public-guide.md").write_bytes(TEXTS["public-guide"].replace(b"ordinary", b"tampered"))
    calls.clear()
    result = service.search(principal(), "sharedtopic", now=NOW)
    assert result["status"] == "UNAVAILABLE" and result["documents"] == []
    assert calls == ["public-guide"]


def test_exact_citation_and_bounded_excerpt_preserve_original_source_hash(tmp_path):
    raw = b"# Public guide\n" + b"sharedtopic ordinary " * 120 + b"\n"
    store, _ = repository(tmp_path, texts={"public-guide": raw})
    service = GatewayRagService(store, policies()[:1])
    result = service.search(principal(), "sharedtopic", top_k=1, now=NOW)
    assert result["status"] == "AVAILABLE" and len(result["documents"]) == 1
    row = result["documents"][0]
    assert set(row) == {"document_id", "chunk_id", "title", "source_reference", "source_sha256", "source_version", "excerpt", "relevance_score"}
    assert row["document_id"] == "public-guide" and row["chunk_id"] == "public-guide-sec1"
    assert row["source_reference"] == "playbooks/public-guide.md"
    assert row["source_sha256"] == hashlib.sha256(raw).hexdigest() and row["source_version"] == "synthetic-fixture-v1"
    assert row["relevance_score"] == 1.0 and len(row["excerpt"]) == rag.MAX_EXCERPT_CHARS
    assert str(tmp_path) not in json.dumps(result)


def test_authorized_zero_match_is_not_access_denied_or_model_output(tmp_path):
    store, _ = repository(tmp_path)
    result = GatewayRagService(store, policies()).search(principal(), "UNIQUE_QUERY_NOT_IN_SOURCES", now=NOW)
    assert result == {"status": "AVAILABLE", "documents": [], "score_kind": "KEYWORD_OVERLAP_NOT_CONFIDENCE"}
    assert "UNIQUE_QUERY_NOT_IN_SOURCES" not in json.dumps(result)


@pytest.mark.parametrize("query,top_k", [("", 3), (" ", 3), ("x" * 4097, 3), ("\ud800", 3), ("sharedtopic", True),
    ("sharedtopic", 0), ("sharedtopic", 9)], ids=["empty", "blank", "oversize", "invalid-unicode", "bool-k", "zero-k", "oversize-k"])
def test_bad_query_or_bound_returns_fixed_error_without_source_read(monkeypatch, tmp_path, query, top_k):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    with pytest.raises(GatewayRagError, match="^GATEWAY_RAG_QUERY_INVALID$"):
        GatewayRagService(store, policies()).search(principal(), query, top_k=top_k, now=NOW)
    assert calls == []


@pytest.mark.parametrize("value", [1, 0, None, "false"])
def test_deferred_flag_is_strict_boolean(tmp_path, value):
    with pytest.raises(ValueError, match="^KNOWLEDGE_INITIAL_LOAD_FLAG_INVALID$"):
        KnowledgeStore(playbooks_dir=tmp_path, load_initial=value)


def test_policy_is_immutable_and_duplicate_or_unknown_document_policies_are_rejected(tmp_path):
    store, _ = repository(tmp_path)
    policy = policies()[0]
    with pytest.raises(FrozenInstanceError):
        policy.tenant_id = "tenant-b"
    for value in [(policy, policy), (replace(policy, document_id="not-admitted"),), [{"document_id": "public-guide"}]]:
        with pytest.raises(GatewayRagError, match="^GATEWAY_RAG_POLICY_INVALID$"):
            GatewayRagService(store, value)


def test_store_configuration_change_or_outside_indexing_cannot_bypass_service_acl(tmp_path):
    store, _ = repository(tmp_path)
    service = GatewayRagService(store, policies())
    store.access_scope = "different-scope"
    assert service.search(principal(), "sharedtopic", now=NOW)["status"] == "UNAVAILABLE"
    store.access_scope = "gateway-fixture"
    store.search("sharedtopic")
    assert service.search(principal(), "sharedtopic", now=NOW)["status"] == "UNAVAILABLE"


def test_source_or_principal_expiry_during_read_and_clock_rollback_never_return_content(monkeypatch, tmp_path):
    store, _ = repository(tmp_path, changes={"public-guide": {"valid_until": NOW + timedelta(seconds=1)}})
    service = GatewayRagService(store, policies())
    times = iter([NOW, NOW, NOW + timedelta(seconds=1), NOW + timedelta(seconds=1)])
    monkeypatch.setattr(rag, "_utc_now", lambda: next(times))
    assert service.search(principal(), "sharedtopic") == {"status": "UNAVAILABLE", "documents": [], "score_kind": rag.SCORE_KIND}
    times = iter([NOW, NOW, NOW, NOW - timedelta(seconds=1)])
    monkeypatch.setattr(rag, "_utc_now", lambda: next(times))
    assert service.search(principal(), "sharedtopic")["status"] == "UNAVAILABLE"


@pytest.mark.parametrize("expires_before_read", [True, False], ids=["before-source-read", "before-response"])
def test_http_style_callable_rechecks_jwt_expiry_at_each_boundary(monkeypatch, tmp_path, expires_before_read):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    observed = []
    times = iter([NOW, NOW + timedelta(seconds=1)] if expires_before_read else
                 [NOW, NOW, NOW, NOW + timedelta(seconds=1)])

    def server_clock():
        value = next(times)
        observed.append(value)
        return value

    result = GatewayRagService(store, policies()).search(
        principal(expires_at=int(NOW.timestamp()) + 1), "sharedtopic", clock=server_clock)
    assert result == {"status": "DENIED", "documents": [], "score_kind": rag.SCORE_KIND}
    assert len(observed) == (2 if expires_before_read else 4)
    assert calls == ([] if expires_before_read else ["public-guide"])


def test_http_style_callable_rechecks_document_expiry_after_source_read(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path, changes={"public-guide": {"valid_until": NOW + timedelta(seconds=1)}})
    observed = []
    times = iter([NOW, NOW, NOW + timedelta(seconds=1), NOW + timedelta(seconds=1)])

    def server_clock():
        value = next(times)
        observed.append(value)
        return value

    result = GatewayRagService(store, policies()).search(principal(), "sharedtopic", clock=server_clock)
    assert result == {"status": "UNAVAILABLE", "documents": [], "score_kind": rag.SCORE_KIND}
    assert observed == [NOW, NOW, NOW + timedelta(seconds=1), NOW + timedelta(seconds=1)]
    assert calls == ["public-guide"]


def test_http_style_callable_rejects_intermediate_clock_rollback_before_any_source_read(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    times = iter([NOW, NOW - timedelta(microseconds=1)])
    result = GatewayRagService(store, policies()).search(principal(), "sharedtopic", clock=lambda: next(times))
    assert result == {"status": "UNAVAILABLE", "documents": [], "score_kind": rag.SCORE_KIND}
    assert calls == []


@pytest.mark.parametrize("clock,now", [(lambda: NOW, NOW), (False, None), (NOW, None)],
    ids=["ambiguous-clock-modes", "bool-is-not-clock", "captured-time-is-not-clock"])
def test_clock_configuration_rejects_ambiguous_or_noncallable_input_without_source_read(monkeypatch, tmp_path, clock, now):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)
    with pytest.raises(GatewayRagError, match="^GATEWAY_RAG_CLOCK_INVALID$"):
        GatewayRagService(store, policies()).search(principal(), "sharedtopic", clock=clock, now=now)
    assert calls == []


def test_clock_failure_is_fixed_unavailable_without_provider_error_reflection(monkeypatch, tmp_path):
    calls = observe_reads(monkeypatch)
    store, _ = repository(tmp_path)

    def failed_clock():
        raise RuntimeError("SYNTHETIC_CLOCK_PROVIDER_PRIVATE_DETAIL")

    result = GatewayRagService(store, policies()).search(principal(), "sharedtopic", clock=failed_clock)
    assert result == {"status": "UNAVAILABLE", "documents": [], "score_kind": rag.SCORE_KIND}
    assert "SYNTHETIC_CLOCK_PROVIDER_PRIVATE_DETAIL" not in json.dumps(result)
    assert calls == []


def test_explicit_static_time_remains_available_for_replay_only(tmp_path):
    store, _ = repository(tmp_path)
    service = GatewayRagService(store, policies())
    actor = principal(expires_at=int(NOW.timestamp()) + 1)
    result = service.search(actor, "sharedtopic", now=NOW)
    assert result["status"] == "AVAILABLE" and result["documents"]
