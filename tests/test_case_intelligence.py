"""SYNTHETIC presentation fixtures only; no model, filesystem, VM or tool I/O."""
from copy import deepcopy

import pytest

from dashboard.case_intelligence import append_intelligence_markdown, build_case_intelligence


def detail(case_id="web-sql-20261125"):
    diagnostic = case_id == "diagnostic-20261124"
    count = 3 if diagnostic else 1
    return {"case": {"id": case_id, "origin": "HISTORICAL_MEASURED", "observed_at": "2026-11-25T12:53:14Z",
        "evidence_id": "EV-ANALYSIS-999" if diagnostic else "EV-E2E-999", "verdict": "BENIGN",
        "classification_verdict": "FALSE_POSITIVE" if diagnostic else None,
        "reasoning": "구성한 단위 사례의 기존 판정이며 실제 인수 자료가 아닙니다.",
        **({} if diagnostic else {"analyst": "단위 시험 작성자", "decision_basis": "EXPLICIT_PINNED_REVIEWED_ANALYST_DECISION"})},
        "alerts": [{"id": f"unit-alert-{index}", "case_id": case_id, "engine": "Suricata",
                    "protocol": "ICMP" if diagnostic else "TCP", "sid": 9000020 if diagnostic else 9010001,
                    "rev": 2 if diagnostic else 3, "raw_event_ref": "sha256:" + "a" * 64,
                    "siem": {"document_id": f"unit-doc-{index}"},
                    "raw_data": {"password": "PRIVATE_MUST_NOT_APPEAR", "packet": "PRIVATE_PACKET"}}
                   for index in range(count)],
        "evidence": [{"id": "unit-sensor", "kind": "PCAP", "bytes": 1203, "sha256": "b" * 64},
                     {"id": "unit-victim", "kind": "PCAP", "bytes": 600, "sha256": "c" * 64}],
        "packet_context": {"alert_packet": {"bytes": 66, "tcp_flags": 16, "payload_bytes": 0}},
        "raw_data": {"PRIVATE": "PRIVATE_MUST_NOT_APPEAR"}}


def ids(source):
    return {source["case"]["evidence_id"], *(row["id"] for row in source["alerts"]),
            *(row["id"] for row in source["evidence"])}


@pytest.mark.parametrize("case_id", ["web-sql-20261125", "diagnostic-20261124", "web-sql-20261126-01"])
def test_cards_are_existing_fact_projections_with_only_existing_references(case_id):
    source = detail(case_id); before = deepcopy(source)
    card = build_case_intelligence(source)
    assert card["case_id"] == case_id and card["scope"] == "RETAINED_CASE_INTELLIGENCE_ONLY"
    assert card["generator"] == "REVIEWED_CASE_PROJECTION" and card["model_executed"] is False
    assert card["origin"] == "HISTORICAL_MEASURED"
    for key in ("facts", "hypotheses", "next_investigations"):
        assert card[key]
        for row in card[key]:
            assert row["text"] and row["evidence_refs"] and set(row["evidence_refs"]) <= ids(source)
    assert set(card["feedback"]["evidence_refs"]) <= ids(source)
    assert card["feedback"]["status"] == "PROPOSAL_ONLY" and card["feedback"]["applied"] is False
    assert "PRIVATE" not in str(card) and source == before
    assert "runtime_verified" not in card and "attack_mapping" not in card


def test_icmp_normal_traffic_and_false_positive_classification_remain_separate():
    card = build_case_intelligence(detail("diagnostic-20261124"))
    assert card["review"]["verdict"] == "BENIGN"
    assert card["review"]["classification_verdict"] == "FALSE_POSITIVE"
    assert card["review"]["analyst"] is None and card["review"]["decision_basis"] is None
    assert any("3개" in row["text"] for row in card["facts"])
    assert any("ICMP" in row["text"] and "9000020" in row["text"] and "rev 2" in row["text"] for row in card["facts"])
    assert any("가능성" in row["text"] for row in card["hypotheses"])
    assert not any("3→0" in row["text"] for row in card["facts"])


def test_web_ack_metadata_is_dynamic_and_sql_execution_remains_unknown():
    source = detail()
    card = build_case_intelligence(source)
    assert card["review"]["verdict"] == "BENIGN" and card["review"]["classification_verdict"] is None
    assert card["review"]["analyst"] == "단위 시험 작성자"
    assert any("66B" in row["text"] and "payload 0B" in row["text"] and "HTTP 요청 전체가 아닙니다" in row["text"] for row in card["facts"])
    assert any("SQL 실행" in text and "확인되지" in text for text in card["unknowns"])
    source["packet_context"]["alert_packet"].update(bytes=77, payload_bytes=11)
    later = build_case_intelligence(source)
    assert any("77B" in row["text"] and "payload 11B" in row["text"] for row in later["facts"])
    assert not any("payload 없는 ACK" in row["text"] for row in later["facts"])


def test_existing_review_decision_is_preserved_without_new_verdict():
    source = detail(); source["case"]["verdict"] = "UNRESOLVED"
    card = build_case_intelligence(source)
    assert card["review"] == {key: source["case"].get(key) for key in
        ("verdict", "classification_verdict", "reasoning", "analyst", "decision_basis")}
    assert "TRUE_POSITIVE" not in str(card)


@pytest.mark.parametrize("source", [None, {}, {"case": None}, {"case": {"id": "other"}},
    {"case": {"id": "web-sql-20261125", "origin": "CURRENT"}}])
def test_unsupported_or_unresolved_input_has_no_projection(source):
    assert build_case_intelligence(source) is None


@pytest.mark.parametrize("rows", [[], [{"id": "wrong", "case_id": "other-case"}],
                                  [{"case_id": "web-sql-20261125"}]])
def test_missing_bound_alerts_do_not_become_a_zero_alert_intelligence_card(rows):
    source = detail(); source["alerts"] = rows
    assert build_case_intelligence(source) is None


def test_markdown_contains_same_card_and_escapes_existing_review_text():
    source = detail(); source["case"]["reasoning"] = "<script>PRIVATE_TAG</script> [label](https://invalid.example/)"
    card = build_case_intelligence(source)
    rendered = append_intelligence_markdown("# 기존 보고서\n", card)
    assert rendered.startswith("# 기존 보고서\n")
    assert "모델 실행 없음" in rendered and "PROPOSAL_ONLY · applied=false" in rendered
    assert "&lt;script&gt;" in rendered and "<script>" not in rendered
    assert "[label](https://" not in rendered
    for group in ("facts", "hypotheses", "next_investigations"):
        for row in card[group]:
            for reference in row["evidence_refs"]:
                assert reference.replace("-", "\\-") in rendered
    assert append_intelligence_markdown("unchanged\n", None) == "unchanged\n"


def test_projection_and_export_need_no_file_or_model_access(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("UNEXPECTED_IO")
    with monkeypatch.context() as context:
        context.setattr("builtins.open", forbidden)
        card = build_case_intelligence(detail())
        rendered = append_intelligence_markdown("# report", card)
    assert "REVIEWED_CASE_PROJECTION" in rendered


def test_behavior_context_not_case_name_selects_diagnostic_explanation():
    source = detail("diagnostic-20261124")
    source["case"]["id"] = "reviewed-icmp-another-date"
    for row in source["alerts"]:
        row["case_id"] = source["case"]["id"]
    card = build_case_intelligence(source)
    assert card is not None
    assert card["review"]["classification_verdict"] == "FALSE_POSITIVE"
    assert "분류 조건" in card["hypotheses"][0]["text"]
    assert "SQL" not in str(card["hypotheses"])


def test_generic_rule_gets_neutral_context_without_web_or_compromise_invention():
    source = detail("reviewed-network-case")
    source["case"]["verdict"] = "UNRESOLVED"
    source["alerts"][0].update(sid=9000010, protocol="TCP")
    source.pop("packet_context")
    card = build_case_intelligence(source)
    assert card is not None and card["review"]["verdict"] == "UNRESOLVED"
    assert "SQL" not in str(card) and "웹 표식" not in str(card)
    assert "프로토콜·탐지 규칙 조건" in card["hypotheses"][0]["text"]
    assert any("관련" in text or "같은 출발지" in text for text in
               [row["text"] for row in card["next_investigations"]])
    assert card["model_executed"] is False and card["feedback"]["applied"] is False


@pytest.mark.parametrize("change", ["current", "bad-rule", "bad-revision", "bad-engine"])
def test_malformed_or_current_alert_is_not_generalized_into_a_card(change):
    source = detail("web-sql-20261126-01")
    if change == "current":
        source["alerts"][0]["origin"] = "CURRENT_REVIEWED_SOURCE_COMMITMENT"
    elif change == "bad-rule":
        source["alerts"][0]["sid"] = {"private": "PRIVATE_MUST_NOT_APPEAR"}
    elif change == "bad-revision":
        source["alerts"][0]["rev"] = True
    else:
        source["alerts"][0]["engine"] = {"raw": "PRIVATE_MUST_NOT_APPEAR"}
    assert build_case_intelligence(source) is None
