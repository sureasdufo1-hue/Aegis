"""Retained navigation and authority checks after the enterprise layout change."""

import pytest
from test_workspace_shell import NODE, asset, content, nodes, overview, run, source

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for dashboard DOM contract")


def section(result, name):
    return next(item for item in nodes(result["target"])
                if item.get("attributes", {}).get("data-ed-panel") == name)


def inside(value):
    return " ".join(item.get("textContent", "") for item in nodes(value))


def asset_row(result, identity):
    return next(row for row in nodes(section(result, "assets")) if row.get("tag") == "tr"
                and any(item.get("attributes", {}).get("data-workbench-asset-id") == identity
                        for item in nodes(row)))


def test_dashboard_keeps_asset_table_and_actual_task_sidebar_as_distinct_regions():
    result = run({"overview": overview(asset("soc-host"))})
    dashboard = result["target"]["children"][0]
    assert dashboard["tag"] == "section"
    assert dashboard["attributes"]["aria-labelledby"] == "workbench-heading"
    assert any(item.get("attributes", {}).get("id") == "workbench-heading"
               for item in nodes(dashboard))
    assert section(result, "assets")["tag"] == section(result, "tasks")["tag"] == "section"
    assert any(item.get("tag") == "aside" for item in nodes(dashboard))
    assert not any(item.get("className", "").startswith("board-") for item in nodes(dashboard))


def test_actual_asset_metadata_keeps_unverified_findings_separate_from_patch_products():
    measured = asset("patch-target", sources=[source("patch", "HISTORICAL_MEASURED")])
    measured["counts"] = {"soc_cases": 0, "vulnerability_findings": 0,
                          "response_cases": 1, "product_assessments": 2, "references": 2}
    unverified = asset("debian-target", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")])
    unverified["counts"] = {"soc_cases": 0, "vulnerability_findings": 332,
        "response_cases": 0, "product_assessments": 0, "references": 1, "invented_total": 99999}
    result = run({"overview": overview(measured, unverified)})
    patch_text, debian_text = inside(asset_row(result, "patch-target")), inside(asset_row(result, "debian-target"))
    assert "대응 사례 1" in patch_text and "제품 관측 2" in patch_text
    assert "미확인" in debian_text and "취약점 기록 332" in debian_text
    assert "보존 실측" not in debian_text and "332" not in patch_text
    assert "99999" not in content(result) and "references" not in content(result)
    actions = [item for item in nodes(asset_row(result, "debian-target")) if item.get("tag") == "button"]
    assert len(actions) == 1 and actions[0]["attributes"]["data-workbench-origin"] == "unverified"


def test_unavailable_or_unbound_sources_never_claim_zero_or_positive_result_counts():
    for sources in ([source("patch", "HISTORICAL_MEASURED", "UNAVAILABLE")], []):
        target = asset("unread-target", sources=sources)
        target["counts"] = {"soc_cases": 0, "vulnerability_findings": 0, "response_cases": 5, "product_assessments": 0}
        result = run({"overview": overview(target)})
        displayed = inside(asset_row(result, "unread-target"))
        assert "결과 건수 미확인" in displayed
        assert "결과 0건" not in displayed and "대응 사례 5" not in displayed
        action = next(item for item in nodes(asset_row(result, "unread-target")) if item.get("tag") == "button")
        assert action["attributes"]["data-workbench-origin"] == "all"


def test_first_actual_task_is_primary_without_duplicate_header_actions():
    model = {"overview": overview(asset("unverified-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")]),
        asset("synthetic-host", "SYNTHETIC", [source("patch", "SYNTHETIC")])),
        "snapshot": {"cases": [{"id": "case-alone", "title": "실제 제공 사례", "origin": "HISTORICAL_MEASURED", "verdict": "UNRESOLVED"}]}}
    result = run(model)
    task_nodes = [item for item in nodes(section(result, "tasks")) if "data-workbench-task-id" in item.get("attributes", {})]
    assert [item["attributes"]["data-workbench-task-id"] for item in task_nodes] == [item["id"] for item in result["work"]["items"]]
    primary = [item for item in nodes(result["target"]) if item.get("attributes", {}).get("data-workbench-primary") == "true"]
    assert len(primary) == 1 and primary[0] in list(nodes(task_nodes[0]))
    assert primary[0]["attributes"]["data-case-id"] == "case-alone"
    assert "data-workbench-asset-id" not in primary[0]["attributes"]
    assert result["effects"] == []


def test_unknown_ai_partial_read_and_operator_authority_copy_remain_visible():
    model = {"overview": overview(asset("retained"), asset("lost", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED", "UNAVAILABLE")])),
        "briefings": [{"asset_id": "retained", "status": "ACCEPTED"}, {"asset_id": "lost", "status": "UNAVAILABLE"}],
        "aiChecked": 1, "aiTotal": 2}
    result = run(model)
    assert result["work"]["ai"]["scope_complete"] is False
    assert "AI 검토 상태 1/2자산 확인" in content(result)
    assert "검토 대기가 없다고 확정하지 않습니다" in content(result) and "초안 유무는 미확인" in content(result)
    assert "읽지 못한 출처 있음" in content(result)
    assert "채택·기각은 로컬 조사 의견" in content(result) and "패치 운영 승인을 바꾸지 않습니다" in content(result)
    ai_action = next(item for item in nodes(asset_row(result, "retained"))
                     if item.get("attributes", {}).get("data-workbench-ai") == "true")
    assert ai_action["attributes"]["data-workbench-asset-id"] == "retained"
    assert ai_action["attributes"]["data-workbench-origin"] == "measured"


def test_missing_or_invalid_counts_remain_unknown_without_private_metadata():
    target = asset("unknown-count")
    target.update(counts={"soc_cases": -1, "vulnerability_findings": "332", "response_cases": 1.5, "product_assessments": 1000001},
                  kind="PRIVATE_KIND", source_path="PRIVATE_PATH", raw_payload="PRIVATE_PAYLOAD")
    result = run({"overview": overview(target)})
    assert "결과 건수 미확인" in inside(asset_row(result, "unknown-count"))
    assert "332" not in content(result)
    assert all(value not in content(result) for value in ["PRIVATE_KIND", "PRIVATE_PATH", "PRIVATE_PAYLOAD"])


def test_asset_and_task_markup_remains_literal_and_renderer_has_no_effects():
    literal = '<img src="https://example.invalid/private" onerror="runTool()">'
    row = asset("literal-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")], literal)
    result = run({"overview": overview(row), "currentLabel": literal})
    assert any(item.get("textContent") == literal for item in nodes(asset_row(result, "literal-host")))
    assert not any(item.get("tag") in {"img", "script", "iframe", "form", "a"} for item in nodes(result["target"]))
    assert result["effects"] == [] and result["modelUnchanged"] is True and result["frozen"] is True
    assert result["exports"] == ["buildWorkItems", "renderWorkbench"]
    assert result["rendered"] == result["work"] == result["noTarget"]
