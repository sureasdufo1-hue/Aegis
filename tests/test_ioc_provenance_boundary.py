"""Synthetic safety checks, not measured external threat intelligence."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from analyzer import main
from analyzer.ai.tools.threat_intel_tool import ThreatIntelLookupTool
from analyzer.detection.threat_intel import ThreatIntelEngine
from dashboard.cti_engine import CTI_DATABASE, CTIEngine


def test_model_arguments_cannot_enable_sample_feed_or_fake_a_match():
    tool = ThreatIntelLookupTool()
    result = tool.execute(indicator="198.51.100.44")
    assert result.success and result.records_returned == 0
    assert result.data[0]["verdict"] == "UNKNOWN" and result.data[0]["confidence"] is None
    assert result.data[0]["runtime_verified"] is False
    rejected = tool.execute(indicator="198.51.100.44", include_synthetic=True)
    assert not rejected.success and rejected.data == []
    assert "verified IOC" not in tool.description
    assert "include_synthetic" not in tool.parameter_schema["properties"]


@pytest.mark.parametrize("forced_fixture", [False, True])
def test_batch_does_not_rewrite_source_category_even_if_a_fixture_reference_is_returned(monkeypatch, tmp_path, forced_fixture):
    path = tmp_path / "fixture.json"
    path.write_text("{}\n", encoding="utf-8")
    alert = SimpleNamespace(src_ip="198.51.100.44", timestamp=datetime.now(UTC), category="SOURCE_CATEGORY")
    printed = []
    monkeypatch.setattr(main, "stream_eve_log", lambda _path: iter([alert]))
    monkeypatch.setattr(main, "print_alert_rich", lambda _alert: None)
    monkeypatch.setattr(main, "CorrelationEngine", lambda **_kwargs: SimpleNamespace(process_alert=lambda _alert: None))
    monkeypatch.setattr(main, "console", SimpleNamespace(print=lambda *args, **_kwargs: printed.extend(map(str, args))))
    match = ThreatIntelEngine.check_ip(alert.src_ip, include_synthetic=True) if forced_fixture else None
    monkeypatch.setattr(main.ThreatIntelEngine, "check_ip", lambda _ip: match)
    main.run_batch_analysis(path, None)
    assert alert.category == "SOURCE_CATEGORY"
    if forced_fixture:
        assert any("provenance=SYNTHETIC" in row and "runtime_verified=False" in row for row in printed)


def test_cti_cache_and_mutable_demo_details_do_not_contaminate_default_results():
    demo, ordinary = CTIEngine(include_synthetic=True), CTIEngine()
    sample = demo.lookup("198.51.100.44")
    sample.synthetic_sample["virustotal"]["positives"] = 999
    assert demo.lookup("198.51.100.44").synthetic_sample["virustotal"]["positives"] == 64
    assert CTI_DATABASE["198.51.100.44"]["virustotal"]["positives"] == 64
    assert ordinary.lookup("198.51.100.44").synthetic_sample is None
    assert ordinary.lookup("198.51.100.44").verdict == "UNKNOWN"
    assert set(demo.cache).isdisjoint(ordinary.cache)


def test_default_cti_does_not_consult_the_demo_engine(monkeypatch):
    def forbid(*_args, **_kwargs):
        raise AssertionError("Ordinary CTI must not consult a sample reference engine")

    monkeypatch.setattr(ThreatIntelEngine, "check_ip", forbid)
    monkeypatch.setattr(ThreatIntelEngine, "check_domain", forbid)
    rows = CTIEngine().batch_lookup(["198.51.100.44", "evil-c2.lab", "10.77.30.20"])
    assert all(row.verdict == "UNKNOWN" and row.external_provider_queried is False for row in rows)


def test_synthetic_mode_requires_explicit_trusted_boolean_configuration():
    with pytest.raises(ValueError, match="EXPLICIT_SYNTHETIC_CTI_MODE_REQUIRED"):
        CTIEngine(include_synthetic="true")
    with pytest.raises(ValueError, match="EXPLICIT_SYNTHETIC_TOOL_MODE_REQUIRED"):
        ThreatIntelLookupTool(include_synthetic="true")
    with pytest.raises(ValueError, match="EXPLICIT_SYNTHETIC_IOC_MODE_REQUIRED"):
        ThreatIntelEngine.check_ip("198.51.100.44", include_synthetic=1)
    with pytest.raises(ValueError, match="EXPLICIT_SYNTHETIC_IOC_MODE_REQUIRED"):
        ThreatIntelEngine.check_domain("evil-c2.lab", include_synthetic="false")
