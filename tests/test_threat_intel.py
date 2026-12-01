from analyzer.detection.threat_intel import ThreatIntelEngine


def test_threat_intel_ip_match():
    assert ThreatIntelEngine.check_ip("198.51.100.44") is None
    match = ThreatIntelEngine.check_ip("198.51.100.44", include_synthetic=True)
    assert match is not None
    assert match.threat_group == "CobaltStrike_C2"
    assert match.confidence is None and match.sample_confidence >= 0.90
    assert match.data_provenance == "SYNTHETIC" and match.runtime_verified is False
    assert match.source_observed_at is None and match.expires_at is None


def test_threat_intel_domain_match():
    assert ThreatIntelEngine.check_domain("evil-c2.lab") is None
    match = ThreatIntelEngine.check_domain("evil-c2.lab", include_synthetic=True)
    assert match is not None
    assert match.indicator_type == "DOMAIN"


def test_threat_intel_unknown_ip():
    match = ThreatIntelEngine.check_ip("8.8.8.8")
    assert match is None
