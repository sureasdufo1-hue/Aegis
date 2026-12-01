from datetime import UTC, datetime, timedelta

import pytest

from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.models import DataProvenance, EngineType, EventType, NormalizedAlert, Severity


def test_multi_stage_correlation():
    engine = CorrelationEngine(window_minutes=30)
    now = datetime.now(UTC)

    # Stage 1: Port Scan
    alert1 = NormalizedAlert(
        id="alert-1",
        timestamp=now - timedelta(minutes=10),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-SCAN: Nmap Stealth NULL Scan Detected",
        sid=9000001,
        src_ip="198.51.100.44",
        dst_ip="192.168.1.10",
        severity=Severity.MEDIUM,
    )
    inc1 = engine.process_alert(alert1)
    assert inc1 is None  # Single stage, no incident yet

    # Stage 2: Web SQL Injection
    alert2 = NormalizedAlert(
        id="alert-2",
        timestamp=now - timedelta(minutes=5),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-ATTACK: Web SQL Injection - UNION SELECT Attempt",
        sid=9010001,
        src_ip="198.51.100.44",
        dst_ip="192.168.1.10",
        severity=Severity.HIGH,
    )
    inc2 = engine.process_alert(alert2)
    assert inc2 is not None  # Multi-stage triggered!
    assert inc2.src_ip == "198.51.100.44"
    assert len(inc2.attack_stages) == 2
    assert "1. Reconnaissance" in inc2.attack_stages
    assert "2. Initial Access / Exploitation" in inc2.attack_stages
    assert inc2.highest_severity == Severity.HIGH
    assert inc2.activity_status == "SUSPICIOUS_ATTEMPT"
    assert inc2.playbook_ref == "playbooks/03_web_attack_investigation.md"


def test_normal_diagnostic_ping_does_not_trigger_incident():
    """Verify that routine ICMP ping telemetry does not escalate into an incident."""
    engine = CorrelationEngine(window_minutes=30)
    now = datetime.now(UTC)

    ping_alert = NormalizedAlert(
        id="alert-ping",
        timestamp=now - timedelta(minutes=15),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-INFO: ICMP Ping Echo Diagnostic Received",
        sid=9000020,
        src_ip="10.77.20.20",
        dst_ip="10.77.30.20",
        severity=Severity.INFO,
    )
    inc = engine.process_alert(ping_alert)
    assert inc is None

    # Adding a single web attack after ping should NOT create a multi-stage incident
    # because ping is diagnostic, not an attack stage
    web_alert = NormalizedAlert(
        id="alert-sqli",
        timestamp=now - timedelta(minutes=5),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-ATTACK: Web SQL Injection - Boolean or Time-Based Injection Attempt",
        sid=9010002,
        src_ip="10.77.20.20",
        dst_ip="10.77.30.20",
        severity=Severity.HIGH,
    )
    inc2 = engine.process_alert(web_alert)
    assert inc2 is None, "Ping diagnostic + single web attack must NOT trigger multi-stage incident"


def test_reverse_shell_classification_retains_review_priority_without_confirming_compromise():
    """Network labels retain investigation priority but do not prove execution."""
    engine = CorrelationEngine(window_minutes=30)
    now = datetime.now(UTC)

    # Initial Web Exploit
    web_alert = NormalizedAlert(
        id="alert-log4j",
        timestamp=now - timedelta(minutes=10),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-ATTACK: Remote Code Execution - Apache Log4j JNDI Exploit Attempt (${jndi:})",
        sid=9010040,
        src_ip="10.77.20.88",
        dst_ip="10.77.30.20",
        severity=Severity.CRITICAL,
    )
    inc1 = engine.process_alert(web_alert)
    # Even on single critical, incident is generated
    assert inc1 is not None
    assert inc1.highest_severity == Severity.CRITICAL

    # Followed by a network signature labelled as a possible reverse shell.
    shell_alert = NormalizedAlert(
        id="alert-shell",
        timestamp=now - timedelta(minutes=2),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-MALWARE: Potential Interactive Reverse Shell Session (/bin/sh Prompt on High Port)",
        sid=9030010,
        src_ip="10.77.20.88",
        dst_ip="10.77.30.20",
        severity=Severity.CRITICAL,
    )
    inc2 = engine.process_alert(shell_alert)
    assert inc2 is not None
    assert inc2.activity_status == "SUSPICIOUS_ATTEMPT"
    assert inc2.verdict.startswith("UNRESOLVED: Correlation candidate")
    assert "compromise not established" in inc2.verdict
    assert "3. Command & Control / Execution" in inc2.attack_stages
    assert inc2.playbook_ref == "playbooks/04_malware_c2_investigation.md"


def test_sliding_window_expiration():
    """Verify that attacks occurring outside the 30-minute window expire and do not correlate."""
    engine = CorrelationEngine(window_minutes=30)
    now = datetime.now(UTC)

    # Old recon scan 35 minutes ago
    old_scan = NormalizedAlert(
        id="alert-old-scan",
        timestamp=now - timedelta(minutes=35),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-SCAN: Nmap Stealth XMAS Scan Detected (FPU Flags)",
        sid=9000002,
        src_ip="198.51.100.99",
        dst_ip="10.77.30.20",
        severity=Severity.MEDIUM,
    )
    engine.process_alert(old_scan)

    # New web attack now (35 min later)
    new_web = NormalizedAlert(
        id="alert-new-web",
        timestamp=now,
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-ATTACK: Web SQL Injection - UNION SELECT Pattern Attempt",
        sid=9010001,
        src_ip="198.51.100.99",
        dst_ip="10.77.30.20",
        severity=Severity.HIGH,
    )
    inc = engine.process_alert(new_web)
    assert inc is None, "Alerts older than window (35m > 30m) must expire and not trigger multi-stage incident"


def test_ssh_connection_anomaly_and_success_do_not_establish_account_takeover():
    """SYN frequency and a login-success label are insufficient compromise evidence."""
    engine = CorrelationEngine(window_minutes=30)
    now = datetime.now(UTC)

    # 1. Network IDS detects SSH connection threshold anomaly
    conn_alert = NormalizedAlert(
        id="alert-net-ssh",
        timestamp=now - timedelta(minutes=5),
        engine=EngineType.SURICATA,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="SOC-ANOMALY: High-Frequency SSH Connection Threshold Exceeded (Potential Brute Force Attempt)",
        sid=9020001,
        src_ip="10.77.20.50",
        dst_ip="10.77.30.20",
        severity=Severity.MEDIUM,
    )
    inc1 = engine.process_alert(conn_alert)
    assert inc1 is None  # Single stage attempt, not confirmed compromise yet

    # 2. Host Auth Success alert arrives from same IP
    auth_success_alert = NormalizedAlert(
        id="alert-host-success",
        timestamp=now - timedelta(minutes=2),
        engine=EngineType.WAZUH,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="sshd: authentication success.",
        sid=5715,
        src_ip="10.77.20.50",
        dst_ip="10.77.30.20",
        severity=Severity.HIGH,
    )
    inc2 = engine.process_alert(auth_success_alert)
    assert inc2 is None


def _synthetic_auth_alert(kind="syn", *, offset=0, sid=None, signature=None,
                          engine=None, src="10.77.20.20", dst="10.77.30.20",
                          raw=None, event_id=None):
    """Unverified local labels; no host parser, authentication or runtime attestation."""
    defaults = {
        "syn": (9020001, "SSH CONNECTION THRESHOLD: Potential Brute Force Attempt", EngineType.SURICATA),
        "failure": (5710, "sshd: authentication failed.", EngineType.WAZUH),
        "success": (5715, "sshd: authentication success.", EngineType.WAZUH),
        "generic": (9800001, "Unclassified source observation", EngineType.GENERIC),
    }
    default_sid, default_signature, default_engine = defaults[kind]
    raw_data = dict(raw or {})
    raw_data["data_provenance"] = "SYNTHETIC"
    return NormalizedAlert(
        id=event_id or f"synthetic-{kind}-{offset}-{sid or default_sid}",
        timestamp=datetime(2026, 11, 25, 12, 0, tzinfo=UTC) + timedelta(seconds=offset),
        engine=engine or default_engine,
        event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature=signature or default_signature,
        sid=sid or default_sid,
        src_ip=src,
        dst_ip=dst,
        dst_port=22,
        severity=Severity.MEDIUM if kind != "success" else Severity.HIGH,
        raw_data=raw_data,
    )


@pytest.mark.parametrize("events", [
    pytest.param([dict(), dict(kind="success", offset=30)], id="syn-then-success"),
    pytest.param([dict(kind="success"), dict(offset=30)], id="success-before-syn-event-time"),
    pytest.param([dict(kind="success", offset=30), dict()], id="success-arrives-before-earlier-syn"),
    pytest.param([dict(), dict(kind="success", offset=30, dst="10.77.30.21")], id="different-target"),
    pytest.param([dict(), dict(kind="success", offset=30, src="10.77.20.21")], id="different-source"),
    pytest.param([dict(offset=i) for i in range(25)] + [dict(kind="success", offset=30)], id="25-syn-labels-are-not-auth-failures"),
    pytest.param([dict(kind="failure", sid=5710), dict(kind="success", offset=30)], id="host-failure5710-then-success"),
    pytest.param([dict(kind="failure", sid=5716), dict(kind="success", offset=30)], id="host-failure5716-then-success"),
    pytest.param([dict(kind="failure", sid=5720), dict(kind="success", offset=30)], id="host-failure5720-then-success"),
    pytest.param([
        *[dict(kind="failure", offset=i, raw={"rule":{"groups":["authentication_failed"]},
               "data":{"srcip":"10.77.20.20","dstip":"10.77.30.20","dstuser":"fixture-user"}})
          for i in range(3)],
        dict(kind="success", offset=30, raw={"rule":{"groups":["authentication_success"]},
             "data":{"srcip":"10.77.20.20","dstip":"10.77.30.20","dstuser":"fixture-user"}}),
    ], id="declared-failures-and-success-still-not-compromise-proof"),
    pytest.param([dict(kind="generic", signature="BRUTE observation"),
                  dict(kind="generic", offset=30, signature="AUTHENTICATION SUCCESS")], id="signature-words-only"),
    pytest.param([dict(), dict(kind="generic", offset=30, signature="AUTHENTICATION SUCCESS")], id="success-phrase-without-native-rule"),
    pytest.param([dict(), dict(kind="generic", offset=30, signature="Accepted password for fixture-user")], id="accepted-password-phrase-only"),
    pytest.param([dict(), dict(kind="generic", offset=30, sid=5715, engine=EngineType.SNORT)], id="native-success-id-on-other-engine"),
    pytest.param([dict(kind="generic", sid=5716, engine=EngineType.SURICATA),
                  dict(kind="success", offset=30)], id="native-failure-id-on-other-engine"),
    pytest.param([dict(kind="generic", signature="BRUTE AUTHENTICATION SUCCESS")], id="single-record-has-both-words"),
    pytest.param([dict(), dict(kind="success", offset=30, raw={"rule":{"groups":["sshd"]}})], id="no-outcome-in-raw-source"),
    pytest.param([dict(), dict(kind="success", offset=30, raw={"rule":{"groups":["authentication_failed"]}})], id="contradictory-outcome-in-raw-source"),
    pytest.param([
        dict(kind="failure", raw={"data":{"dstuser":"fixture-first"}}),
        dict(kind="success", offset=30, raw={"data":{"dstuser":"fixture-other"}}),
    ], id="different-account-labels"),
    pytest.param([
        dict(kind="failure", raw={"data":{"srcip":"10.77.20.20","dstuser":"fixture-user"}}),
        dict(kind="success", offset=30, raw={"data":{"srcip":"10.77.20.20","dstuser":"fixture-user"}}),
    ], id="host-destination-evidence-missing"),
    pytest.param([
        *[dict(kind="failure", event_id="synthetic-duplicate", raw={"id":"synthetic-same-native-record"})
          for _ in range(3)], dict(kind="success", offset=30),
    ], id="repeated-failure-label-is-not-distinct-authentication-evidence"),
    pytest.param([dict(), dict(kind="generic", offset=30, engine=EngineType.SURICATA,
                              signature="AUTHENTICATION SUCCESS")], id="success-text-on-network-event"),
])
def test_authentication_labels_do_not_create_a_confirmed_incident(events):
    engine = CorrelationEngine(window_minutes=30)
    alerts = [_synthetic_auth_alert(**value) for value in events]
    originals = [alert.model_dump() for alert in alerts]

    for alert in alerts:
        assert engine.process_alert(alert) is None

    # Withholding an unsupported incident must not change source observations.
    assert [alert.model_dump() for alert in alerts] == originals
    assert all(alert.data_provenance == DataProvenance.SYNTHETIC for alert in alerts)


@pytest.mark.parametrize("auth_signature", [
    "sshd: authentication success.",
    "Accepted password for fixture-user",
    "AUTHENTICATION SUCCESS following BRUTE observation",
])
def test_auth_labels_do_not_promote_an_existing_recon_web_candidate(auth_signature):
    engine = CorrelationEngine(window_minutes=30)
    now = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
    recon = NormalizedAlert(
        id="synthetic-recon", timestamp=now, engine=EngineType.SURICATA,
        event_type=EventType.ALERT, data_provenance=DataProvenance.SYNTHETIC,
        signature="Port Scan", sid=9000001, src_ip="10.77.20.20",
        dst_ip="10.77.30.20", severity=Severity.MEDIUM,
    )
    web = NormalizedAlert(
        id="synthetic-web", timestamp=now + timedelta(seconds=10), engine=EngineType.SURICATA,
        event_type=EventType.ALERT, data_provenance=DataProvenance.SYNTHETIC,
        signature="SQL Injection Attempt", sid=9010001, src_ip="10.77.20.20",
        dst_ip="10.77.30.20", severity=Severity.HIGH,
    )
    assert engine.process_alert(recon) is None
    before = engine.process_alert(web)
    assert before is not None and before.activity_status == "SUSPICIOUS_ATTEMPT"
    auth = _synthetic_auth_alert(kind="success", offset=30, signature=auth_signature)
    after = engine.process_alert(auth)

    assert after is not None
    assert after.attack_stages == before.attack_stages
    assert after.activity_status == "SUSPICIOUS_ATTEMPT"
    assert after.highest_severity == before.highest_severity == Severity.HIGH
    assert "Confirmed Account Takeover" not in after.verdict


def test_source_critical_web_alert_retains_existing_priority_without_auth_confirmation():
    engine = CorrelationEngine(window_minutes=30)
    web = NormalizedAlert(
        id="synthetic-critical-web", timestamp=datetime(2026, 11, 25, 12, 0, tzinfo=UTC),
        engine=EngineType.SURICATA, event_type=EventType.ALERT,
        data_provenance=DataProvenance.SYNTHETIC,
        signature="Critical Web Exploit Attempt", sid=9010040,
        src_ip="10.77.20.20", dst_ip="10.77.30.20", severity=Severity.CRITICAL,
    )
    before = engine.process_alert(web)
    after = engine.process_alert(_synthetic_auth_alert(kind="success", offset=30))

    assert before is not None and after is not None
    assert before.highest_severity == after.highest_severity == Severity.CRITICAL
    assert before.activity_status == after.activity_status == "SUSPICIOUS_ATTEMPT"
    assert "Confirmed Account Takeover" not in after.verdict

