"""Local repository declarations, not new native/live detection evidence.

No private runtime candidate, PCAP, deployment or event dataset is required.
"""
import hashlib
import re
from pathlib import Path

import pytest

from dashboard import rules_manager, telemetry
from scripts.validate_rules import RuleValidator

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = 'suricata/rules/9020-auth-bruteforce.rules'
SOURCE = ROOT / RELATIVE
APPROVED_SHA256 = '4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469'
MATCHING = {
    9020001: ('alert tcp $EXTERNAL_NET any -> $HOME_NET 22 '
              '(flow:to_server; flags:S; threshold:type both, track by_src, count 5, seconds 30; sid:9020001;)'),
    9020010: ('alert http $EXTERNAL_NET any -> $HOME_NET [80,443,3000] '
              '(flow:established,to_server; http.method; content:"POST"; http.uri; content:"/login"; '
              'threshold:type both, track by_src, count 10, seconds 60; sid:9020010;)'),
}
MESSAGES = {
    9020001: 'SOC-ANOMALY: SSH-port TCP SYN packet volume threshold matched (5 packets in 30 seconds)',
    9020010: 'SOC-ANOMALY: HTTP POST request volume to login URI threshold matched (10 requests in 60 seconds)',
}


def active_lines():
    return [line.strip() for line in SOURCE.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def matching_statement(line):
    # Remove only presentation/classification/revision; retain all match options,
    # exact SID and rule header. These criteria predate the claim correction.
    line = re.sub(r'\bmsg:"[^"]*";\s*', '', line)
    line = re.sub(r'\b(?:classtype|rev|metadata):[^;]*;\s*', '', line)
    return re.sub(r'\s+', ' ', line).strip().replace('; )', ';)')


def test_canonical_bytes_bind_exact_reviewed_candidate_without_private_file_dependency():
    raw = SOURCE.read_bytes()
    assert len(raw) == 1161
    assert hashlib.sha256(raw).hexdigest() == APPROVED_SHA256
    assert len(active_lines()) == 2


@pytest.mark.parametrize('sid', [9020001, 9020010])
def test_only_revision_classification_and_claims_changed_not_packet_or_request_matching(sid):
    choices = [line for line in active_lines() if re.search(rf'\bsid:{sid};', line)]
    assert len(choices) == 1
    statement = choices[0]
    assert matching_statement(statement) == MATCHING[sid]
    assert re.search(r'\brev:3;', statement)
    assert 'classtype:misc-activity;' in statement
    assert f'msg:"{MESSAGES[sid]}";' in statement
    assert 'attack_technique' not in statement and not re.search(r'\bstage\s*:', statement)
    assert 'T1110' not in statement
    for unsupported in ('potential brute force', 'auth failure', 'password guessing', 'confirmed', 'compromise'):
        assert unsupported not in statement.lower()


def test_actual_repository_catalog_is_source_only_without_mitre_or_live_hits(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError('LOCAL_SOURCE_CATALOG_MUST_NOT_LOAD_TELEMETRY')
    monkeypatch.setattr(telemetry, 'load_normalized_alerts', forbidden)
    rows = [row for row in rules_manager.get_repository_detection_rules(ROOT)
            if row['engine'] == 'Suricata' and row['file'] == RELATIVE]
    assert [(row['gid'], row['sid'], row['rev']) for row in rows] == [(1, 9020001, 3), (1, 9020010, 3)]
    for row in rows:
        assert row['status'] == 'SOURCE_ONLY' and row['runtime_status'] == 'NOT VERIFIED'
        assert row['classtype'] == 'misc-activity' and row['stage'] == 'Detection'
        assert row['mitre_id'] == '' and row['mitre_ids'] == [] and row['mitre_technique'] == ''
        assert row['mitre_mapping_status'] == 'NOT VERIFIED'
        assert row['msg'] == MESSAGES[row['sid']] and row['raw'] in active_lines()
        assert row['line'] > 0 and row['engine_version'] == '8.0.6'
        assert all(field not in row for field in ('hits', 'last_seen', 'active_threats', 'runtime_pass'))


def test_actual_repository_suricata_static_sid_scan_has_unique_auth_owners():
    validator = RuleValidator(ROOT)
    assert validator.parse_suricata_rules() > 2
    assert all(validator.suricata_sids[sid][0] == RELATIVE for sid in MATCHING)
    assert not [finding for finding in validator.findings
                if finding.severity == 'ERROR' or finding.message.startswith('Duplicate SID ')]
