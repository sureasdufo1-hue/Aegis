"""Source regression for neutral auth-volume counterparts; not native evidence."""
from pathlib import Path

import pytest
from test_snort3_source_syntax_contract import event_filter_row, rows

ROOT = Path(__file__).resolve().parents[1]


def test_existing_twelve_rule_bytes_remain_an_exact_prefix():
    before = (ROOT / "evidence/EV-SNORT-009/source/9100-local.rules").read_bytes()
    current = (ROOT / "snort/rules/9100-local.rules").read_bytes()
    assert current.startswith(before)
    assert set(rows(current)) - set(rows(before)) == {9100040, 9100041}


@pytest.mark.parametrize("sid,count,seconds", [(9100040, 5, 30), (9100041, 10, 60)])
def test_auth_filters_match_nth_event_once_per_window_without_detection_filter(sid, count, seconds):
    config = (ROOT / "snort/config/snort.lua").read_text(encoding="utf-8")
    assert event_filter_row(config, sid) == {
        "gid": 1, "sid": sid, "type": "both", "track": "by_src", "count": count, "seconds": seconds}
    rule = rows()[sid]
    assert b"detection_filter" not in rule and b"threshold:" not in rule
    assert b"classtype:misc-activity;" in rule and b"rev:1;" in rule
    assert b"SNORT-ANOMALY:" in rule
    for unsupported in (b"authentication failure", b"brute force", b"T1110", b"mitre", b"Credential Access"):
        assert unsupported not in rule


def test_ssh_match_and_http_buffers_keep_suricata_r3_selection_scope():
    source = rows()
    assert source[9100040].startswith(b"alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (")
    assert b"flow:to_server; flags:S;" in source[9100040]
    post = source[9100041]
    assert post.startswith(b"alert http $EXTERNAL_NET any -> $HOME_NET [80,443,3000] (")
    assert b'ip_proto:6; flow:established,to_server; http_method; content:"POST"; http_uri; content:"/login";' in post
    assert b"nocase" not in post and b"fast_pattern" not in post
    config = (ROOT / "snort/config/snort.lua").read_text(encoding="utf-8")
    assert "search_engine = { detect_raw_tcp = false }" in config
    assert event_filter_row(config) == {
        "gid": 1, "sid": 9100002, "type": "both", "track": "by_src", "count": 25, "seconds": 5}
