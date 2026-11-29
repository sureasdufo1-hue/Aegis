"""Source regression for neutral auth-volume counterparts; not native evidence."""
import hashlib
from pathlib import Path

import pytest
from test_snort3_source_syntax_contract import event_filter_row, rows

ROOT = Path(__file__).resolve().parents[1]


def test_auth_snapshot_preserves_twelve_rows_and_current_auth_rows_are_unchanged():
    before = (ROOT / "evidence/EV-SNORT-009/source/9100-local.rules").read_bytes()
    auth_snapshot = (ROOT / "evidence/EV-SNORT-011/source/9100-local.rules").read_bytes()
    current = (ROOT / "snort/rules/9100-local.rules").read_bytes()
    assert hashlib.sha256(auth_snapshot).hexdigest() == "5de51d0b79f1c8ff9cada2bff4cd3a91d01ce8c663c496473c482d7622ce683b"
    assert auth_snapshot.startswith(before)
    historical, active = rows(auth_snapshot), rows(current)
    assert set(historical) - set(rows(before)) == {9100040, 9100041}
    assert set(active) == set(historical)
    # The later C2 direction correction changes only 9100030; retain the auth
    # delivery's original prefix proof without asserting a frozen current file.
    for sid in set(historical) - {9100030}:
        assert active[sid] == historical[sid]
    assert active[9100030] != historical[9100030]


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
