"""Pure source compatibility contract for the pinned Snort 3 syntax correction.

Native -T and same-PCAP behavior still require separate evidence.
"""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / 'snort/rules/9100-local.rules'
CONFIG = ROOT / 'snort/config/snort.lua'
ORIGINAL_ROW_SHA = {
    9100001: 'd286f3b71417730df2d30b10e5734612d12016de7b0385fcc2637bffbd582896',
    9100002: 'e27ec8070fcebfef3331ceba70f970bb0da2b05eea6035bb7ed0cc0f1a2e0b6d',
    9100010: '38ffca440519848d9509908960370959461083c00ba5b15c4a741c1dfc66db58',
    9100011: '5d990bbdaa8073a22eb7cd3d29ebb83aaf026c9b418904de29578cc6295fe108',
    9100012: '5a56dbf69f04917cdbdd7498bf66e1f7cdf259c9b53b534f2f257bdcb4f5816c',
    9100013: '9bbfa105d9b1b19ab82739d5ccc2045a07b2163151294e006a6369ba0027681a',
    9100020: '58d261e4e5d300b559666d323b58e91596a2b1b21aafb8af2458cdeda12ac961',
    9100021: '8ef42feeed8dac1a50f2342fc2c0eee4674110c068b8a6443f9c04e8b9b1bbd7',
    9100022: '23a7f1d6e367ba63ca4df04b201e09b3a5ab365f3a945de687b93d0caab5046d',
    9100030: 'b945b775ea3726429ee5fb59c38af99900e2ea04991c7fd7c4006e91a4ab1814',
}


def rows():
    result = {}
    for line in RULES.read_bytes().splitlines():
        if line.startswith(b'alert '):
            sid = int(re.search(rb'\bsid:(\d+);', line)[1])
            if sid in result:
                raise AssertionError('Duplicate SID in the whole ten-rule file')
            result[sid] = line
    return result


def event_filter_row(text):
    tables = re.findall(r'\bevent_filter\s*=\s*\{\s*\{([^{}]*)\}\s*,?\s*\}', text)
    if len(tables) != 1:
        raise ValueError('Exactly one explicit event-filter row is required')
    result = {}
    for token in tables[0].split(','):
        match = re.fullmatch(r"\s*(\w+)\s*=\s*('[^']*'|\d+)\s*", token)
        if not match or match[1] in result:
            raise ValueError('Unexpected or duplicate event-filter field')
        result[match[1]] = match[2][1:-1] if match[2].startswith("'") else int(match[2])
    return result


class SnortSourceContractTests(unittest.TestCase):
    def test_all_ten_existing_sids_are_retained_once(self):
        self.assertEqual(set(rows()), set(ORIGINAL_ROW_SHA))

    def test_only_the_two_corrected_sids_increment_revision(self):
        for sid, line in rows().items():
            expected = 3 if sid in (9100002, 9100010) else 2
            self.assertEqual(int(re.search(rb'\brev:(\d+);', line)[1]), expected, sid)

    def test_other_eight_rule_rows_are_byte_identical(self):
        for sid, line in rows().items():
            if sid not in (9100002, 9100010):
                self.assertEqual(hashlib.sha256(line).hexdigest(), ORIGINAL_ROW_SHA[sid], sid)

    def test_corrected_rows_have_no_payload_or_policy_tuning(self):
        flood = rows()[9100002].replace(b'rev:3;', b'rev:2;')
        if b'threshold:' not in flood:
            flood = flood.replace(b'icode:0; classtype:', b'icode:0; threshold:type both, track by_src, count 25, seconds 5; classtype:')
        sql = rows()[9100010].replace(b'rev:3;', b'rev:2;').replace(b'distance 1;', b'distance:1;')
        self.assertEqual(hashlib.sha256(flood).hexdigest(), ORIGINAL_ROW_SHA[9100002])
        self.assertEqual(hashlib.sha256(sql).hexdigest(), ORIGINAL_ROW_SHA[9100010])

    def test_embedded_legacy_threshold_is_removed(self):
        self.assertNotIn(b'threshold:', rows()[9100002])
        self.assertNotIn(b'detection_filter:', rows()[9100002])

    def test_content_uses_snort_comma_modifier_and_distance_argument(self):
        self.assertIn(b'content:"union",nocase;', rows()[9100010])
        self.assertIn(b'content:"select",nocase,distance 1;', rows()[9100010])
        self.assertNotIn(b'distance:1', rows()[9100010])
        self.assertNotIn(b'http_uri;', rows()[9100010])

    def test_matching_event_filter_preserves_declared_both_policy(self):
        self.assertEqual(event_filter_row(CONFIG.read_text(encoding='utf-8')),
            dict(gid=1, sid=9100002, type='both', track='by_src', count=25, seconds=5))

    def test_rule_source_is_included_exactly_once(self):
        config = CONFIG.read_text(encoding='utf-8')
        self.assertEqual(config.count('/usr/local/etc/snort/rules/9100-local.rules'), 1)
        self.assertEqual(len(re.findall(r"\binclude\s*=\s*'/usr/local/etc/snort/rules/9100-local.rules'", config)), 1)

    def test_policy_reader_rejects_duplicate_or_unknown_fields(self):
        for row in ["gid=1,gid=1,sid=9100002", "gid=1,unknown=function() end"]:
            with self.assertRaises(ValueError):
                event_filter_row('event_filter = { {' + row + '} }')

    def test_inspector_and_builtin_settings_are_preserved(self):
        config = CONFIG.read_text(encoding='utf-8')
        self.assertIn('enable_builtin_rules = true', config)
        for module in ('stream', 'stream_ip', 'stream_tcp', 'stream_udp', 'stream_icmp',
                       'http_inspect', 'http2_inspect', 'dns', 'ssl', 'ssh', 'ftp_server', 'ftp_client'):
            self.assertRegex(config, re.compile(r'\b' + module + r'\s*=\s*\{\s*\}'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
