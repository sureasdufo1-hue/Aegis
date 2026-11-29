"""Source-only contract for the proposed general Snort configuration/web rules.

Prepared privately for promotion after Root's separate native acceptance.
Once promoted to tests/, this module checks canonical repository sources.
It never imports product code, executes Snort, sends traffic, or proves alerts.
Native -T, same-PCAP behavior, and operational protection need their own evidence.
"""

import hashlib
import re
import unittest
from pathlib import Path

ROOT = next(parent for parent in Path(__file__).resolve().parents
            if (parent / 'AGENTS.md').is_file())
RULES = ROOT / 'snort/rules/9100-local.rules'
CONFIG = ROOT / 'snort/config/snort.lua'
APPROVED_REVISIONS = {
    9100001: 2, 9100002: 3,
    9100010: 5, 9100011: 3, 9100012: 3, 9100013: 3,
    9100014: 1, 9100015: 1,
    9100020: 2, 9100021: 2, 9100022: 2, 9100030: 3,
    9100040: 1, 9100041: 1,
}
WEB_SIDS = (9100010, 9100011, 9100012, 9100013, 9100014, 9100015)
# Root's initial 2026-11-25 preimage, whole-file SHA256:
# 007aa03e29258565a75119e4a90ba62a3908bbd066506a42b558900e5c488524.
# Per-row hashes exclude newline framing, matching the existing source contract.
UNCHANGED_ROW_SHA = {
    9100001: 'd286f3b71417730df2d30b10e5734612d12016de7b0385fcc2637bffbd582896',
    9100002: '3cdec760b98599a5492d6ff87144c5f01eb58b19d0269b5a0cd25fb89752fcce',
    9100020: '58d261e4e5d300b559666d323b58e91596a2b1b21aafb8af2458cdeda12ac961',
    9100021: '8ef42feeed8dac1a50f2342fc2c0eee4674110c068b8a6443f9c04e8b9b1bbd7',
    9100022: '23a7f1d6e367ba63ca4df04b201e09b3a5ab365f3a945de687b93d0caab5046d',
}
# Historical C2 r2 is intentionally changed by the separate outbound-direction
# correction. Keep its preimage as history, never label the r3 target unchanged.
C2_R2_ROW_SHA = 'b945b775ea3726429ee5fb59c38af99900e2ea04991c7fd7c4006e91a4ab1814'
SQL_BOUNDARY_PCRE = rb'pcre:"/\bunion\b(?:\s|\/\*.*?\*\/|\+)+(?:all\s+)?\bselect\b/i";'
JNDI_PCRE = rb'pcre:"/\$\{jndi:(ldap|rmi|dns):\/\//i";'


def rows(data=None):
    """Read this small rule source strictly; this is not a Snort parser."""
    if data is None:
        data = RULES.read_bytes()
    result = {}
    for line in data.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(b'#'):
            continue
        if not stripped.startswith(b'alert ') or not stripped.endswith(b')'):
            raise ValueError('Unexpected non-comment rule-source row')
        sid_tokens = re.findall(rb'\bsid\s*:\s*(\d+)\s*;', stripped)
        rev_tokens = re.findall(rb'\brev\s*:\s*(\d+)\s*;', stripped)
        if len(sid_tokens) != 1 or len(rev_tokens) != 1:
            raise ValueError('Exactly one SID and revision per row are required')
        sid, rev = int(sid_tokens[0]), int(rev_tokens[0])
        if not 9100000 <= sid <= 9199999 or rev < 1:
            raise ValueError('SID outside allocated Snort range or invalid revision')
        if sid in result:
            raise ValueError('Duplicate SID in the whole source file')
        result[sid] = line
    return result


def active_lua(text):
    """Remove this configuration's line comments before checking declarations."""
    return '\n'.join(line.split('--', 1)[0] for line in text.splitlines())


def event_filter_row(text, sid=9100002):
    text = active_lua(text)
    tables = re.findall(r'\bevent_filter\s*=\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}', text)
    if len(tables) != 1 or len(re.findall(r'\bevent_filter\s*=', text)) != 1:
        raise ValueError('Exactly one explicit event-filter table is required')
    allowed = {'gid', 'sid', 'type', 'track', 'count', 'seconds'}
    rows = re.findall(r'\{([^{}]*)\}', tables[0])
    if not rows or re.sub(r'\{[^{}]*\}', '', tables[0]).strip(' \r\n\t,'):
        raise ValueError('Explicit event-filter rows are required')
    results = {}
    for row in rows:
        result = {}
        for token in row.split(','):
            match = re.fullmatch(r"\s*(\w+)\s*=\s*('[^']*'|\d+)\s*", token)
            if not match or match[1] not in allowed or match[1] in result:
                raise ValueError('Unexpected, unknown or duplicate event-filter field')
            result[match[1]] = match[2][1:-1] if match[2].startswith("'") else int(match[2])
        if set(result) != allowed or result['sid'] in results:
            raise ValueError('Missing required field or duplicate event-filter SID')
        results[result['sid']] = result
    if sid not in results:
        raise ValueError('Requested event-filter SID is absent')
    return results[sid]


class SnortSourceContractTests(unittest.TestCase):
    def test_approved_inventory_revisions_and_strict_sid_reader(self):
        source = rows()
        self.assertEqual(set(source), set(APPROVED_REVISIONS))
        for sid, line in source.items():
            self.assertEqual(int(re.search(rb'\brev:(\d+);', line)[1]), APPROVED_REVISIONS[sid], sid)
        valid = b'alert icmp any any -> any any (sid:9100001; rev:2;)'
        for invalid in (valid + b'\n' + valid,
                        valid.replace(b'sid:9100001;', b'sid:9000001;'),
                        valid.replace(b'sid:9100001;', b'sid:9200000;'),
                        valid.replace(b'sid:9100001;', b'sid:9100001; sid:9100002;'),
                        valid.replace(b'rev:2;', b'')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                rows(invalid)

    def test_other_five_initial_preimage_rows_remain_byte_identical(self):
        source = rows()
        for sid, expected_sha in UNCHANGED_ROW_SHA.items():
            self.assertEqual(hashlib.sha256(source[sid]).hexdigest(), expected_sha, sid)

    def test_c2_r3_binds_internal_initiator_outbound_string_without_execution_claim(self):
        line = rows()[9100030]
        self.assertTrue(line.startswith(b'alert tcp $HOME_NET any -> $EXTERNAL_NET 4444:9999 ('))
        self.assertEqual(line.count(b'flow:to_server,established;'), 1)
        self.assertNotIn(b'from_server', line)
        self.assertEqual(line.count(b'content:"/bin/sh";'), 1)
        self.assertIn(b'msg:"SNORT-MALWARE: Outbound TCP /bin/sh String Indicator (Execution Unconfirmed)";', line)
        self.assertIn(b'classtype:trojan-activity;', line)
        self.assertNotEqual(hashlib.sha256(line).hexdigest(), C2_R2_ROW_SHA)

    def test_web_full_header_fixed_network_and_port_scope(self):
        source = rows()
        header = b'alert http any any -> $HOME_NET [80,443,3000,8080] ('
        for sid in WEB_SIDS:
            line = source[sid]
            self.assertTrue(line.startswith(header), sid)
            self.assertEqual(line.count(b'ip_proto:6;'), 1, sid)
            self.assertEqual(line.count(b'flow:to_server,established;'), 1, sid)
            self.assertNotIn(b'flow:to_client', line, sid)
        config = active_lua(CONFIG.read_text(encoding='utf-8'))
        for declaration in ("HOME_NET = '10.77.30.0/24'", "EXTERNAL_NET = '!$HOME_NET'",
                            "HTTP_PORTS = '80,8080,8000,3000,8501,8443,443'", "SSH_PORTS = '22'"):
            self.assertEqual(config.count(declaration), 1)

    def test_sql_boundary_and_xss_lfi_uri_payload_intents(self):
        source = rows()
        sql = source[9100010]
        self.assertIn(b'content:"union",nocase;', sql)
        self.assertIn(b'content:"select",nocase,distance 1;', sql)
        self.assertIn(SQL_BOUNDARY_PCRE, sql)
        self.assertNotIn(b'distance:1', sql)
        self.assertIn(rb'pcre:"/<script[^>]*>|%3Cscript/i";', source[9100011])
        self.assertIn(b'content:"/etc/passwd";', source[9100012])
        for sid in (9100010, 9100011, 9100012):
            self.assertEqual(source[sid].count(b'http_uri;'), 1, sid)
            for forbidden in (b'http_header;', b'http_client_body;', b'pkt_data;'):
                self.assertNotIn(forbidden, source[sid], sid)

    def test_jndi_family_has_explicit_separate_http_section_buffers(self):
        source = rows()
        buffers = {9100013: b'http_header;', 9100014: b'http_uri;', 9100015: b'http_client_body;'}
        for sid, selected_buffer in buffers.items():
            self.assertIn(JNDI_PCRE, source[sid], sid)
            self.assertEqual(source[sid].count(selected_buffer), 1, sid)
            self.assertIn(b'classtype:attempted-admin;', source[sid], sid)
            for forbidden in set(buffers.values()) - {selected_buffer}:
                self.assertNotIn(forbidden, source[sid], sid)
            self.assertNotIn(b'pkt_data;', source[sid], sid)

    def test_flood_rule_and_matching_event_filter_preserve_25_in_5_both_policy(self):
        flood = rows()[9100002]
        self.assertNotIn(b'threshold:', flood)
        self.assertNotIn(b'detection_filter:', flood)
        self.assertEqual(event_filter_row(CONFIG.read_text(encoding='utf-8')),
                         {'gid': 1, 'sid': 9100002, 'type': 'both', 'track': 'by_src', 'count': 25, 'seconds': 5})

    def test_event_filter_reader_rejects_duplicate_unknown_or_incomplete_policy(self):
        valid = "gid=1,sid=9100002,type='both',track='by_src',count=25,seconds=5"
        invalid_rows = (valid + ',gid=1', valid + ',unknown=1',
                        valid.replace('seconds=5', 'seconds=function() end'),
                        valid.replace(',seconds=5', ''))
        for row in invalid_rows:
            with self.subTest(row=row), self.assertRaises(ValueError):
                event_filter_row('event_filter = { {' + row + '} }')
        duplicate_table = 'event_filter = { {' + valid + '} }\n'
        with self.assertRaises(ValueError):
            event_filter_row(duplicate_table + duplicate_table)
        with self.assertRaises(ValueError):
            event_filter_row('event_filter = { {' + valid + '}, {' + valid + '} }')

    def test_defaults_load_and_actual_ips_variable_tables_are_wired(self):
        config = active_lua(CONFIG.read_text(encoding='utf-8'))
        self.assertEqual(config.count("include 'snort_defaults.lua'"), 1)
        self.assertIn("RULE_PATH = RULE_PATH or '/usr/local/etc/snort/rules'", config)
        self.assertLess(config.index('local soc_lab_rule_path = RULE_PATH'), config.index("include 'snort_defaults.lua'"))
        self.assertLess(config.index("include 'snort_defaults.lua'"), config.index('RULE_PATH = soc_lab_rule_path'))
        self.assertLess(config.index("include 'snort_defaults.lua'"), config.index("HOME_NET = '10.77.30.0/24'"))
        nets = re.search(r'\bdefault_variables\.nets\s*=\s*\{([^{}]*)\}', config)
        self.assertIsNotNone(nets)
        for name in ('HOME_NET', 'EXTERNAL_NET', 'DNS_SERVERS', 'FTP_SERVERS', 'HTTP_SERVERS',
                     'SIP_SERVERS', 'SMTP_SERVERS', 'SQL_SERVERS', 'SSH_SERVERS', 'TELNET_SERVERS'):
            expected = 'EXTERNAL_NET' if name == 'EXTERNAL_NET' else 'HOME_NET'
            self.assertRegex(nets[1], re.compile(r'\b' + name + r'\s*=\s*' + expected + r'\s*[,\n]'))
        for assignment in ('default_variables.paths.RULE_PATH = RULE_PATH',
                           'default_variables.ports.HTTP_PORTS = HTTP_PORTS',
                           'default_variables.ports.SSH_PORTS = SSH_PORTS',
                           'classifications = default_classifications', 'references = default_references'):
            self.assertEqual(config.count(assignment), 1)
        ips = re.search(r'\bips\s*=\s*\{([^{}]*)\}', config)
        self.assertIsNotNone(ips)
        self.assertRegex(ips[1], r'\bvariables\s*=\s*default_variables\s*,')
        self.assertRegex(ips[1], r'\benable_builtin_rules\s*=\s*true\s*,')

    def test_inspectors_binders_and_rebuilt_tcp_policy_are_explicit(self):
        config = active_lua(CONFIG.read_text(encoding='utf-8'))
        for module in ('stream', 'stream_ip', 'stream_tcp', 'stream_udp', 'stream_icmp',
                       'http_inspect', 'http2_inspect', 'dns', 'ssl', 'ssh', 'ftp_client', 'ftp_data'):
            self.assertRegex(config, re.compile(r'\b' + module + r'\s*=\s*\{\s*\}'))
        self.assertRegex(config, r'\bftp_server\s*=\s*default_ftp_server\b')
        self.assertRegex(config, r'\bwizard\s*=\s*default_wizard\b')
        self.assertRegex(config, r'\bsearch_engine\s*=\s*\{\s*detect_raw_tcp\s*=\s*false\s*\}')
        self.assertNotRegex(config, r'\bdetect_raw_tcp\s*=\s*true\b')
        for service, module in (('http', 'http_inspect'), ('http2', 'http2_inspect'),
                                ('dns', 'dns'), ('ssl', 'ssl'), ('ssh', 'ssh'),
                                ('ftp', 'ftp_server'), ('ftp-data', 'ftp_data')):
            self.assertRegex(config, re.compile(r"when\s*=\s*\{\s*service\s*=\s*'" + service +
                             r"'\s*\}\s*,\s*use\s*=\s*\{\s*type\s*=\s*'" + module + r"'\s*\}"))
        for ports, module in (('80 8080 8000 3000 8501', 'http_inspect'), ('443 8443', 'ssl'),
                              ('22', 'ssh'), ('53', 'dns'), ('21', 'ftp_server'), ('20', 'ftp_data')):
            self.assertRegex(config, re.compile(r"ports\s*=\s*'" + ports +
                             r"'\s*,\s*role\s*=\s*'server'\s*\}\s*,\s*use\s*=\s*\{\s*type\s*=\s*'" + module + r"'"))

    def test_rule_include_json_epoch_fields_and_console_perf_output(self):
        config = active_lua(CONFIG.read_text(encoding='utf-8'))
        self.assertEqual(len(re.findall(r"\binclude\s*=\s*RULE_PATH\s*\.\.\s*'/9100-local.rules'", config)), 1)
        self.assertEqual(config.count('/9100-local.rules'), 1)
        logger = re.search(r'\balert_json\s*=\s*\{([^{}]*)\}', config)
        self.assertIsNotNone(logger)
        self.assertRegex(logger[1], r'\bfile\s*=\s*true\s*,')
        self.assertRegex(logger[1], r'\blimit\s*=\s*0\s*,')
        fields = re.search(r"\bfields\s*=\s*'([^']*)'", logger[1])
        self.assertIsNotNone(fields)
        tokens = fields[1].split()
        self.assertEqual(len(tokens), len(set(tokens)))
        self.assertTrue({'timestamp', 'seconds', 'gid', 'sid', 'rev', 'rule', 'proto',
                         'src_addr', 'src_port', 'dst_addr', 'dst_port', 'b64_data'} <= set(tokens))
        self.assertNotIn('type', tokens)
        self.assertRegex(config, r"\bperf_monitor\s*=\s*\{\s*modules\s*=\s*\{\s*\}\s*,\s*output\s*=\s*'console'\s*\}")


if __name__ == '__main__':
    unittest.main(verbosity=2)
