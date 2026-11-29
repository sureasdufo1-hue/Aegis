-- ==============================================================================
-- Snort 3.12.2.0 Baseline Configuration for SOC Detection & Monitoring Lab
-- Reference: SOC Architecture HLD v1.0 / LLD v1.0 / Implementation Plan Phase 14
-- Completion Gate: GATE-SNORT-01
-- ==============================================================================

-- Keep the approved design path as the default; a private validation run may
-- override ips.include explicitly with --lua after this file is loaded.
RULE_PATH = RULE_PATH or '/usr/local/etc/snort/rules'
local soc_lab_rule_path = RULE_PATH
include 'snort_defaults.lua'
RULE_PATH = soc_lab_rule_path

HOME_NET = '10.77.30.0/24'
EXTERNAL_NET = '!$HOME_NET'
HTTP_PORTS = '80,8080,8000,3000,8501,8443,443'
SSH_PORTS = '22'

-- snort_defaults.lua creates these tables before the fixed lab nets/ports
-- above are applied; wire the approved values into the actual IPS variables.
default_variables.nets = {
    HOME_NET = HOME_NET,
    EXTERNAL_NET = EXTERNAL_NET,
    DNS_SERVERS = HOME_NET,
    FTP_SERVERS = HOME_NET,
    HTTP_SERVERS = HOME_NET,
    SIP_SERVERS = HOME_NET,
    SMTP_SERVERS = HOME_NET,
    SQL_SERVERS = HOME_NET,
    SSH_SERVERS = HOME_NET,
    TELNET_SERVERS = HOME_NET,
}
default_variables.paths.RULE_PATH = RULE_PATH
default_variables.ports.HTTP_PORTS = HTTP_PORTS
default_variables.ports.SSH_PORTS = SSH_PORTS
classifications = default_classifications
references = default_references

-- Network inspectors
stream = { }
stream_ip = { }
stream_tcp = { }
stream_udp = { }
stream_icmp = { }

-- Application Inspectors
http_inspect = { }
http2_inspect = { }
dns = { }
ssl = { }
ssh = { }
ftp_server = default_ftp_server
ftp_client = { }
ftp_data = { }

-- Bind the retained inspectors explicitly. SSL inspection does not decrypt TLS.
wizard = default_wizard
binder = {
    { when = { proto = 'tcp', ports = '80 8080 8000 3000 8501', role = 'server' }, use = { type = 'http_inspect' } },
    { when = { proto = 'tcp', ports = '443 8443', role = 'server' }, use = { type = 'ssl' } },
    { when = { proto = 'tcp', ports = '22', role = 'server' }, use = { type = 'ssh' } },
    { when = { proto = 'tcp', ports = '53', role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'udp', ports = '53', role = 'server' }, use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '21', role = 'server' }, use = { type = 'ftp_server' } },
    { when = { proto = 'tcp', ports = '20', role = 'server' }, use = { type = 'ftp_data' } },
    { when = { service = 'http' }, use = { type = 'http_inspect' } },
    { when = { service = 'http2' }, use = { type = 'http2_inspect' } },
    { when = { service = 'dns' }, use = { type = 'dns' } },
    { when = { service = 'ssl' }, use = { type = 'ssl' } },
    { when = { service = 'ssh' }, use = { type = 'ssh' } },
    { when = { service = 'ftp' }, use = { type = 'ftp_server' } },
    { when = { service = 'ftp-data' }, use = { type = 'ftp_data' } },
    { use = { type = 'wizard' } }
}

-- Retain the pinned passive offline default: inspect rebuilt TCP, not raw TCP.
search_engine = { detect_raw_tcp = false }

-- Detection Engine & Rules
ips = {
    enable_builtin_rules = true,
    variables = default_variables,
    include = RULE_PATH .. '/9100-local.rules',
}

-- Preserve SID 9100002's declared both/by_src 25-events/5-seconds policy in Snort 3.
event_filter = {
    { gid = 1, sid = 9100002, type = 'both', track = 'by_src', count = 25, seconds = 5 },
    { gid = 1, sid = 9100040, type = 'both', track = 'by_src', count = 5, seconds = 30 },
    { gid = 1, sid = 9100041, type = 'both', track = 'by_src', count = 10, seconds = 60 }
}

-- Alerts & Telemetry Outputs
alert_fast = {
    file = true,
    packet = false,
    limit = 0
}

alert_json = {
    file = true,
    limit = 0,
    fields = 'timestamp seconds action class dir dst_addr dst_ap dst_port eth_dst eth_len eth_src eth_type gid sid rev msg b64_data pkt_gen pkt_len pkt_num proto rule service src_addr src_ap src_port target tcp_ack tcp_flags tcp_len tcp_seq tcp_win tos ttl udp_len'
}

-- Logging stats
perf_monitor = {
    modules = { },
    output = 'console'
}
