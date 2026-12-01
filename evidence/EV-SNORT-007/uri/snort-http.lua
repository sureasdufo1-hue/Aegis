HOME_NET = '10.77.30.0/24'
EXTERNAL_NET = '!$HOME_NET'
include 'snort_defaults.lua'
classifications = default_classifications
references = default_references
stream = {}
stream_ip = {}
stream_tcp = {}
stream_udp = {}
stream_icmp = {}
http_inspect = {}
wizard = default_wizard
binder = {
 { when = { proto = 'tcp', ports = '80', role = 'server' }, use = { type = 'http_inspect' } },
 { when = { service = 'http' }, use = { type = 'http_inspect' } },
 { use = { type = 'wizard' } }
}
ips = { enable_builtin_rules = false, variables = default_variables, include = '/var/lib/soc-lab-web-auth/20261125-snort-web-uri-01/candidate-9100-local-r4.rules' }
-- Preserve SID 9100002's declared both/by_src 25-events/5-seconds policy in Snort 3.
event_filter = {
    { gid = 1, sid = 9100002, type = 'both', track = 'by_src', count = 25, seconds = 5 }
}

alert_json = { file = true, limit = 1, fields = 'timestamp seconds pkt_num proto src_addr dst_addr src_port dst_port ip_id tcp_seq tcp_ack tcp_flags tcp_len b64_data gid sid rev rule msg service' }

search_engine = { detect_raw_tcp = false }
