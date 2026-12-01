HOME_NET = '10.77.30.0/24'
EXTERNAL_NET = '!$HOME_NET'
include 'snort_defaults.lua'
classifications = default_classifications
ips = { enable_builtin_rules = false, variables = default_variables, rules = [[
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SNORT-RECON: TCP SYN Burst Pattern"; flags:S; sid:9100023; rev:1;)
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"SNORT-INFO: ICMP Ping Echo Diagnostic"; itype:8; icode:0; classtype:misc-activity; sid:9100001; rev:2;)
]] }
event_filter = { { gid = 1, sid = 9100023, type = 'both', track = 'by_src', count = 3, seconds = 10 } }
alert_json = { file = true, limit = 1, fields = 'timestamp seconds pkt_num proto src_addr dst_addr src_port dst_port ip_id tcp_seq tcp_ack tcp_flags tcp_len icmp_type icmp_code icmp_id icmp_seq b64_data gid sid rev rule msg' }
