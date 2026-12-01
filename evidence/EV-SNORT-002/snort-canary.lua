HOME_NET = '10.77.30.0/24'
EXTERNAL_NET = '!$HOME_NET'
include 'snort_defaults.lua'
ips = { enable_builtin_rules = false, variables = default_variables, rules = [[
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"SOC-LAB: Benign ICMP Offline Validation Marker"; itype:8; icode:0; content:"|53 4F 43 2D 4C 41 42 2D 45 56 45 2D 54 45 53 54|"; sid:9199001; rev:1;)
]] }
alert_json = { file = true, limit = 1, fields = 'timestamp seconds pkt_num proto src_addr dst_addr gid sid rev rule msg icmp_type icmp_code icmp_id icmp_seq b64_data' }
