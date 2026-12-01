"""Local, stdlib-only acceptance of frozen canonical Snort readback results.

No native execution, networking, product parser imports or file replacement.
The full transport report is the authority for preserved native artifact bytes;
the root spec is the authority for input commitments and desired flow counts.
Success here is limited to those frozen flows, not all Snort/SIEM/E2E gates.
"""
import argparse
import base64
from collections import Counter
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
FAMILIES = ('sql','xss','lfi','jndi')
WEB_FAMILY_BY_SID = {'9100010':'sql','9100011':'xss','9100012':'lfi',
                     '9100013':'jndi','9100014':'jndi','9100015':'jndi'}
LEGACY_CUSTOM_SIDS = {9100001,9100002,9100010,9100011,9100012,9100013,
                      9100020,9100021,9100022,9100030}
EXTENDED_CUSTOM_SIDS = LEGACY_CUSTOM_SIDS | {9100014,9100015}
PREFIX = '/opt/soc-lab/snort-3.12.2.0'
CONFIG = '/usr/local/etc/snort/snort.lua'
DEFAULTS = '/usr/local/etc/snort/snort_defaults.lua'
RULES = '/usr/local/etc/snort/rules/9100-local.rules'
DEPLOYED_PATHS = {CONFIG, DEFAULTS, RULES}
DEPLOYED_META_KEYS = {'device','inode','bytes','mtime_ns','ctime_ns','uid','gid','mode','nlink'}
CUSTOM_INVENTORY = [dict(gid=1, sid=sid, rev=rev) for sid, rev in (
    (9100001,2), (9100002,3), (9100010,5), (9100011,3), (9100012,3),
    (9100013,3), (9100014,1), (9100015,1), (9100020,2), (9100021,2),
    (9100022,2), (9100030,2))]
FROZEN_CASES = [dict(key=key, basename=name, bytes=size, sha256=digest,
                     records=records, provenance=provenance) for
    key, name, size, digest, records, provenance in (
    ('normal', 'normal.pcap', 1188,
     'cdbc22080cdd370cb64d53817022a3afccd035e20473dbd5debaea7052ee515e', 10,
     'HISTORICAL_ACTUAL_LAB_CAPTURE'),
    ('sql', 'sql.pcap', 1203,
     '0b7c285d244bba0a0f47a2174d274f31f9d3ecbfe0a7425d7986c632d3b270b5', 10,
     'HISTORICAL_ACTUAL_LAB_CAPTURE'),
    ('synthetic', 'original17.synthetic.pcap', 16193,
     'b9fb9d60d9ed400eff0ccdc2a39860650335bfe1996285f15b3bd168bf596434', 170,
     'SYNTHETIC_OFFLINE_FIXTURE'),
    ('boundary', 'boundary8.synthetic.pcap', 8546,
     'c3a1ee02af22ec4e1a4a7e48718431231ed572a4322b9cd2c81c82a01f0d57b2', 88,
     'SYNTHETIC_OFFLINE_FIXTURE'))]
INPUT_CAP = 1024 * 1024
ARTIFACT_CAP = 8 * 1024 * 1024
TRANSPORT_CAP = 32 * 1024 * 1024


class VerificationError(RuntimeError):
    pass


def need(condition, code):
    if not condition:
        raise VerificationError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'DUPLICATE_JSON_OBJECT_KEY')
        result[key] = value
    return result


def load_json(raw):
    return json.loads(raw, object_pairs_hook=strict_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(VerificationError('NONFINITE_JSON_VALUE')))


def signature(info):
    return dict(device=info.st_dev, inode=info.st_ino, bytes=info.st_size,
                mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns,
                mode=info.st_mode, nlink=info.st_nlink)


def pinned_read(path, cap, expected=None):
    """Retain stable per-API metadata and three hashes; Windows ctime APIs differ."""
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and 0 <= before.st_size <= cap,
         'BOUNDED_LOCAL_REGULAR_FILE_REQUIRED')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    fd = os.open(path, flags)
    path_before = signature(before)
    cross_keys = tuple(key for key in path_before if os.name != 'nt' or key != 'ctime_ns')
    cross = lambda value: {key:value[key] for key in cross_keys}
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        fd_before = signature(opened)
        need(cross(fd_before) == cross(path_before), 'LOCAL_OPEN_IDENTITY_CHANGED')
        first = stream.read(cap + 1)
        need(len(first) == before.st_size and len(first) <= cap, 'LOCAL_FIRST_READ_BOUND')
        before_hash = sha(first)
        stream.seek(0)
        raw = stream.read(cap + 1)
        stream.seek(0)
        last = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
        after_hash = sha(last)
        fd_after, path_after = signature(after), signature(path.lstat())
        need(path_before == path_after and fd_before == fd_after
             and cross(path_before) == cross(fd_after)
             and len(raw) == len(last) == before.st_size and before_hash == sha(raw) == after_hash,
             'LOCAL_INPUT_CHANGED_DURING_FD_READ')
    if expected is not None:
        need(len(raw) == expected['bytes'] and before_hash == expected['sha256'], 'LOCAL_INPUT_PIN_MISMATCH')
    return raw, dict(path=str(path.resolve()), bytes=len(raw), sha256=before_hash,
                     fd_hash_before=before_hash, fd_hash_after=after_hash,
                     metadata_before=path_before, metadata_after=path_after,
                     fd_metadata_before=fd_before, fd_metadata_after=fd_after,
                     cross_api_identity_fields=list(cross_keys),
                     cross_api_ctime_basis='WINDOWS_PATH_AND_FD_CTIME_NOT_EQUIVALENT_OBSERVED; EACH_STABLE_SEPARATELY' if os.name=='nt' else 'FULL_CROSS_API_CTIME_EQUALITY_REQUIRED',
                     same_fd_whole_file_hashes_equal=True)


def source_path(value):
    need(type(value) is str and value, 'LOCAL_SOURCE_PATH_REQUIRED')
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    resolved = path.resolve()
    need(resolved.is_relative_to(ROOT) and not path.is_symlink(), 'LOCAL_SOURCE_MUST_STAY_IN_REPOSITORY')
    return path


def flow_tuple(row):
    return (row['source'], row['source_port'], row['destination'], row['destination_port'], row['protocol'])


def reverse_tuple(flow):
    return (flow[2], flow[3], flow[0], flow[1], flow[4])


def selected_families(spec):
    available = {str(row['sid']) for row in spec['rules_inventory']}
    expected = {sid:family for sid,family in WEB_FAMILY_BY_SID.items() if sid in available}
    mapping = spec.get('selected_families',expected)
    need(type(mapping) is dict and mapping == expected, 'EXACT_AVAILABLE_SELECTED_SID_FAMILY_MAP_REQUIRED')
    return mapping


def family_expectation(row):
    if 'expected_family_counts' in row:
        return row['expected_family_counts']
    legacy = row['expected_selected_counts']
    need(set(legacy) == {'9100010','9100011','9100012','9100013'}, 'LEGACY_FOUR_SID_EXPECTATIONS_REQUIRED')
    return {WEB_FAMILY_BY_SID[sid]:count for sid,count in legacy.items()}


def wire_expectation(row, mapping):
    if 'expected_wire_counts' in row:
        value = row['expected_wire_counts']
        need(set(value) == set(mapping) and all(type(n) is int and n >= 0 for n in value.values()),
             'EXACT_SELECTED_WIRE_COUNT_EXPECTATION_REQUIRED')
        return value
    if 'expected_family_counts' not in row and set(mapping) == {'9100010','9100011','9100012','9100013'}:
        return row['expected_selected_counts']
    return None


def deployed_descriptors(rows):
    need(type(rows) is list and len(rows) == 3, 'EXACT_THREE_DEPLOYED_FILE_DESCRIPTORS_REQUIRED')
    by_path = {}
    for row in rows:
        need(type(row) is dict and set(row) == {'path','bytes','sha256','metadata'},
             'EXACT_DEPLOYED_DESCRIPTOR_FIELDS_REQUIRED')
        need(type(row['path']) is str and row['path'] in DEPLOYED_PATHS
             and row['path'] not in by_path, 'EXACT_DISTINCT_CANONICAL_DEPLOYED_PATHS_REQUIRED')
        need(type(row['bytes']) is int and 0 < row['bytes'] <= INPUT_CAP
             and type(row['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}',row['sha256']),
             'DEPLOYED_BYTES_AND_SHA256_REQUIRED')
        metadata = row['metadata']
        need(type(metadata) is dict and set(metadata) == DEPLOYED_META_KEYS
             and all(type(value) is int and value >= 0 for value in metadata.values())
             and metadata['bytes'] == row['bytes'] and metadata['uid'] == metadata['gid'] == 0
             and metadata['mode'] == 0o644 and metadata['nlink'] == 1,
             'FULL_ROOT_0644_DEPLOYED_FD_METADATA_REQUIRED')
        by_path[row['path']] = row
    need(set(by_path) == DEPLOYED_PATHS, 'EXACT_CANONICAL_CONFIG_DEFAULTS_RULES_REQUIRED')
    return by_path


def validate_spec(spec):
    need(spec['profile'] == {'kind':'GENERAL_WEB_VALIDATE','detect_raw_tcp':False}
         and spec['profile']['detect_raw_tcp'] is False, 'WEB_RAW_FALSE_SPEC_REQUIRED')
    cases = spec['cases']
    need(type(cases) is list and cases == FROZEN_CASES
         and sum(case['records'] for case in cases) == 278, 'EXACT_FOUR_FROZEN_INPUT_CASES_REQUIRED')
    keys = {case['key'] for case in cases}
    for case in cases:
        need(re.fullmatch(r'[a-z][a-z0-9-]{0,31}', case['key'])
             and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', case['basename'])
             and type(case['bytes']) is int and 0 < case['bytes'] <= INPUT_CAP
             and re.fullmatch(r'[a-f0-9]{64}', case['sha256'])
             and type(case['records']) is int and 0 < case['records'] <= 4096,
             'FROZEN_PCAP_DESCRIPTOR_REQUIRED')
        descriptor = spec['inputs'][case['key']]
        need(all(descriptor[key] == case[key] for key in ('basename','bytes','sha256')),
             'SPEC_CASE_AND_INPUT_COMMITMENT_DIFFER')
        need(case['provenance'] in ('HISTORICAL_ACTUAL_LAB_CAPTURE','SYNTHETIC_OFFLINE_FIXTURE'),
             'EXPLICIT_INPUT_PROVENANCE_REQUIRED')
    inventory = spec['rules_inventory']
    need(type(inventory) is list and inventory == CUSTOM_INVENTORY
         and len({row['sid'] for row in inventory}) == len(inventory)
         and {row['sid'] for row in inventory} in (LEGACY_CUSTOM_SIDS,EXTENDED_CUSTOM_SIDS),
         'EXACT_TWELVE_UNIQUE_FROZEN_RULE_REVISIONS_REQUIRED')
    for row in inventory:
        need(type(row['gid']) is int and row['gid'] == 1 and type(row['sid']) is int
             and 9100000 <= row['sid'] <= 9199999 and type(row['rev']) is int and row['rev'] > 0,
             'FROZEN_CUSTOM_RULE_IDENTITY_REQUIRED')
    mapping = selected_families(spec)
    expectations = spec['detection_expectations']
    need(type(expectations) is list and len(expectations) == 27
         and len({row['case_id'] for row in expectations}) == 27, 'EXACT_27_UNIQUE_FROZEN_FLOW_CASES_REQUIRED')
    need(Counter(row['input_key'] for row in expectations) == Counter(normal=1,sql=1,synthetic=17,boundary=8)
         and Counter(row['data_provenance'] for row in expectations)
             == Counter(HISTORICAL_ACTUAL_LAB_CAPTURE=2,SYNTHETIC_OFFLINE_FIXTURE=25),
         'EXACT_ACTUAL_TWO_AND_SYNTHETIC_TWENTY_FIVE_FLOW_SCOPE_REQUIRED')
    identities = set()
    provenance = {case['key']:case['provenance'] for case in cases}
    for row in expectations:
        need(row['input_key'] in keys and row['protocol'] == 'TCP'
             and row['data_provenance'] == provenance[row['input_key']], 'FLOW_INPUT_PROTOCOL_PROVENANCE_MISMATCH')
        need(type(row['source_port']) is int and type(row['destination_port']) is int
             and 0 < row['source_port'] <= 65535 and 0 < row['destination_port'] <= 65535,
             'EXACT_FLOW_PORTS_REQUIRED')
        need(str(ipaddress.IPv4Address(row['source'])) == row['source']
             and str(ipaddress.IPv4Address(row['destination'])) == row['destination'], 'CANONICAL_IPV4_FLOW_REQUIRED')
        identity = (row['input_key'], flow_tuple(row))
        need(identity not in identities, 'DUPLICATE_EXPECTED_INPUT_FLOW')
        identities.add(identity)
        counts = family_expectation(row)
        need(type(counts) is dict and set(counts) == set(FAMILIES)
             and all(type(value) is int and value >= 0 for value in counts.values()), 'EXACT_FOUR_FAMILY_COUNTS_REQUIRED')
        need(wire_expectation(row,mapping) is not None, 'EXACT_FROZEN_WIRE_COUNTS_REQUIRED_FOR_EVERY_FLOW')
    need(sum(sum(family_expectation(row).values()) for row in expectations) == 11,
         'FROZEN_DESIRED_TOTAL_ELEVEN_REQUIRED')
    deployed = deployed_descriptors(spec['deployed_files'])
    for key,path in (('config',CONFIG),('rules',RULES)):
        need(all(spec['inputs'][key][field] == deployed[path][field] for field in ('bytes','sha256')),
             'REFERENCE_INPUT_AND_CANONICAL_DEPLOYMENT_COMMITMENTS_DIFFER')


def artifacts_from_transport(transport):
    need(transport['result'] == 'PASS' and transport['ssh_exit_code'] == 0, 'SUCCESSFUL_FULL_TRANSPORT_REQUIRED')
    wrapper, helper = transport['remote_wrapper'], transport['helper']
    need(wrapper['result'] == 'PASS' and wrapper['exit_code'] == 0
         and load_json(wrapper['stdout']) == helper, 'EXACT_WRAPPER_HELPER_BINDING_REQUIRED')
    need(helper['phase'] == 'collect' and helper['result'] == 'PASS'
         and helper['parent_full_guard'] == 'PASS', 'PARENT_FULL_COLLECTION_GUARD_REQUIRED')
    need(type(helper['artifacts']) is list and len(helper['artifacts']) <= 160, 'BOUNDED_ARTIFACT_INVENTORY_REQUIRED')
    artifacts = {}
    for row in helper['artifacts']:
        name = row['path']
        path = PurePosixPath(name)
        need(type(name) is str and not path.is_absolute() and '..' not in path.parts
             and '\\' not in name and len(path.parts) <= 4 and name not in artifacts,
             'UNIQUE_SAFE_COLLECTED_ARTIFACT_PATH_REQUIRED')
        need(type(row['bytes']) is int and 0 <= row['bytes'] <= ARTIFACT_CAP
             and re.fullmatch(r'[a-f0-9]{64}', row['sha256']) and type(row['base64']) is str,
             'ARTIFACT_SIZE_HASH_REQUIRED')
        raw = base64.b64decode(row['base64'], validate=True)
        need(len(raw) == row['bytes'] and sha(raw) == row['sha256'], 'ARTIFACT_BASE64_HASH_OR_SIZE_MISMATCH')
        artifacts[name] = dict(raw=raw, receipt=dict(path=name, bytes=len(raw), sha256=sha(raw)))
    need(sum(len(row['raw']) for row in artifacts.values()) <= ARTIFACT_CAP, 'COMBINED_COLLECTED_BYTES_BOUND')
    need('result.json' in artifacts and load_json(artifacts['result.json']['raw']) == helper['job_result'],
         'ORIGINAL_RESULT_ARTIFACT_BINDING_REQUIRED')
    job = helper['job_result']
    for row in job['outputs']:
        need(row['path'] in artifacts, 'MISSING_JOB_OUTPUT_ARTIFACT')
        receipt = artifacts[row['path']]['receipt']
        need(receipt['bytes'] == row['bytes'] and receipt['sha256'] == row['sha256'], 'OUTPUT_RECEIPT_BINDING_MISMATCH')
    return helper, job, artifacts


def expected_commands(job, spec):
    run_id = job['run_id']
    need(re.fullmatch(r'20261125-snort-default-[0-9]{2}', run_id), 'EXACT_DEFAULT_RUN_ID_REQUIRED')
    run = '/var/lib/soc-lab-web-auth/' + run_id
    need(job['unit_name'] == 'soc-snort-default-20261125-' + run_id.rsplit('-',1)[1] + '.service',
         'EXACT_CORRESPONDING_JOB_UNIT_REQUIRED')
    common = [PREFIX + '/bin/snort','--daq','pcap','--daq-dir',PREFIX + '/lib/daq']
    result = [('loader',['/lib64/ld-linux-x86-64.so.2','--list',PREFIX + '/bin/snort']),
              ('version',common + ['-V']), ('daq',common + ['--daq-list']),
              ('T',common + ['-c',CONFIG,'-T','-l',run + '/logs/T'])]
    for case in spec['cases']:
        tag = 'pcap-' + case['key']
        result.append((tag,common + ['-c',CONFIG,'-r',run + '/' + case['basename'],
                                    '-l',run + '/logs/' + tag]))
    return result


def validate_native(job, spec, artifacts):
    need(job['result'] == 'PASS' and job['native_execution_result'] == 'PASS'
         and job['configuration_validation_result'] == 'PASS', 'SUCCESSFUL_NATIVE_OPERATION_REQUIRED_BEFORE_DETECTION_ACCEPTANCE')
    need(job['profile'] == spec['profile'] and job['rules_inventory'] == spec['rules_inventory'],
         'NATIVE_PROFILE_OR_RULE_INVENTORY_MISMATCH')
    need(job['canonical_config_path'] == CONFIG and job['canonical_rules_path'] == RULES
         and job['run_config_and_rules_role'] == 'REFERENCE_COPIES_ONLY_NEVER_EXECUTED'
         and job['cli_path_or_lua_overrides'] is False, 'CANONICAL_ONLY_EXECUTION_RECEIPT_REQUIRED')
    deployed = deployed_descriptors(spec['deployed_files'])
    for phase in ('deployed_before','deployed_after'):
        need(deployed_descriptors(job[phase]) == deployed,
             'CANONICAL_DEPLOYED_FD_HASH_OR_FULL_METADATA_DIFFERS_FROM_ROOT_RECEIPT')
    expected = expected_commands(job, spec)
    commands = job['commands']
    need([(row['tag'],row['argv']) for row in commands] == expected
         and all(type(row['exit_code']) is int and row['exit_code'] == 0 for row in commands),
         'EXACT_ORDERED_SUCCESSFUL_T_BEFORE_ALL_READS_REQUIRED')
    expected_cwd = '/var/lib/soc-lab-web-auth/' + job['run_id'] + '/logs/work'
    cwd_observations = []
    for row in commands:
        need(row['canonical_deployed_files_unchanged_after_command'] is True,
             'MISSING_PER_COMMAND_CANONICAL_DEPLOYMENT_POSTCHECK')
        if 'cwd' in row:
            need(row['cwd'] == expected_cwd, 'NATIVE_CWD_DIFFERS_FROM_OWNED_RUN_WORK_DIRECTORY')
            cwd_observations.append(dict(tag=row['tag'],cwd=row['cwd']))
    for key, descriptor in spec['inputs'].items():
        for phase in ('inputs_before','inputs_after'):
            actual = job[phase][key]
            need(all(actual[field] == descriptor[field] for field in ('basename','bytes','sha256')),
                 'NATIVE_SOURCE_COMMITMENT_DIFFERS_FROM_SPEC')
    need(job['inputs_before'] == job['inputs_after'], 'NATIVE_INPUTS_CHANGED')
    references = {}
    for key,path in (('config',CONFIG),('rules',RULES)):
        descriptor = spec['inputs'][key]
        _raw, references[key] = pinned_read(source_path(descriptor['source']),INPUT_CAP,descriptor)
        for phase in ('inputs_before','inputs_after'):
            actual = job[phase][key]
            need(actual['reference_copy_only'] is True and actual['executed'] is False
                 and actual['canonical_byte_equality_verified'] is True
                 and actual['canonical_path'] == path
                 and actual['canonical_metadata'] == deployed[path]['metadata'],
                 'REFERENCE_COPY_NOT_BOUND_TO_UNEXECUTED_CANONICAL_BYTES')
    test_raw = artifacts['native-T.stdout']['raw'] + artifacts['native-T.stderr']['raw']
    texts = re.findall(rb'^\s*text rules:\s*(\d+)\s*$',test_raw,re.M)
    totals = re.findall(rb'^\s*total rules loaded:\s*(\d+)\s*$',test_raw,re.M)
    builtins = re.findall(rb'^\s*(?:builtin rules|built-in rules):\s*(\d+)\s*$',test_raw,re.M)
    wanted_text_rules = len(spec['rules_inventory'])
    need(len(texts) == len(totals) == len(builtins) == 1 and int(texts[0]) == wanted_text_rules == 12
         and int(totals[0]) == 659 and int(builtins[0]) == 647,
         'NATIVE_T_EXACT_659_TOTAL_12_TEXT_647_BUILTIN_REQUIRED')
    for path in (CONFIG,RULES):
        encoded = path.encode()
        need(test_raw.count(b'Loading ' + encoded + b':') == 1
             and test_raw.count(b'Finished ' + encoded + b':') == 1,
             'NATIVE_T_EXACT_CANONICAL_CONFIG_AND_RULES_LOAD_ONCE_REQUIRED')
    need(commands[3]['rule_load_counters']['text_rules'] == wanted_text_rules
         and commands[3]['rule_load_counters']['total_rules_loaded'] == int(totals[0])
         and commands[3]['rule_load_counters']['builtin_rules_reported'] == [647]
         and commands[3]['rule_load_counters']['builtin_or_other_nontext_difference'] == 647
         and commands[3]['rule_load_counters']['canonical_rules_path'] == RULES
         and commands[3]['rule_load_counters']['canonical_rules_loaded_once'] is True
         and commands[3]['rule_load_counters']['native_reported_builtin_count_verified'] is True,
         'T_COUNTER_RECEIPT_DISAGREES_WITH_NATIVE_BYTES')
    return dict(ordered_command_count=len(commands), all_exit_codes_zero=True,
                text_rules=int(texts[0]), total_rules_loaded=int(totals[0]),
                builtin_rules=int(builtins[0]), canonical_config_path=CONFIG, canonical_rules_path=RULES,
                canonical_deployed_files_before_and_after=list(deployed.values()),
                root_install_receipt_matches_full_deployed_metadata=True,
                reference_sources=references, reference_copies_not_executed=True,
                expected_native_cwd=expected_cwd, recorded_native_cwd_observations=cwd_observations,
                native_cwd_basis='RECORDED_CWD_CHECKED_IF_PRESENT; ABSENT_CWD_NOT_INDEPENDENTLY_OBSERVED',
                native_rule_load_counters=commands[3]['rule_load_counters'],
                operation_pass_is_not_detection_acceptance=True)


def parse_capture(raw, case):
    endian = {b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>'}.get(raw[:4])
    need(endian and len(raw) >= 24, 'CLASSIC_MICROSECOND_PCAP_REQUIRED')
    major, minor, _zone, _accuracy, snaplen, linktype = struct.unpack(endian + 'HHiIII',raw[4:24])
    need((major,minor) == (2,4) and linktype == 1 and 0 < snaplen <= 65535, 'ETHERNET_PCAP_HEADER_REQUIRED')
    offset, records, frame_bytes, flows = 24, 0, 0, {}
    while offset < len(raw):
        need(offset + 16 <= len(raw), 'PCAP_RECORD_HEADER_TRUNCATED')
        sec,usec,caplen,wirelen = struct.unpack_from(endian + 'IIII',raw,offset)
        offset += 16
        need(sec > 0 and usec < 1000000 and 0 < caplen == wirelen <= snaplen
             and offset + caplen <= len(raw), 'PCAP_FRAME_TRUNCATED_OR_TIMESTAMP_INVALID')
        frame = raw[offset:offset+caplen]
        offset += caplen
        records += 1
        frame_bytes += caplen
        need(records <= case['records'] and len(frame) >= 14, 'PCAP_COUNT_OR_ETHERNET_BOUND')
        ip_offset, ether = 14, int.from_bytes(frame[12:14],'big')
        vlan_depth = 0
        while ether in (0x8100,0x88a8):
            need(vlan_depth < 2 and len(frame) >= ip_offset + 4, 'VLAN_HEADER_BOUND')
            ether = int.from_bytes(frame[ip_offset+2:ip_offset+4],'big')
            ip_offset += 4
            vlan_depth += 1
        if ether != 0x0800:
            continue
        packet = frame[ip_offset:]
        need(len(packet) >= 20 and packet[0] >> 4 == 4, 'IPV4_HEADER_BOUND')
        ihl, total = (packet[0] & 15) * 4, int.from_bytes(packet[2:4],'big')
        need(20 <= ihl <= total <= len(packet), 'IPV4_TOTAL_LENGTH_BOUND')
        # Bytes after IPv4 total length are Ethernet padding, not TCP payload.
        packet = packet[:total]
        if packet[9] != 6:
            continue
        need(int.from_bytes(packet[6:8],'big') & 0x3fff == 0, 'FRAGMENTED_TCP_NOT_SUPPORTED_FOR_FLOW_WINDOW')
        tcp = packet[ihl:]
        need(len(tcp) >= 20 and 20 <= (tcp[12] >> 4) * 4 <= len(tcp), 'TCP_HEADER_BOUND')
        flow = (str(ipaddress.IPv4Address(packet[12:16])),int.from_bytes(tcp[:2],'big'),
                str(ipaddress.IPv4Address(packet[16:20])),int.from_bytes(tcp[2:4],'big'),'TCP')
        epoch = sec * 1000000 + usec
        row = flows.setdefault(flow,dict(min_epoch_us=epoch,max_epoch_us=epoch,records=0))
        row['min_epoch_us'] = min(row['min_epoch_us'],epoch)
        row['max_epoch_us'] = max(row['max_epoch_us'],epoch)
        row['records'] += 1
    need(offset == len(raw) and records == case['records'], 'PCAP_EXACT_RECORD_COUNT_AND_EOF_REQUIRED')
    return dict(records=records,captured_frame_bytes=frame_bytes,exact_EOF=True,
                ethernet_padding_accepted=True,checksums_verified_by_this_script=False),flows


def packet_counters(raw):
    need(raw.count(b'Packet Statistics') == 1 and b'Module Statistics' in raw, 'COMPLETE_NATIVE_PACKET_STATISTICS_REQUIRED')
    section = raw.split(b'Packet Statistics',1)[1].split(b'Module Statistics',1)[0]
    values = re.findall(rb'^\s+(pcaps|received|analyzed|rx_bytes):\s*(\d+)\s*$',section,re.M)
    need(len(values) == 4 and len({key for key,_value in values}) == 4, 'UNIQUE_NATIVE_READBACK_COUNTERS_REQUIRED')
    return {key.decode():int(value) for key,value in values}


def event_epoch(value):
    sec, timestamp = value.get('seconds'),value.get('timestamp')
    need(type(sec) is int and sec > 0 and type(timestamp) is str, 'EXPLICIT_PACKET_SECONDS_AND_TIMESTAMP_REQUIRED')
    matched = re.fullmatch(r'(\d{2}/\d{2}-\d{2}:\d{2}:\d{2})\.(\d{6})',timestamp)
    need(matched is not None, 'EXACT_SIX_DIGIT_PACKET_TIMESTAMP_REQUIRED')
    # Packet epoch comes from seconds plus the logged fractional part, never now().
    epoch = sec * 1000000 + int(matched[2])
    need(datetime.datetime.fromtimestamp(sec,datetime.timezone.utc).strftime('%m/%d-%H:%M:%S') == matched[1],
         'PACKET_SECONDS_AND_LOGGED_UTC_COMPONENTS_DISAGREE')
    return epoch


def verify(transport, spec, output):
    validate_spec(spec)
    expectations = spec['detection_expectations']
    mapping = selected_families(spec)
    selected = {int(sid) for sid in mapping}
    output['selected_families'] = mapping
    states = {}
    for expectation in expectations:
        row = dict(expectation, actual_selected_counts=None, observed_selected_counts={key:0 for key in mapping},
                   expected_family_counts=family_expectation(expectation),
                   actual_family_counts=None,observed_family_counts={family:0 for family in FAMILIES},
                   expected_wire_counts=wire_expectation(expectation,mapping),
                   result='FAIL', issues=[], matched_event_references=[], full_readback_verified=False)
        output['cases'].append(row)
        states[row['case_id']] = row
    helper, job, artifacts = artifacts_from_transport(transport)
    output['artifact_index'] = [row['receipt'] for row in artifacts.values()]
    output['original_alert_artifacts'] = [dict(**row['receipt'],base64=base64.b64encode(row['raw']).decode())
        for name,row in artifacts.items() if re.fullmatch(r'logs/pcap-[a-z][a-z0-9-]{0,31}/alert_json\.txt',name)]
    output['native_operation'] = validate_native(job,spec,artifacts)
    output['source_job'] = dict(run_id=job['run_id'], unit_name=job['unit_name'],
                              plan_sha256=job['plan_sha256'], self_sha256=job['self_sha256'],
                              parent_full_guard=helper['parent_full_guard'], operation_result=job['result'],
                              child_behavior_result=job.get('behavior_result'))
    revisions = {row['sid']:row['rev'] for row in spec['rules_inventory']}
    known = set(revisions)
    expected_lookup = {(row['input_key'],flow_tuple(row)):states[row['case_id']] for row in expectations}
    native_commands = {row['tag']:row for row in job['commands']}
    native_behavior = {row['case']:row for row in job['behavior']}
    need(set(native_behavior) == {case['key'] for case in spec['cases']}, 'COMPLETE_PER_INPUT_NATIVE_BEHAVIOR_RECEIPTS_REQUIRED')
    for case in spec['cases']:
        key, tag = case['key'],'pcap-' + case['key']
        affected = [row for row in output['cases'] if row['input_key'] == key]
        input_result = dict(input_key=key, result='FAIL', issues=[], all_native_events=[],
                            total_alerts=None, selected_custom_rule_counts={}, other_custom_rule_counts={},
                            builtin_or_other_rule_counts={}, all_rule_counts={})
        output['inputs'].append(input_result)
        try:
            descriptor = spec['inputs'][key]
            raw, ref = pinned_read(source_path(descriptor['source']),INPUT_CAP,descriptor)
            capture, flows = parse_capture(raw,case)
            input_result.update(source=ref, pcap=capture, provenance=case['provenance'])
            native = artifacts['native-' + tag + '.stdout']['raw'] + artifacts['native-' + tag + '.stderr']['raw']
            counters = packet_counters(native)
            expected_counters = dict(pcaps=1,received=capture['records'],analyzed=capture['records'],rx_bytes=capture['captured_frame_bytes'])
            need(counters == expected_counters == native_commands[tag]['readback_packet_counters'], 'NATIVE_READBACK_COUNTERS_MISMATCH')
            input_result['native_packet_counters'] = counters
            for row in affected:
                forward = flow_tuple(row)
                windows = [flows[flow] for flow in (forward,reverse_tuple(forward)) if flow in flows]
                need(windows, 'EXPECTED_FLOW_ABSENT_FROM_PINNED_PCAP')
                row['capture_flow_window'] = dict(min_epoch_us=min(v['min_epoch_us'] for v in windows),
                    max_epoch_us=max(v['max_epoch_us'] for v in windows), records=sum(v['records'] for v in windows),
                    forward_records=flows.get(forward,{}).get('records',0),
                    reverse_records=flows.get(reverse_tuple(forward),{}).get('records',0),
                    basis='ORIGINAL_PCAP_FLOW_BOTH_DIRECTIONS_INCLUSIVE_EPOCH_WINDOW')
            artifact_name = 'logs/' + tag + '/alert_json.txt'
            behavior = native_behavior[key]
            artifact = artifacts.get(artifact_name)
            if artifact is None:
                need(behavior['artifact']['path'] == artifact_name
                     and behavior['artifact']['state'] == 'ABSENT_AFTER_SUCCESSFUL_READBACK'
                     and not any(row['path'] == artifact_name for row in job['outputs']),
                     'MISSING_ALERT_FILE_WITHOUT_NATIVE_ABSENCE_RECEIPT')
                log_raw = b''
                input_result['alert_artifact'] = dict(path=artifact_name,state='ABSENT_AFTER_SUCCESSFUL_READBACK',
                    zero_count_basis='SUCCESSFUL_COMPLETE_NATIVE_PCAP_READ_AND_BOUND_CHILD_ABSENCE_RECEIPT')
            else:
                log_raw = artifact['raw']
                need(behavior['artifact']['bytes'] == len(log_raw) and behavior['artifact']['sha256'] == sha(log_raw)
                     and behavior['artifact']['path'] == artifact_name, 'ALERT_ARTIFACT_RECEIPT_MISMATCH')
                input_result['alert_artifact'] = dict(**artifact['receipt'],
                    exact_bytes_preserved_in='original_alert_artifacts')
            counts, selected_counts, other_custom, builtin_other = Counter(),Counter(),Counter(),Counter()
            offset, parse_complete = 0,True
            for number,line in enumerate(log_raw.splitlines(keepends=True),1):
                start = offset
                offset += len(line)
                if not line.strip():
                    continue
                need(len(input_result['all_native_events']) < 65536, 'NATIVE_ALERT_RECORD_BOUND')
                event = dict(record=number,byte_offset=start,bytes=len(line),sha256=sha(line),
                             original_bytes_recoverable_from_artifact_offset=True,issues=[])
                input_result['all_native_events'].append(event)
                try:
                    value = load_json(line)
                    need(type(value) is dict, 'NATIVE_EVENT_OBJECT_REQUIRED')
                    event['original_event'] = value
                    gid,sid,rev = value.get('gid'),value.get('sid'),value.get('rev')
                    need(all(type(part) is int and part > 0 for part in (gid,sid,rev)), 'EXPLICIT_NUMERIC_NATIVE_RULE_IDENTITY_REQUIRED')
                    identity = str(gid) + ':' + str(sid) + ':' + str(rev)
                    need(value.get('rule') == identity, 'NATIVE_RULE_STRING_AND_ID_FIELDS_DISAGREE')
                    counts[identity] += 1
                    if gid == 1 and sid in selected:
                        selected_counts[identity] += 1
                    elif gid == 1 and sid in known:
                        other_custom[identity] += 1
                    else:
                        builtin_other[identity] += 1
                    if 9100000 <= sid <= 9199999:
                        need(gid == 1 and sid in known and rev == revisions[sid], 'CUSTOM_EVENT_IDENTITY_NOT_IN_FROZEN_INVENTORY')
                    if sid not in selected:
                        continue
                    need(gid == 1 and rev == revisions[sid], 'SELECTED_GID_OR_REVISION_MISMATCH')
                    flow = (value.get('src_addr'),value.get('src_port'),value.get('dst_addr'),value.get('dst_port'),value.get('proto'))
                    need(type(flow[1]) is int and type(flow[3]) is int, 'SELECTED_EVENT_EXPLICIT_PORTS_REQUIRED')
                    target = expected_lookup.get((key,flow))
                    need(target is not None, 'SELECTED_EVENT_UNMATCHED_INPUT_FLOW')
                    event['matched_case_id'] = target['case_id']
                    target['observed_selected_counts'][str(sid)] += 1
                    target['observed_family_counts'][mapping[str(sid)]] += 1
                    event['selected_family'] = mapping[str(sid)]
                    target['matched_event_references'].append(dict(input_key=key,artifact_path=artifact_name,
                        record=number,byte_offset=start,sha256=event['sha256'],rule=identity))
                    epoch = event_epoch(value)
                    event['packet_epoch_us'] = epoch
                    window = target['capture_flow_window']
                    need(window['min_epoch_us'] <= epoch <= window['max_epoch_us'], 'SELECTED_EVENT_PACKET_TIME_OUTSIDE_ORIGINAL_FLOW')
                except Exception as exc:
                    code = str(exc) if isinstance(exc,VerificationError) else type(exc).__name__
                    event['issues'].append(code)
                    input_result['issues'].append(dict(code=code,event_record=number,event_sha256=event['sha256']))
                    parse_complete = False
            input_result.update(total_alerts=len(input_result['all_native_events']),all_rule_counts=dict(counts),
                selected_custom_rule_counts=dict(selected_counts),other_custom_rule_counts=dict(other_custom),
                builtin_or_other_rule_counts=dict(builtin_other),
                nonselected_alerts_not_required_zero=True,complete_event_verification=parse_complete)
            need(behavior['total_alerts'] == len(input_result['all_native_events']) and behavior['rule_counts'] == dict(counts),
                 'CHILD_ALERT_COUNTS_DISAGREE_WITH_ORIGINAL_LOG_BYTES')
            if parse_complete:
                input_result['result'] = 'PASS'
                for row in affected:
                    row['full_readback_verified'] = True
                    row['actual_selected_counts'] = dict(row['observed_selected_counts'])
                    row['actual_family_counts'] = dict(row['observed_family_counts'])
        except Exception as exc:
            code = str(exc) if isinstance(exc,VerificationError) else type(exc).__name__
            input_result['issues'].append(dict(code=code))
        if input_result['result'] != 'PASS':
            for row in affected:
                row['issues'].append('INPUT_READBACK_OR_EVENT_VERIFICATION_FAILED')
        for row in affected:
            actual = row['actual_family_counts']
            if actual is not None and actual != row['expected_family_counts']:
                row['issues'].append('FROZEN_SELECTED_FAMILY_COUNTS_MISMATCH')
            wire = row['expected_wire_counts']
            if wire is not None and row['actual_selected_counts'] is not None and wire != row['actual_selected_counts']:
                row['issues'].append('FROZEN_SELECTED_WIRE_COUNTS_MISMATCH')
            row['wire_count_comparison'] = ('NOT_SPECIFIED_PER_BUFFER' if wire is None else
                ('PASS' if wire == row['actual_selected_counts'] else 'FAIL'))
            if row['full_readback_verified'] and not row['issues'] and actual == row['expected_family_counts']:
                row['result'] = 'PASS'
    output['result'] = 'PASS' if all(row['result'] == 'PASS' for row in output['cases']) and all(
        row['result'] == 'PASS' for row in output['inputs']) else 'FAIL'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report',required=True)
    parser.add_argument('--spec',required=True)
    parser.add_argument('--output',required=True)
    args = parser.parse_args()
    destination = Path(args.output)
    need(not destination.exists() and not destination.is_symlink() and destination.parent.is_dir(), 'NEW_OUTPUT_FILE_REQUIRED')
    output = dict(result='FAIL',scope='EXACT_FROZEN_27_FLOW_CANONICAL_SNORT_NATIVE_PCAP_COMPARISON_ONLY',
        started_at_utc=utc(),cases=[],inputs=[],issues=[],global_gates='BLOCKED',
        pkt_num_not_mapped_to_capture_ordinal=True,same_packet_or_same_timestamp_across_engines_not_claimed=True,
        native_operation_pass_not_used_as_detection_pass=True,
        packet_epoch_basis='NATIVE_SECONDS_PLUS_SIX_DIGIT_FRACTION_CHECKED_AGAINST_ORIGINAL_FLOW_WINDOW')
    try:
        spec_raw,spec_ref = pinned_read(args.spec,INPUT_CAP)
        report_raw,report_ref = pinned_read(args.report,TRANSPORT_CAP)
        output['sources'] = dict(spec=spec_ref,full_actual_transport_report=report_ref)
        spec,transport = load_json(spec_raw),load_json(report_raw)
        verify(transport,spec,output)
    except Exception as exc:
        output['issues'].append(dict(code=str(exc) if isinstance(exc,VerificationError) else type(exc).__name__))
        output['result'] = 'FAIL'
    expected_families,observed_families,observed_sids,all_rules,other_rules = Counter(),Counter(),Counter(),Counter(),Counter()
    for row in output['cases']:
        expected_families.update(row['expected_family_counts'])
        observed_families.update(row['observed_family_counts'])
        observed_sids.update(row['observed_selected_counts'])
    for row in output['inputs']:
        all_rules.update(row['all_rule_counts'])
        other_rules.update(row['builtin_or_other_rule_counts'])
    output['aggregate'] = dict(case_count=len(output['cases']),
        passed_cases=sum(row['result'] == 'PASS' for row in output['cases']),
        failed_cases=sum(row['result'] == 'FAIL' for row in output['cases']),
        expected_selected_total=sum(sum(row['expected_family_counts'].values()) for row in output['cases']),
        observed_selected_total=sum(sum(row['observed_selected_counts'].values()) for row in output['cases']),
        total_original_alert_records=sum(row['total_alerts'] or 0 for row in output['inputs']),
        total_original_alert_records_complete=bool(output['inputs']) and all(row['total_alerts'] is not None for row in output['inputs']),
        expected_family_counts=dict(expected_families),observed_family_counts=dict(observed_families),
        observed_selected_sid_counts=dict(observed_sids),all_native_rule_counts=dict(all_rules),
        builtin_or_other_rule_counts=dict(other_rules),
        every_case_has_complete_readback=bool(output['cases']) and all(row['full_readback_verified'] for row in output['cases']))
    output['ended_at_utc'] = utc()
    body = (json.dumps(output,indent=2,sort_keys=True,allow_nan=False) + '\n').encode()
    need(len(body) <= 128 * 1024 * 1024, 'VERIFICATION_REPORT_BYTE_BOUND')
    fd = os.open(destination,os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    print(json.dumps(dict(result=output['result'],output=str(destination.resolve()),bytes=len(body),sha256=sha(body),
                          aggregate=output['aggregate']),sort_keys=True))
    return 0 if output['result'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
