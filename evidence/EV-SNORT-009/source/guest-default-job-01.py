"""Plan-bound canonical Snort configuration/readback job; no install controls.

Parent controller owns fresh full cache/socket/PID/exe guards, the transient unit,
verified unit properties, GO, collection and cleanup. This capless child observes
its own RO mount flags, readable production identity, deployed files and limits.
No live interface, transmission, configuration install or automatic retry exists.
The parent installs and hashes the canonical files before this job. RUN config
and rules are reference copies only; no CLI Lua or include-path override exists.
The same four frozen PCAP inputs require -T success before bounded -r reads.
Alert expectations are assessed separately against the frozen case plan by the
parent's local verifier. Child execution success is not detection acceptance.
"""
import argparse
from collections import Counter
import datetime
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import struct
import subprocess
import time

RUN = None
UNIT = None
PREFIX = Path('/opt/soc-lab/snort-3.12.2.0')
CONFIG_DIR = Path('/usr/local/etc/snort')
CONFIG = CONFIG_DIR / 'snort.lua'
RULES = CONFIG_DIR / 'rules/9100-local.rules'
DEFAULTS = CONFIG_DIR / 'snort_defaults.lua'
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
MAX_CASES = 4
CAP = 8 * 1024 * 1024
META_KEYS = ('device', 'inode', 'bytes', 'mtime_ns', 'ctime_ns', 'uid', 'gid', 'mode', 'nlink')


def need(condition, code):
    if not condition:
        raise RuntimeError(code)


class FilesystemGuardFailure(RuntimeError):
    def __init__(self, code, proof):
        super().__init__(code)
        self.proof = proof


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def meta(s):
    return dict(device=s.st_dev, inode=s.st_ino, bytes=s.st_size,
                mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns,
                uid=s.st_uid, gid=s.st_gid, mode=stat.S_IMODE(s.st_mode), nlink=s.st_nlink)


def safe_dir(path):
    p = Path(path)
    need(p.is_absolute() and '..' not in p.parts, 'SAFE_ABSOLUTE_DIRECTORY_REQUIRED')
    for ancestor in [*reversed(p.parents), p]:
        s = ancestor.lstat()
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and
             s.st_uid == 0 and not s.st_mode & 0o022, 'ROOT_PROTECTED_DIRECTORY_REQUIRED')


def read_regular(path, limit, private=False):
    p = Path(path)
    safe_dir(p.parent)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
             and not before.st_mode & 0o022 and 0 <= before.st_size <= limit,
             'ROOT_REGULAR_INPUT_AND_BYTE_BOUND_REQUIRED')
        if private:
            need(stat.S_IMODE(before.st_mode) == 0o600, 'PRIVATE_RUN_FILE_REQUIRED')
        need(meta(before) == meta(p.lstat()), 'INPUT_OPEN_IDENTITY_CHANGED')
        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())
        need(meta(before) == meta(after) == meta(p.lstat()) and len(raw) == before.st_size,
             'INPUT_CHANGED_WHILE_READING')
    return raw, meta(after)


def private_read(name, limit=1024 * 1024):
    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', name),
         'SINGLE_PRIVATE_BASENAME_REQUIRED')
    return read_regular(RUN / name, limit, True)


def deployed_identity(plan, expected=None):
    # Root-owned 0644 installed files are readable by this capless root child.
    # read_regular hashes complete bytes through a checked O_NOFOLLOW FD and
    # compares every metadata field before/after and with the canonical path.
    rows = []
    for descriptor in plan['deployed_files']:
        raw, info = read_regular(descriptor['path'], INPUT_CAP)
        need(len(raw) == descriptor['bytes'] and sha(raw) == descriptor['sha256']
             and info == descriptor['metadata'], 'DEPLOYED_FILE_IDENTITY_CHANGED')
        need(info['uid'] == info['gid'] == 0 and info['mode'] == 0o644
             and info['nlink'] == 1, 'DEPLOYED_ROOT_0644_FILE_REQUIRED')
        if descriptor['path'] == str(DEFAULTS):
            pinned_defaults, _ = read_regular(PREFIX / 'etc/snort/snort_defaults.lua', INPUT_CAP)
            need(raw == pinned_defaults, 'DEPLOYED_DEFAULTS_DIFFER_FROM_PINNED_PREFIX')
        rows.append(dict(path=descriptor['path'], bytes=len(raw), sha256=sha(raw), metadata=info))
    if expected is not None:
        need(rows == expected, 'DEPLOYED_FILES_CHANGED_AFTER_ADMISSION')
    return rows


def create_report(name, value):
    need(name in ('ready.json', 'result.json', 'filesystem-failure.json'), 'EXACT_JOB_REPORT_NAME_REQUIRED')
    body = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    need(len(body) <= 1024 * 1024, 'BOUNDED_JOB_REPORT_REQUIRED')
    temporary = RUN / ('.' + name + '.' + os.urandom(12).hex() + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
    # Link publishes complete bytes without replacing an old report. Only this
    # just-created temporary name is unlinked after successful publication.
    os.link(temporary, RUN / name, follow_symlinks=False)
    os.unlink(temporary)
    return sha(body)


def pseudo(path, limit=262144):
    chunks = []
    total = 0
    with open(path, 'rb', buffering=0) as f:
        while True:
            chunk = f.read(min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            need(total <= limit, 'PSEUDO_FILE_BYTE_BOUND')
            chunks.append(chunk)
    return b''.join(chunks)


def proc_identity(pid):
    need(type(pid) is int and pid > 0, 'EXACT_POSITIVE_PID_REQUIRED')
    root = Path('/proc') / str(pid)
    first = pseudo(root / 'stat', 16384)
    end = first.rfind(b')')
    need(end > 0, 'PROCESS_STAT_SHAPE_REQUIRED')
    fields = first[end + 2:].split()
    result = dict(pid=pid, start_ticks=int(fields[19]),
                  cmdline_sha256=sha(pseudo(root / 'cmdline', 65536)),
                  cgroup_sha256=sha(pseudo(root / 'cgroup', 65536)))
    last = pseudo(root / 'stat', 16384)
    tail = last[last.rfind(b')') + 2:].split()
    need(int(tail[19]) == result['start_ticks'], 'PROCESS_IDENTITY_CHANGED')
    return result


def own_identity(plan):
    own = proc_identity(os.getpid())
    cgroup = pseudo('/proc/self/cgroup', 65536).decode().splitlines()
    rows = [line[3:] for line in cgroup if line.startswith('0::')]
    need(len(rows) == 1 and rows[0].startswith('/') and '..' not in Path(rows[0]).parts
         and rows[0].endswith('/' + UNIT), 'EXACT_OWNED_CGROUP_REQUIRED')
    invocation = os.environ.get('INVOCATION_ID', '')
    need(re.fullmatch('[a-f0-9]{32}', invocation) is not None, 'INVOCATION_ID_REQUIRED')
    status = pseudo('/proc/self/status', 65536).decode()
    need(re.search(r'^CapEff:\s*0+$', status, re.M) and re.search(r'^CapBnd:\s*0+$', status, re.M)
         and re.search(r'^NoNewPrivs:\s*1$', status, re.M), 'CAPLESS_NO_NEW_PRIVILEGES_REQUIRED')
    return dict(**own, cgroup=rows[0], invocation_id=invocation,
                cgroup_path='/sys/fs/cgroup' + rows[0], run_id=plan['run_id'])


def production(plan, expected=None):
    p = plan['production']
    boot = pseudo('/proc/sys/kernel/random/boot_id', 4096).decode().strip()
    need(boot == p['boot_id'], 'PRODUCTION_BOOT_CHANGED')
    need(type(p['pid']) is int and p['pid'] > 0, 'POSITIVE_PRODUCTION_PID_REQUIRED')
    # This capless process deliberately does not read UID110-private ancestors,
    # exe/cmdline/cgroup or cache contents. The privileged parent owns those
    # immediate pre-GO and postflight comparisons. Only world-readable start
    # ticks and boot identity are independently observed here.
    path = '/proc/' + str(p['pid']) + '/stat'
    first = pseudo(path, 16384)
    index = first.rfind(b')')
    need(index > 0, 'PRODUCTION_STAT_SHAPE')
    start = int(first[index + 2:].split()[19])
    second = pseudo(path, 16384)
    index = second.rfind(b')')
    need(index > 0 and int(second[index + 2:].split()[19]) == start == p['start_ticks'],
         'PRODUCTION_PROCESS_CHANGED')
    observed = dict(boot_id=boot, pid=p['pid'], start_ticks=start,
                    method='WORLD_READABLE_BOOT_AND_PID_STAT_START_TICKS_ONLY')
    result = dict(observed=observed, parent_guard_reference=dict(
        status='REFERENCED_NOT_OBSERVED', independently_observed_by_child=False,
        parent_plan_source_count=len(p['source_files']),
        parent_plan_source_list_commitment_sha256=sha(json.dumps(p['source_files'], sort_keys=True,
                                                               separators=(',', ':')).encode()),
        required_parent_checks=['source_files_full_bytes_hash_and_metadata', 'cache_full_hash',
                                'control_socket_and_pid_file_identity', 'exe_cmdline_cgroup_identity',
                                'canonical_path_no_symlinks'],
        timing='PARENT_IMMEDIATELY_PRE_GO_AND_POSTFLIGHT_COMPARISON_REQUIRED'))
    if expected is not None:
        need(observed == expected['observed'], 'PRODUCTION_OBSERVED_IDENTITY_CHANGED')
    return result


def mount_path(value):
    # mountinfo escapes spaces, tabs, newlines and literal backslashes as octal.
    # One substitution pass avoids decoding a literal backslash a second time.
    return re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m[1], 8)), value)


def below(path, ancestor):
    return path == ancestor or path.startswith(ancestor.rstrip('/') + '/')


def filesystem_proof(plan):
    proof = dict(result='BLOCKED', method='ACTUAL_CHILD_MOUNTINFO_GUARD_PROGRESS',
                 paths=[], active_target=None, production_write_probe=False)
    try:
        result = filesystem_observation(plan, proof)
        result.pop('_raw_mountinfo', None)
        return result
    except BaseException as exc:
        raw = proof.pop('_raw_mountinfo', None)
        proof.update(result='BLOCKED', failure_type=type(exc).__name__,
                     reason=str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__,
                     failed_at_utc=utc(), original_data_preserved=True)
        try:
            if raw is not None:
                name = 'filesystem-failure.mountinfo'
                fd = os.open(RUN / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                proof['raw_mountinfo_artifact'] = dict(path=name, bytes=len(raw), sha256=sha(raw),
                    provenance='ACTUAL_CHILD_NAMESPACE_AT_GUARD_NOT_PARENT_MOUNT_TABLE')
            create_report('filesystem-failure.json', proof)
            proof['diagnostic_report_preserved'] = True
        except BaseException as write_error:
            proof['diagnostic_write_error_type'] = type(write_error).__name__
            proof['diagnostic_report_preserved'] = False
        raise FilesystemGuardFailure(proof['reason'], proof) from None


def filesystem_observation(plan, progress):
    raw = pseudo('/proc/self/mountinfo')
    progress['_raw_mountinfo'] = raw
    progress.update(mountinfo_sha256=sha(raw), mountinfo_bytes=len(raw))
    namespace = os.readlink('/proc/self/ns/mnt')
    progress['mount_namespace_id'] = namespace
    # A capless child need not be able to PTRACE-read PID1's namespace link.
    # The privileged parent observes it freshly and pins it in the reviewed plan.
    parent_namespace = plan['production']['host_mount_namespace']
    progress.update(pid1_mount_namespace_id=parent_namespace,
                    pid1_namespace_basis='FRESH_PRIVILEGED_PARENT_PREFLIGHT_PIN_NOT_CHILD_PID1_READ')
    need(type(parent_namespace) is str and re.fullmatch(r'mnt:\[\d+\]', parent_namespace)
         and re.fullmatch(r'mnt:\[\d+\]', namespace) and namespace != parent_namespace,
         'PRIVATE_MOUNT_NAMESPACE_REQUIRED')
    mounts = []
    mount_ids = set()
    for line in raw.decode('utf-8', errors='surrogateescape').splitlines():
        halves = line.split(' - ')
        need(len(halves) == 2, 'MOUNTINFO_RECORD_SHAPE')
        left, right = halves[0].split(), halves[1].split()
        need(len(left) >= 6 and len(right) >= 3 and left[0].isdigit()
             and int(left[0]) not in mount_ids, 'MOUNTINFO_FIELD_SHAPE')
        mount_ids.add(int(left[0]))
        point = mount_path(left[4])
        need(point.startswith('/') and '..' not in Path(point).parts, 'MOUNTINFO_ABSOLUTE_PATH')
        options, super_options = left[5].split(','), right[2].split(',')
        need(len(set(options) & {'ro', 'rw'}) == 1 and
             len(set(super_options) & {'ro', 'rw'}) == 1, 'MOUNTINFO_RO_FLAGS_REQUIRED')
        mounts.append(dict(mount_id=int(left[0]), parent_id=left[1], point=point,
                           vfs_options=options, superblock_options=super_options,
                           effective_readonly='ro' in options or 'ro' in super_options))
    need(mounts and len(mounts) <= 4096, 'MOUNTINFO_INVENTORY_BOUND')
    targets = ['/etc/suricata', '/usr/bin/suricata', '/var/lib/suricata',
               '/var/lib/suricata/cache/sgh', '/var/log/suricata', '/run/suricata',
               '/run/suricata/suricata-command.socket', '/run/suricata.pid', str(PREFIX),
               str(CONFIG_DIR), str(RULES.parent)]
    canonical_targets = {str(CONFIG_DIR), str(RULES.parent)} | {r['path'] for r in plan['deployed_files']}
    targets += [r['path'] for r in plan['deployed_files']] + [str(RUN)]
    rows = progress['paths']
    for name in targets:
        covers = [row for row in mounts if below(name, row['point'])]
        need(covers, 'MOUNTINFO_TARGET_NOT_COVERED')
        longest = max(len(row['point']) for row in covers)
        governing = [row for row in covers if len(row['point']) == longest]
        descendants = [row for row in mounts if row['point'] != name and below(row['point'], name)]
        selected = governing + descendants
        expected_ro = name != str(RUN)
        matches = all(row['effective_readonly'] == expected_ro for row in selected)
        proof = dict(path=name, method='SELF_MOUNTINFO_LONGEST_PREFIX_ALL_TIES_AND_ALL_DESCENDANTS',
                     governing_mounts=governing, descendant_mounts=descendants,
                     expected_readonly=expected_ro, all_selected_flags_match=matches,
                     readonly=expected_ro if matches else None,
                     canonical_path_existence_and_no_symlinks='PARENT_GUARD_REQUIRED_NOT_CHILD_OBSERVED')
        progress['active_target'] = proof
        need(matches, 'MOUNTINFO_RO_OR_OWN_RUN_RW_REQUIRED')
        if name in (str(PREFIX), str(RUN)) or name in canonical_targets:
            safe_dir(name if name in (str(PREFIX), str(RUN), str(CONFIG_DIR), str(RULES.parent))
                     else Path(name).parent)
            observed_ro = bool(os.statvfs(name).f_flag & os.ST_RDONLY)
            need(observed_ro == expected_ro, 'OWN_RUN_OR_PREFIX_STATVFS_MISMATCH')
            proof.update(direct_statvfs_observed=True, direct_statvfs_readonly=observed_ro)
            if name in canonical_targets:
                proof['canonical_path_existence_and_no_symlinks'] = 'CHILD_CHECKED_ROOT_DIRECTORY_AND_DEPLOYED_FILE_FD_IDENTITIES'
        else:
            proof['direct_statvfs_observed'] = False
        rows.append(proof)
    progress.update(result='PASS', mount_namespace_id=namespace, pid1_mount_namespace_id=parent_namespace,
                pid1_namespace_basis='FRESH_PRIVILEGED_PARENT_PREFLIGHT_PIN_NOT_CHILD_PID1_READ',
                mountinfo_sha256=sha(raw), mountinfo_bytes=len(raw), paths=rows,
                production_write_probe=False,
                cache_contents_scope='REFERENCED_NOT_OBSERVED: parent full pre-GO/postflight cache hash',
                scope='Actual self mount-table RO coverage; opaque target existence/symlinks/content belong to parent guard, not child statvfs or all-time escape proof')
    progress['active_target'] = None
    return progress


def kernel_limits(own):
    root = own['cgroup_path']
    selected = {}
    for name, wanted in [('memory.max', 1073741824), ('memory.high', 939524096),
                         ('memory.swap.max', 0), ('pids.max', 64)]:
        raw = pseudo(root + '/' + name, 4096).strip()
        need(raw.isdigit() and int(raw) == wanted, 'OWNED_CGROUP_HARDCAP_CHANGED')
        selected[name] = int(raw)
    quota = pseudo(root + '/cpu.max', 4096).split()
    need(len(quota) == 2 and all(n.isdigit() for n in quota) and int(quota[0]) == int(quota[1]) > 0,
         'OWNED_CPU_QUOTA_CHANGED')
    selected['cpu.max'] = [int(n) for n in quota]
    for key, wanted in [(resource.RLIMIT_CPU, 120), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, CAP)]:
        need(resource.getrlimit(key) == (wanted, wanted), 'INHERITED_RLIMIT_CHANGED')
    selected['memory.events'] = dict((k, int(v)) for k, v in
                                    (line.split() for line in pseudo(root + '/memory.events', 16384).decode().splitlines()))
    return selected


def resource_sample(own):
    fields = {}
    for line in pseudo('/proc/meminfo', 65536).decode().splitlines():
        parts = line.split()
        if parts[0] in ('MemAvailable:', 'SwapTotal:'):
            need(parts[-1] == 'kB', 'MEMINFO_UNIT_REQUIRED')
            fields[parts[0][:-1]] = int(parts[1]) * 1024
    need(set(fields) == {'MemAvailable', 'SwapTotal'} and fields['SwapTotal'] == 0, 'ACTUAL_MEMORY_SAMPLE_REQUIRED')
    full = [line.split() for line in pseudo('/proc/pressure/memory', 16384).decode().splitlines() if line.startswith('full ')]
    need(len(full) == 1, 'ACTUAL_FULL_MEMORY_PRESSURE_REQUIRED')
    pressure = dict(item.split('=', 1) for item in full[0][1:])
    current = int(pseudo(own['cgroup_path'] + '/memory.current', 4096).strip())
    peak = int(pseudo(own['cgroup_path'] + '/memory.peak', 4096).strip())
    row = dict(at_utc=utc(), meminfo=fields, full_PSI=pressure, owned_memory_current=current, owned_memory_peak=peak)
    return row, fields['MemAvailable'] <= 1073741824 or Decimal(pressure['avg10']) > Decimal('1.00')


def prefix_identity(plan):
    need(not os.path.lexists(PREFIX / 'lib/snort/plugins'), 'OPTIONAL_PLUGIN_BRANCH_NOT_APPROVED')
    raw, _ = read_regular(PREFIX / 'build-manifest.json', 262144)
    need(sha(raw) == plan['snort_manifest_sha256'], 'SNORT_MANIFEST_CHANGED')
    m = json.loads(raw)
    need(m['snort'] == '3.12.2.0' and m['libdaq'] == '3.0.27' and
         m['source_commits'] == {'snort':'14aeb09f5a0856812dbe08ead3c21f99e8860aa0',
                                 'libdaq':'959b13d76aa3409acadfe22d1c30864698a297a7'}, 'SNORT_VERSION_OR_SOURCE_DRIFT')
    names, total = set(), 0
    for entry in m['files']:
        rel = Path(entry['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in names, 'UNSAFE_PREFIX_MEMBER')
        names.add(str(rel))
        path = PREFIX / rel
        if 'symlink' in entry:
            safe_dir(path.parent)
            need(path.is_symlink() and os.readlink(path) == entry['symlink'] and path.resolve().is_relative_to(PREFIX),
                 'PREFIX_SYMLINK_CHANGED')
        else:
            body, info = read_regular(path, 32 * 1024 * 1024)
            total += len(body)
            need(total <= 128 * 1024 * 1024 and len(body) == entry['bytes'] and
                 sha(body) == entry['sha256'] and oct(info['mode']) == entry['mode'], 'PREFIX_FILE_CHANGED')
    observed = set()
    for folder, dirs, files in os.walk(PREFIX, followlinks=False):
        safe_dir(folder)
        for name in dirs + files:
            path = Path(folder) / name
            need(len(observed) <= 4096, 'PREFIX_INVENTORY_BOUND')
            if path.is_symlink() or not path.is_dir():
                observed.add(str(path.relative_to(PREFIX)))
    need(observed == names | {'build-manifest.json'}, 'PREFIX_INVENTORY_CHANGED')
    return dict(manifest_sha256=sha(raw), files=len(names), verified_bytes=total,
                version='3.12.2.0', libdaq='3.0.27', runtime_version_verified_by_native_command=False)


def basename(value):
    return type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', value) is not None


def validate_plan(plan):
    need(type(plan) is dict and plan['schema_version'] == 1 and plan['run_id'] == RUN.name
         and plan['run_dir'] == str(RUN) and plan['unit_name'] == UNIT
         and plan['snort_prefix'] == str(PREFIX), 'EXACT_DEFAULT_PLAN_REQUIRED')
    profile = plan['profile']
    need(type(profile) is dict and profile == {'kind':'GENERAL_WEB_VALIDATE', 'detect_raw_tcp':False},
         'EXACT_DEFAULT_WEB_PROFILE_REQUIRED')
    cases = plan['cases']
    need(type(cases) is list and len(cases) == MAX_CASES and cases == FROZEN_CASES
         and sum(c['records'] for c in cases) == 278, 'EXACT_FOUR_FROZEN_PCAPS_REQUIRED')
    case_keys, case_names = set(), set()
    for case in cases:
        need(type(case) is dict and set(case) == {'key','basename','bytes','sha256','records','provenance'},
             'EXACT_PCAP_CASE_DESCRIPTOR_REQUIRED')
        key = case['key']
        need(type(key) is str and re.fullmatch(r'[a-z][a-z0-9-]{0,31}', key)
             and key not in {'config','rules','caseplan'} and key not in case_keys,
             'UNIQUE_PCAP_CASE_KEY_REQUIRED')
        need(basename(case['basename']) and case['basename'].endswith('.pcap')
             and case['basename'] not in case_names, 'UNIQUE_PCAP_BASENAME_REQUIRED')
        need(type(case['records']) is int and 0 < case['records'] <= 4096,
             'BOUNDED_EXACT_PCAP_RECORD_COUNT_REQUIRED')
        need(case['provenance'] in ('HISTORICAL_ACTUAL_LAB_CAPTURE','SYNTHETIC_OFFLINE_FIXTURE'),
             'EXPLICIT_ACTUAL_OR_SYNTHETIC_PROVENANCE_REQUIRED')
        case_keys.add(key)
        case_names.add(case['basename'])
    inputs = plan['inputs']
    need(type(inputs) is dict and set(inputs) == {'config','rules','caseplan'} | case_keys,
         'EXACT_PLAN_INPUT_SET_REQUIRED')
    names = set()
    for value in inputs.values():
        need(type(value) is dict and set(value) == {'basename','bytes','sha256'}
             and basename(value['basename']), 'EXACT_INPUT_DESCRIPTOR_REQUIRED')
        need(type(value['bytes']) is int and 0 < value['bytes'] <= INPUT_CAP
             and type(value['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', value['sha256']),
             'INPUT_BYTE_AND_SHA256_PIN_REQUIRED')
        name = value['basename']
        need(name not in names and name not in {'job.py','plan.json','ready.json','result.json',
             'native-job.claim','go.json','unit-properties.json','filesystem-failure.json',
             'filesystem-failure.mountinfo','job.stdout','job.stderr','logs'}
             and not name.startswith('native-'), 'INPUT_NAME_COLLISION_REFUSED')
        names.add(name)
    need(inputs['config']['basename'] == 'snort.lua' and inputs['rules']['basename'] == '9100-local.rules'
         and inputs['caseplan']['basename'].endswith('.json'), 'CONFIG_RULES_CASEPLAN_FILENAME_SCOPE')
    for case in cases:
        need(inputs[case['key']] == {key:case[key] for key in ('basename','bytes','sha256')},
             'PCAP_INPUT_AND_CASE_COMMITMENT_DIFFER')
    inventory = plan['rules_inventory']
    need(type(inventory) is list and inventory == CUSTOM_INVENTORY, 'EXACT_TWELVE_CUSTOM_INVENTORY_REQUIRED')
    for row in inventory:
        need(type(row) is dict and set(row) == {'gid','sid','rev'} and type(row['gid']) is int
             and row['gid'] == 1 and type(row['sid']) is int and type(row['rev']) is int
             and 1 <= row['rev'] <= 65535, 'CUSTOM_RULE_ID_REVISION_DESCRIPTOR_REQUIRED')
    observed_sids = {row['sid'] for row in inventory}
    need(len(observed_sids) == len(inventory) == 12, 'ALL_TWELVE_DISTINCT_CUSTOM_SIDS_REQUIRED')
    deployed = plan['deployed_files']
    need(type(deployed) is list and len(deployed) == 3, 'EXACT_THREE_DEPLOYED_FILES_REQUIRED')
    deployed_paths = set()
    for row in deployed:
        need(type(row) is dict and set(row) == {'path','bytes','sha256','metadata'},
             'EXACT_DEPLOYED_FILE_DESCRIPTOR_REQUIRED')
        path = Path(row['path'])
        need(type(row['path']) is str and path.is_absolute() and str(path) == row['path']
             and '..' not in path.parts and row['path'] not in deployed_paths
             and path in (CONFIG, RULES, DEFAULTS), 'EXACT_CANONICAL_DEPLOYED_PATH_REQUIRED')
        need(type(row['bytes']) is int and 0 < row['bytes'] <= INPUT_CAP
             and type(row['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', row['sha256']),
             'DEPLOYED_BYTE_AND_SHA256_PIN_REQUIRED')
        info = row['metadata']
        need(type(info) is dict and set(info) == set(META_KEYS)
             and all(type(info[k]) is int and info[k] >= 0 for k in META_KEYS)
             and info['bytes'] == row['bytes'] and info['uid'] == info['gid'] == 0
             and info['mode'] == 0o644 and info['nlink'] == 1,
             'FRESH_FULL_DEPLOYED_ROOT_METADATA_REQUIRED')
        deployed_paths.add(row['path'])
    need({str(CONFIG), str(RULES), str(DEFAULTS)} <= deployed_paths,
         'CANONICAL_CONFIG_RULES_AND_DEFAULTS_COMMITMENTS_REQUIRED')
    installed = {row['path']:row for row in deployed}
    for key, path in (('config', CONFIG), ('rules', RULES)):
        need(all(inputs[key][k] == installed[str(path)][k] for k in ('bytes','sha256')),
             'REFERENCE_AND_CANONICAL_COMMITMENTS_DIFFER')
    p = plan['production']
    need(len(p['source_files']) == 7 and len({r['path'] for r in p['source_files']}) == 7,
         'SEVEN_FRESH_PRODUCTION_SOURCES_REQUIRED')
    allowed = {'/etc/suricata/suricata.yaml', '/usr/bin/suricata', '/var/lib/suricata/rules/suricata.rules'}
    need(allowed <= {r['path'] for r in p['source_files']} and all(
         r['path'] in allowed or (Path(r['path']).parent == Path('/etc/suricata/rules')
         and re.fullmatch(r'[0-9A-Za-z_.-]+\.rules', Path(r['path']).name))
         for r in p['source_files']), 'PROTECTED_SOURCE_PATH_SCOPE')


def classic_pcap(raw, wanted_records):
    endian = {b'\xd4\xc3\xb2\xa1':'<', b'\xa1\xb2\xc3\xd4':'>'}.get(raw[:4])
    need(endian is not None and len(raw) >= 24, 'SUPPORTED_CLASSIC_PCAP_REQUIRED')
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(endian + 'HHiIII', raw[4:24])
    need((major, minor) == (2, 4) and 0 < snaplen <= 65535 and linktype == 1,
         'CLASSIC_ETHERNET_PCAP_HEADER_REQUIRED')
    offset, count, frame_bytes = 24, 0, 0
    while offset < len(raw):
        need(offset + 16 <= len(raw), 'PCAP_RECORD_HEADER_TRUNCATED')
        _seconds, useconds, caplen, original = struct.unpack(endian + 'IIII', raw[offset:offset+16])
        need(useconds < 1000000 and 0 < caplen == original <= snaplen
             and offset + 16 + caplen <= len(raw), 'PCAP_FRAME_TRUNCATED')
        offset += 16 + caplen
        count += 1
        frame_bytes += caplen
        need(count <= wanted_records, 'PCAP_RECORD_COUNT_EXCEEDED')
    need(offset == len(raw) and count == wanted_records, 'EXACT_PLAN_PCAP_RECORDS_REQUIRED')
    return dict(records=count, captured_frame_bytes=frame_bytes, snaplen=snaplen, linktype=linktype)


def input_identity(plan):
    rows = {}
    cases = {case['key']:case for case in plan['cases']}
    for key, expected in plan['inputs'].items():
        raw, info = private_read(expected['basename'], INPUT_CAP)
        need(len(raw) == expected['bytes'] and sha(raw) == expected['sha256'], 'PRIVATE_INPUT_CHANGED')
        rows[key] = dict(**expected, metadata=info)
        if key in cases:
            rows[key].update(classic_pcap(raw, cases[key]['records']), provenance=cases[key]['provenance'])
        if key == 'rules':
            active = b'\n'.join(line for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(b'#'))
            inventory = []
            for line in active.splitlines():
                need(line.lstrip().startswith(b'alert '), 'SINGLE_LINE_ALERT_RULES_REQUIRED')
                sids = re.findall(rb'\bsid:\s*(\d+)\s*;', line)
                revs = re.findall(rb'\brev:\s*(\d+)\s*;', line)
                gids = re.findall(rb'\bgid:\s*(\d+)\s*;', line)
                need(len(sids) == len(revs) == 1 and len(gids) <= 1,
                     'UNIQUE_SINGLE_RULE_SID_REV_REQUIRED')
                inventory.append(dict(gid=int(gids[0]) if gids else 1, sid=int(sids[0]), rev=int(revs[0])))
            need(inventory == plan['rules_inventory'], 'EXACT_PLAN_CUSTOM_RULE_INVENTORY_REQUIRED')
            rows[key]['rules_inventory'] = inventory
        if key == 'caseplan':
            frozen = json.loads(raw)
            need(type(frozen) is dict and frozen['schema_version'] == 1
                 and frozen['run_id'] == RUN.name and frozen['cases'] == plan['cases']
                 and frozen['rules_inventory'] == plan['rules_inventory'], 'FROZEN_CASE_PLAN_BINDING_REQUIRED')
            expectations = frozen['detection_expectations']
            need(type(expectations) is list and len(expectations) == 27
                 and Counter(row['input_key'] for row in expectations)
                     == Counter(normal=1, sql=1, synthetic=17, boundary=8)
                 and Counter(row['data_provenance'] for row in expectations)
                     == Counter(HISTORICAL_ACTUAL_LAB_CAPTURE=2, SYNTHETIC_OFFLINE_FIXTURE=25),
                 'EXACT_ACTUAL_TWO_SYNTHETIC_TWENTY_FIVE_FLOW_PLAN_REQUIRED')
            rows[key]['flow_plan_scope'] = dict(flows=27, actual=2, synthetic=25,
                                               expectations_assessed=False)
        if key in ('config', 'rules'):
            canonical = CONFIG if key == 'config' else RULES
            installed, installed_info = read_regular(canonical, INPUT_CAP)
            need(raw == installed, 'REFERENCE_COPY_DIFFERS_FROM_CANONICAL_BYTES')
            rows[key].update(reference_copy_only=True, executed=False,
                             canonical_path=str(canonical), canonical_metadata=installed_info,
                             canonical_byte_equality_verified=True)
        if key == 'config':
            # These are source declarations, not an assertion about implicit native defaults.
            active = b'\n'.join(line for line in raw.splitlines() if not line.lstrip().startswith(b'--'))
            declared = [value.decode() for value in re.findall(rb'\bdetect_raw_tcp\s*=\s*(true|false)\b', active)]
            builtins = [value.decode() for value in re.findall(rb'\benable_builtin_rules\s*=\s*(true|false)\b', active)]
            need(builtins == ['true'], 'PRESERVE_EXPLICIT_BUILTIN_RULES_TRUE_REQUIRED')
            rows[key].update(detect_raw_tcp_source_declarations=declared,
                             implicit_or_effective_raw_state='NOT VERIFIED',
                             enable_builtin_rules_source_declarations=builtins)
            if plan['profile']['kind'] == 'GENERAL_WEB_VALIDATE':
                need(declared == ['false'], 'ONE_EXPLICIT_RAW_FALSE_SOURCE_SETTING_REQUIRED')
    return rows


def commands(plan):
    root = str(PREFIX)
    # The pinned source resolves the relative defaults include against the
    # currently parsed canonical file's directory. No path override is supplied.
    common = [root + '/bin/snort', '--daq', 'pcap', '--daq-dir', root + '/lib/daq']
    config = str(CONFIG)
    rows = [
        ('loader', ['/lib64/ld-linux-x86-64.so.2', '--list', root + '/bin/snort']),
        ('version', common + ['-V']), ('daq', common + ['--daq-list']),
        ('T', common + ['-c', config, '-T', '-l', str(RUN / 'logs/T')]),
    ]
    if plan['profile']['kind'] == 'GENERAL_WEB_VALIDATE':
        for case in plan['cases']:
            tag = 'pcap-' + case['key']
            rows.append((tag, common + ['-c', config, '-r', str(RUN / case['basename']),
                                       '-l', str(RUN / 'logs' / tag)]))
    return rows


def outputs(finalized=False):
    rows = []
    for folder, dirs, files in os.walk(RUN / 'logs', followlinks=False):
        need(len(Path(folder).relative_to(RUN).parts) <= 3, 'OUTPUT_DEPTH_BOUND')
        safe_dir(folder)
        for name in dirs + files:
            need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', name) is not None, 'OUTPUT_NAME_BOUND')
            need(not (Path(folder) / name).is_symlink(), 'OUTPUT_SYMLINK_REFUSED')
        for name in files:
            path = Path(folder) / name
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
                 not info.st_mode & 0o022 and info.st_size <= CAP, 'OUTPUT_FILE_BOUND')
            row = dict(path=str(path.relative_to(RUN)), bytes=info.st_size)
            if finalized:
                raw, stable = read_regular(path, CAP, True)
                row.update(bytes=len(raw), sha256=sha(raw), metadata=stable)
            rows.append(row)
    for path in list(RUN.glob('native-*.stdout')) + list(RUN.glob('native-*.stderr')):
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= CAP, 'NATIVE_OUTPUT_FILE_BOUND')
        row = dict(path=str(path.relative_to(RUN)), bytes=info.st_size)
        if finalized:
            raw, stable = read_regular(path, CAP, True)
            row.update(bytes=len(raw), sha256=sha(raw), metadata=stable)
        rows.append(row)
    need(len(rows) <= 128 and sum(row['bytes'] for row in rows) <= CAP, 'COMBINED_OUTPUT_BOUND')
    return rows


def run_command(tag, argv, plan, own, report, deadline):
    need((tag, argv) in commands(plan), 'FIXED_NATIVE_COMMAND_REQUIRED')
    if tag.startswith('pcap-'):
        need(report.get('configuration_validation_result') == 'PASS', 'NO_PCAP_READ_BEFORE_VALIDATED_T')
    production(plan, report['production_before'])
    deployed_identity(plan, report['deployed_before'])
    need(input_identity(plan) == report['inputs_before'], 'PRIVATE_SOURCE_CHANGED_BEFORE_NATIVE')
    child, handle, streams = None, None, []
    row = dict(tag=tag, argv=argv, started_at_utc=utc())
    report['commands'].append(row)
    try:
        for suffix in ('stdout', 'stderr'):
            fd = os.open(RUN / ('native-' + tag + '.' + suffix), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            streams.append(os.fdopen(fd, 'wb'))
        env = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C',
               'LD_LIBRARY_PATH':str(PREFIX / 'lib') + ':' + str(PREFIX / 'runtime-lib')}
        child = subprocess.Popen(argv, stdout=streams[0], stderr=streams[1], stdin=subprocess.DEVNULL,
                                 cwd=RUN / 'logs/work', env=env, start_new_session=True)
        row['pid'] = child.pid
        try:
            handle = proc_identity(child.pid)
        except FileNotFoundError:
            need(child.poll() is not None, 'FAST_EXIT_HANDLE_RECONCILIATION_REQUIRED')
        if handle is not None:
            need(handle['cgroup_sha256'] == own['cgroup_sha256'], 'OWNED_NATIVE_CGROUP_REQUIRED')
            row['process_handle'] = handle
        bad_count, next_sample = 0, 0
        while child.poll() is None:
            need(time.monotonic() < deadline, 'JOB_WALL_DEADLINE')
            if time.monotonic() >= next_sample:
                kernel_limits(own)
                filesystem_proof(plan)
                sample, bad = resource_sample(own)
                report['resource_samples'].append(sample)
                need(len(report['resource_samples']) <= 180, 'RESOURCE_SAMPLE_BOUND')
                bad_count = bad_count + 1 if bad else 0
                need(bad_count < 2, 'MEMORY_RESERVE_OR_PRESSURE_GUARD')
                outputs()
                next_sample = time.monotonic() + 1
            time.sleep(.1)
        row['exit_code'] = child.wait(timeout=1)
        row['ended_at_utc'] = utc()
        if row['exit_code'] != 0 and tag == 'T':
            report['configuration_validation_result'] = 'FAIL'
            report['pcap_reads_blocked_by_config_failure'] = True
        need(row['exit_code'] == 0, 'NATIVE_NONZERO_EXIT')
    except BaseException:
        if child is not None and child.poll() is None:
            need(handle is not None and proc_identity(child.pid) == handle, 'EXACT_OWNED_HANDLE_REQUIRED_BEFORE_TERM')
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                need(proc_identity(child.pid) == handle, 'EXACT_OWNED_HANDLE_REQUIRED_BEFORE_KILL')
                child.kill()
                child.wait(timeout=2)
            row['owned_native_stop'] = True
        row['ended_at_utc'] = utc()
        if child is not None:
            row['exit_code'] = child.poll()
        raise
    finally:
        for stream in streams:
            stream.close()
    stdout, _ = private_read('native-' + tag + '.stdout', CAP)
    stderr, _ = private_read('native-' + tag + '.stderr', CAP)
    raw = stdout + stderr
    if tag == 'loader':
        need(b'not found' not in raw and b'error while loading' not in raw, 'SNORT_LOADER_ERROR')
        resolved = re.findall(rb'=>\s+(/\S+)\s+\(', raw)
        allowed = {b'/lib/x86_64-linux-gnu/libc.so.6', b'/lib/x86_64-linux-gnu/libm.so.6', b'/lib64/ld-linux-x86-64.so.2'}
        need(resolved and all(p.decode().startswith(str(PREFIX) + '/') or p in allowed for p in resolved), 'LOADER_OUTSIDE_PINNED_CLOSURE')
    elif tag == 'version':
        need(re.search(rb'Version\s+3\.12\.2\.0\b', raw, re.I), 'SNORT_NATIVE_VERSION_DRIFT')
    elif tag == 'daq':
        need(re.search(rb'\bpcap\b[^\n]*\breadback\b', raw, re.I), 'PCAP_READBACK_REQUIRED')
    elif tag == 'T':
        totals = re.findall(rb'^\s*total rules loaded:\s*(\d+)\s*$', raw, re.M)
        texts = re.findall(rb'^\s*text rules:\s*(\d+)\s*$', raw, re.M)
        builtins = re.findall(rb'^\s*(?:builtin rules|built-in rules):\s*(\d+)\s*$', raw, re.M)
        wanted_text_rules = len(plan['rules_inventory'])
        need(len(totals) == len(texts) == len(builtins) == 1 and int(texts[0]) == wanted_text_rules == 12
             and int(builtins[0]) == 647 and int(totals[0]) == 659,
             'EXACT_TWELVE_TEXT_AND_647_BUILTIN_RULES_REQUIRED')
        rule_path = str(RULES).encode()
        need(raw.count(b'Loading ' + rule_path + b':') == 1
             and raw.count(b'Finished ' + rule_path + b':') == 1, 'EXACT_CANONICAL_RULES_LOAD_REQUIRED')
        row['rule_load_counters'] = dict(total_rules_loaded=int(totals[0]), text_rules=int(texts[0]),
             builtin_rules_reported=[int(n) for n in builtins],
             builtin_or_other_nontext_difference=int(totals[0]) - int(texts[0]),
             source_inventory=plan['rules_inventory'], all_plan_custom_text_rules_verified=True,
             canonical_rules_path=str(RULES), canonical_rules_loaded_once=True,
             native_reported_builtin_count_verified=True)
        report['configuration_validation_result'] = 'PASS'
    elif tag.startswith('pcap-'):
        case = next(case for case in plan['cases'] if tag == 'pcap-' + case['key'])
        need(raw.count(b'Packet Statistics') == 1 and b'Module Statistics' in raw,
             'READBACK_PACKET_STATISTICS_REQUIRED')
        packet_section = raw.split(b'Packet Statistics', 1)[1].split(b'Module Statistics', 1)[0]
        fields = dict((key.decode(), int(value)) for key, value in
                      re.findall(rb'^\s+(pcaps|received|analyzed|rx_bytes):\s*(\d+)\s*$', packet_section, re.M))
        need(fields.get('pcaps') == 1 and fields.get('received') == fields.get('analyzed') == case['records'],
             'READBACK_EXACT_PLAN_RECORDS_REQUIRED')
        expected_frame_bytes = report['inputs_before'][case['key']]['captured_frame_bytes']
        need(fields.get('rx_bytes') == expected_frame_bytes, 'READBACK_CAPTURED_FRAME_BYTES_DIFFER')
        row['readback_packet_counters'] = fields
    deployed_identity(plan, report['deployed_before'])
    row['canonical_deployed_files_unchanged_after_command'] = True
    outputs()


def alert_summary(case):
    folder = RUN / 'logs' / ('pcap-' + case['key'])
    path = folder / 'alert_json.txt'
    rows = []
    if path.exists():
        raw, info = read_regular(path, CAP, True)
        for line in raw.splitlines():
            if line.strip():
                value = json.loads(line)
                need(type(value) is dict and type(value.get('rule')) is str and
                     re.fullmatch(r'\d+:\d+:\d+', value['rule']), 'NATIVE_ALERT_RULE_SHAPE')
                rows.append(value)
                need(len(rows) <= 65536, 'ALERT_RECORD_BOUND')
        artifact = dict(path=str(path.relative_to(RUN)), bytes=len(raw), sha256=sha(raw), metadata=info)
    else:
        need(not os.path.lexists(path), 'ALERT_PATH_NOT_REGULAR')
        artifact = dict(path=str(path.relative_to(RUN)), state='ABSENT_AFTER_SUCCESSFUL_READBACK',
                        directory_inventory=sorted(p.name for p in folder.iterdir()))
    return dict(case=case['key'], pcap_basename=case['basename'], provenance=case['provenance'],
                total_alerts=len(rows),
                rule_counts=dict(Counter(row['rule'] for row in rows)), artifact=artifact,
                flow_expectations_assessed=False, service_or_pktnum_not_inferred=True,
                all_native_alerts_preserved_in_artifact=True,
                detection_acceptance='BLOCKED', detection_acceptance_basis='PARENT_LOCAL_FROZEN_FLOW_VERIFIER_REQUIRED')


def main():
    global RUN, UNIT
    parser = argparse.ArgumentParser()
    parser.add_argument('--run-dir', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--self-sha256', required=True)
    args = parser.parse_args()
    report = dict(result='BLOCKED', scope='CANONICAL_SNORT_CONFIG_AND_SAME_FOUR_PCAP_OFFLINE_OPERATION_ONLY',
                  started_at_utc=utc(), commands=[], resource_samples=[],
                  execution_provenance='RUNTIME', behavior_result='BLOCKED',
                  configuration_validation_result='BLOCKED',
                  new_capture_transmission_or_production_actions=0, global_gates='BLOCKED',
                  canonical_config_path=str(CONFIG), canonical_rules_path=str(RULES),
                  run_config_and_rules_role='REFERENCE_COPIES_ONLY_NEVER_EXECUTED',
                  cli_path_or_lua_overrides=False,
                  parent_full_guard_acceptance='PENDING_PARENT_POSTFLIGHT_ON_EVERY_TERMINAL_OUTCOME')
    claimed = False
    deadline = time.monotonic() + 170
    try:
        need(type(args.run_dir) is str and re.fullmatch(
             r'/var/lib/soc-lab-web-auth/20261125-snort-default-[0-9]{2}', args.run_dir),
             'EXACT_DEFAULT_RUN_NAMESPACE_REQUIRED')
        RUN = Path(args.run_dir)
        suffix = RUN.name.rsplit('-', 1)[1]
        UNIT = 'soc-snort-default-20261125-' + suffix + '.service'
        report.update(run_id=RUN.name, unit_name=UNIT)
        need(os.geteuid() == 0 and Path(__file__) == RUN / 'job.py', 'EXACT_ROOT_RUN_REQUIRED')
        need(re.fullmatch(r'[a-f0-9]{64}', args.plan_sha256)
             and re.fullmatch(r'[a-f0-9]{64}', args.self_sha256), 'EXACT_PLAN_AND_SELF_HASH_ARGUMENTS_REQUIRED')
        safe_dir(RUN)
        self_raw, self_info = private_read('job.py')
        plan_raw, plan_info = private_read('plan.json')
        need(sha(self_raw) == args.self_sha256 and sha(plan_raw) == args.plan_sha256, 'PLAN_OR_SOURCE_PIN_CHANGED')
        plan = json.loads(plan_raw)
        validate_plan(plan)
        report.update(profile=plan['profile'], rules_inventory=plan['rules_inventory'],
                      input_provenance=[dict(key=c['key'], provenance=c['provenance']) for c in plan['cases']],
                      controller_inputs_before=dict(job=dict(sha256=sha(self_raw), metadata=self_info),
                                                    plan=dict(sha256=sha(plan_raw), metadata=plan_info)))
        fd = os.open(RUN / 'native-job.claim', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write((args.plan_sha256 + '\n').encode())
            f.flush()
            os.fsync(f.fileno())
        claimed = True
        own = own_identity(plan)
        report.update(plan_sha256=args.plan_sha256, self_sha256=args.self_sha256, own_handle=own)
        report['hardcaps_before'] = kernel_limits(own)
        report['filesystem_before'] = filesystem_proof(plan)
        report['production_before'] = production(plan)
        report['deployed_before'] = deployed_identity(plan)
        report['inputs_before'] = input_identity(plan)
        report['prefix_before'] = prefix_identity(plan)
        sample, bad = resource_sample(own)
        report['resource_samples'].append(sample)
        need(not bad and sample['meminfo']['MemAvailable'] >= 2147483648, 'INITIAL_MEMORY_ADMISSION')
        ready = dict(result='PASS', kind='SNORT_DEFAULT_READY', run_id=RUN.name, unit_name=UNIT,
                     plan_sha256=args.plan_sha256, self_sha256=args.self_sha256, own_handle=own,
                     filesystem_isolation=report['filesystem_before'],
                     deployed_files_sha256=sha(json.dumps(report['deployed_before'], sort_keys=True,
                                                         separators=(',', ':')).encode()))
        ready_sha = create_report('ready.json', ready)
        report['ready_sha256'] = ready_sha
        wait_deadline = min(deadline, time.monotonic() + 60)
        while not os.path.lexists(RUN / 'go.json'):
            need(time.monotonic() < wait_deadline, 'READY_GO_DEADLINE')
            kernel_limits(own)
            time.sleep(.2)
        go_raw, _ = private_read('go.json')
        go = json.loads(go_raw)
        need(go['kind'] == 'SNORT_DEFAULT_GO' and go['run_id'] == RUN.name and go['unit_name'] == UNIT
             and go['plan_sha256'] == args.plan_sha256 and go['self_sha256'] == args.self_sha256
             and go['ready_sha256'] == ready_sha and go['pid'] == own['pid'] and go['start_ticks'] == own['start_ticks']
             and go['invocation_id'] == own['invocation_id'] and re.fullmatch('[a-f0-9]{32}', go['nonce']), 'EXACT_READY_GO_BINDING_REQUIRED')
        props_raw, _ = private_read('unit-properties.json')
        need(sha(props_raw) == go['unit_properties_sha256'], 'VERIFIED_PROPERTY_RECEIPT_BINDING_REQUIRED')
        report['unit_properties_sha256'] = sha(props_raw)
        need(proc_identity(os.getpid()) == {key:own[key] for key in ('pid','start_ticks','cmdline_sha256','cgroup_sha256')}, 'OWNED_JOB_CHANGED_BEFORE_GO')
        production(plan, report['production_before'])
        deployed_identity(plan, report['deployed_before'])
        kernel_limits(own)
        filesystem_proof(plan)
        os.mkdir(RUN / 'logs', 0o700)
        for name in ['T', 'work'] + ['pcap-' + c['key'] for c in plan['cases']]:
            os.mkdir(RUN / 'logs' / name, 0o700)
        for tag, argv in commands(plan):
            run_command(tag, argv, plan, own, report, deadline)
        report['behavior'] = [alert_summary(case) for case in plan['cases']]
        report['production_after'] = production(plan, report['production_before'])
        report['deployed_after'] = deployed_identity(plan, report['deployed_before'])
        report['inputs_after'] = input_identity(plan)
        report['prefix_after'] = prefix_identity(plan)
        end_self, end_self_info = private_read('job.py')
        end_plan, end_plan_info = private_read('plan.json')
        report['controller_inputs_after'] = dict(job=dict(sha256=sha(end_self), metadata=end_self_info),
                                                 plan=dict(sha256=sha(end_plan), metadata=end_plan_info))
        need(report['controller_inputs_after'] == report['controller_inputs_before'],
             'JOB_OR_PLAN_CHANGED_AFTER_NATIVE')
        report['filesystem_after'] = filesystem_proof(plan)
        report['hardcaps_after'] = kernel_limits(own)
        need(report['inputs_after'] == report['inputs_before'] and report['prefix_after'] == report['prefix_before'], 'SOURCE_OR_PREFIX_CHANGED_AFTER_NATIVE')
        before = report['hardcaps_before']['memory.events']
        after = report['hardcaps_after']['memory.events']
        need(all(after.get(k,0) == before.get(k,0) for k in ('oom','oom_kill','oom_group_kill')), 'OWNED_OOM_OBSERVED')
        report.update(result='PASS', native_execution_result='PASS', behavior_result='BLOCKED',
                      reason='BOUNDED_NATIVE_OPERATION_COMPLETED_DETECTION_ACCEPTANCE_REQUIRES_LOCAL_FROZEN_FLOW_VERIFIER',
                      parent_full_guard_acceptance='PENDING_PARENT_POSTFLIGHT_NOT_INFERRED')
    except BaseException as exc:
        report.update(result='FAIL' if str(exc) == 'NATIVE_NONZERO_EXIT' else 'BLOCKED',
                      error_type=type(exc).__name__, reason=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__)
        if isinstance(exc, FilesystemGuardFailure):
            report['filesystem_guard_failure'] = exc.proof
    # Even a failed -T/readback retains an independent installed-file postcheck.
    # Full production and installed-source acceptance remain parent obligations.
    if claimed and 'deployed_before' in report and 'deployed_after' not in report:
        try:
            report['deployed_after'] = deployed_identity(plan, report['deployed_before'])
        except BaseException as exc:
            report.update(result='BLOCKED', deployed_postflight_error_type=type(exc).__name__,
                          deployed_postflight_reason=str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
    try:
        report['outputs'] = outputs(finalized=True) if RUN is not None else []
    except BaseException as exc:
        report.update(result='BLOCKED', output_finalization_error=type(exc).__name__, partial_files_preserved=True)
    report['ended_at_utc'] = utc()
    report['pcap_read_execution_count'] = sum(row['tag'].startswith('pcap-') for row in report['commands'])
    if claimed:
        create_report('result.json', report)
    else:
        print(json.dumps(dict(result=report['result'], reason=report.get('reason'), scope=report['scope'])))
    return 0 if report['result'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
