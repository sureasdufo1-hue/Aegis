"""Prepared selected HTTP URI candidate Snort readback job; never controls production services.

Parent controller owns fresh full cache/socket/PID/exe guards, the transient unit,
verified unit properties, GO, collection and cleanup. This capless child observes
its own RO mount flags, readable production identity, sources and kernel limits.
No live interface, transmission, configuration install or automatic retry exists.
"""
import argparse
import base64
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

RUN = Path('/var/lib/soc-lab-web-auth/20261125-snort-web-uri-01')
UNIT = 'soc-snort-web-uri-20261125-01.service'
PREFIX = Path('/opt/soc-lab/snort-3.12.2.0')
PCAPS = {
    'normal': ('normal.pcap', 1188, 'cdbc22080cdd370cb64d53817022a3afccd035e20473dbd5debaea7052ee515e'),
    'sql': ('sql.pcap', 1203, '0b7c285d244bba0a0f47a2174d274f31f9d3ecbfe0a7425d7986c632d3b270b5'),
}
RULES = (2455, '007aa03e29258565a75119e4a90ba62a3908bbd066506a42b558900e5c488524')
INVENTORY = [(9100001, 2), (9100002, 3), (9100010, 4), (9100011, 2),
             (9100012, 2), (9100013, 2), (9100020, 2), (9100021, 2),
             (9100022, 2), (9100030, 2)]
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
               '/run/suricata/suricata-command.socket', '/run/suricata.pid', str(PREFIX), str(RUN)]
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
        if name in (str(PREFIX), str(RUN)):
            safe_dir(name)
            observed_ro = bool(os.statvfs(name).f_flag & os.ST_RDONLY)
            need(observed_ro == expected_ro, 'OWN_RUN_OR_PREFIX_STATVFS_MISMATCH')
            proof.update(direct_statvfs_observed=True, direct_statvfs_readonly=observed_ro)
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


def input_identity(plan):
    rows = {}
    for key, expected in plan['inputs'].items():
        raw, info = private_read(expected['basename'], 1024 * 1024)
        need(len(raw) == expected['bytes'] and sha(raw) == expected['sha256'], 'PRIVATE_INPUT_CHANGED')
        rows[key] = dict(**expected, metadata=info)
        if key in PCAPS:
            wanted = PCAPS[key]
            need((expected['basename'], len(raw), sha(raw)) == wanted, 'ACTUAL_PCAP_COMMITMENT_REQUIRED')
            endian = {b'\xd4\xc3\xb2\xa1':'<', b'\xa1\xb2\xc3\xd4':'>'}.get(raw[:4])
            need(endian is not None and len(raw) >= 24, 'SUPPORTED_ORIGINAL_CLASSIC_PCAP_REQUIRED')
            offset, count = 24, 0
            while offset < len(raw):
                need(offset + 16 <= len(raw), 'PCAP_RECORD_HEADER_TRUNCATED')
                _s, _us, caplen, original = struct.unpack(endian + 'IIII', raw[offset:offset+16])
                need(0 < caplen == original <= 65535 and offset + 16 + caplen <= len(raw), 'PCAP_FRAME_TRUNCATED')
                offset += 16 + caplen
                count += 1
            need(offset == len(raw) and count == 10, 'EXACT_ORIGINAL_TEN_RECORDS_REQUIRED')
            rows[key]['records'] = count
        if key == 'rules':
            need((len(raw), sha(raw)) == RULES, 'EXACT_HTTP_URI_CANDIDATE_RULES_REQUIRED')
            inv = [(int(s), int(r)) for s, r in re.findall(rb'sid:\s*(\d+);\s*rev:\s*(\d+);', raw)]
            need(inv == INVENTORY, 'EXACT_TEN_RULE_INVENTORY_REQUIRED')
        if key == 'lua':
            need(re.findall(rb'\bdetect_raw_tcp\s*=\s*(true|false)\b', raw) == [b'false'],
                 'ONE_EXPLICIT_RAW_FALSE_SOURCE_SETTING_REQUIRED')
    return rows


def commands():
    root = str(PREFIX)
    common = [root + '/bin/snort', '--daq', 'pcap', '--daq-dir', root + '/lib/daq',
              '--include-path', root + '/etc/snort']
    return [
        ('loader', ['/lib64/ld-linux-x86-64.so.2', '--list', root + '/bin/snort']),
        ('version', common + ['-V']), ('daq', common + ['--daq-list']),
        ('T', common + ['-c', str(RUN / 'snort-http.lua'), '-T', '-l', str(RUN / 'logs/T')]),
        ('normal', common + ['-c', str(RUN / 'snort-http.lua'), '-r', str(RUN / 'normal.pcap'), '-l', str(RUN / 'logs/normal')]),
        ('sql', common + ['-c', str(RUN / 'snort-http.lua'), '-r', str(RUN / 'sql.pcap'), '-l', str(RUN / 'logs/sql')]),
    ]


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
    need((tag, argv) in commands(), 'FIXED_NATIVE_COMMAND_REQUIRED')
    production(plan, report['production_before'])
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
        need(re.search(rb'total rules loaded:\s*10\b', raw), 'ALL_TEN_RULES_NOT_LOADED')
    elif tag in PCAPS:
        need(raw.count(b'Packet Statistics') == 1 and b'Module Statistics' in raw,
             'READBACK_PACKET_STATISTICS_REQUIRED')
        packet_section = raw.split(b'Packet Statistics', 1)[1].split(b'Module Statistics', 1)[0]
        fields = dict((key.decode(), int(value)) for key, value in
                      re.findall(rb'^\s+(pcaps|received|analyzed|rx_bytes):\s*(\d+)\s*$', packet_section, re.M))
        need(fields.get('pcaps') == 1 and fields.get('received') == fields.get('analyzed') == 10,
             'READBACK_TEN_ORIGINAL_RECORDS_REQUIRED')
        expected_frame_bytes = PCAPS[tag][1] - 24 - 10 * 16
        need(fields.get('rx_bytes') == expected_frame_bytes, 'READBACK_CAPTURED_FRAME_BYTES_DIFFER')
        row['readback_packet_counters'] = fields
    outputs()


def alert_summary(case):
    folder = RUN / 'logs' / case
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
        artifact = dict(path=str(path.relative_to(RUN)), bytes=len(raw), sha256=sha(raw), metadata=info)
    else:
        need(not os.path.lexists(path), 'ALERT_PATH_NOT_REGULAR')
        artifact = dict(path=str(path.relative_to(RUN)), state='ABSENT_AFTER_SUCCESSFUL_READBACK',
                        directory_inventory=sorted(p.name for p in folder.iterdir()))
    selected = [row for row in rows if row['rule'] == '1:9100010:4']
    return dict(case=case, expected_selected_count=0 if case == 'normal' else 1,
                actual_selected_count=len(selected), total_alerts=len(rows),
                rule_counts=dict(Counter(row['rule'] for row in rows)), artifact=artifact,
                selected_original_records=selected, all_other_alert_count=len(rows)-len(selected),
                service_or_pktnum_not_inferred=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--run-dir', required=True)
    parser.add_argument('--plan-sha256', required=True)
    parser.add_argument('--self-sha256', required=True)
    args = parser.parse_args()
    report = dict(result='BLOCKED', scope='ACTUAL_TWO_PCAP_HTTP_URI_CANDIDATE_SNORT_OFFLINE_ONLY',
                  run_id=RUN.name, unit_name=UNIT, started_at_utc=utc(), commands=[], resource_samples=[],
                  input_provenance='HISTORICAL_ACTUAL_LAB_CAPTURE', execution_provenance='RUNTIME',
                  new_capture_transmission_or_production_actions=0, global_gates='BLOCKED')
    claimed = False
    deadline = time.monotonic() + 170
    try:
        need(os.geteuid() == 0 and args.run_dir == str(RUN) and Path(__file__) == RUN / 'job.py', 'EXACT_ROOT_RUN_REQUIRED')
        safe_dir(RUN)
        self_raw, _ = private_read('job.py')
        plan_raw, _ = private_read('plan.json')
        need(sha(self_raw) == args.self_sha256 and sha(plan_raw) == args.plan_sha256, 'PLAN_OR_SOURCE_PIN_CHANGED')
        plan = json.loads(plan_raw)
        need(plan['schema_version'] == 1 and plan['run_id'] == RUN.name and plan['run_dir'] == str(RUN) and
             plan['unit_name'] == UNIT and plan['snort_prefix'] == str(PREFIX), 'EXACT_HTTP_URI_CANDIDATE_PLAN_REQUIRED')
        need(set(plan['inputs']) == {'normal', 'sql', 'lua', 'rules'} and
             plan['inputs']['lua']['basename'] == 'snort-http.lua' and plan['inputs']['rules']['basename'] == 'candidate-9100-local-r4.rules', 'EXACT_INPUT_BASENAMES_REQUIRED')
        need(plan['profile'] == {'kind':'SELECTED_HTTP_URI_RULE_CANDIDATE', 'detect_raw_tcp':False}, 'SELECTED_HTTP_URI_CANDIDATE_PROFILE_ONLY')
        need(len(plan['production']['source_files']) == 7 and
             len({r['path'] for r in plan['production']['source_files']}) == 7, 'SEVEN_FRESH_PRODUCTION_SOURCES_REQUIRED')
        allowed = {'/etc/suricata/suricata.yaml', '/usr/bin/suricata', '/var/lib/suricata/rules/suricata.rules'}
        need(allowed <= {r['path'] for r in plan['production']['source_files']} and all(
            r['path'] in allowed or (Path(r['path']).parent == Path('/etc/suricata/rules') and re.fullmatch(r'[0-9A-Za-z_.-]+\.rules', Path(r['path']).name))
            for r in plan['production']['source_files']), 'PROTECTED_SOURCE_PATH_SCOPE')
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
        report['inputs_before'] = input_identity(plan)
        report['prefix_before'] = prefix_identity(plan)
        sample, bad = resource_sample(own)
        report['resource_samples'].append(sample)
        need(not bad and sample['meminfo']['MemAvailable'] >= 2147483648, 'INITIAL_MEMORY_ADMISSION')
        ready = dict(result='PASS', kind='SNORT_REAL_WEB_READY', run_id=RUN.name, unit_name=UNIT,
                     plan_sha256=args.plan_sha256, self_sha256=args.self_sha256, own_handle=own,
                     filesystem_isolation=report['filesystem_before'])
        ready_sha = create_report('ready.json', ready)
        report['ready_sha256'] = ready_sha
        wait_deadline = min(deadline, time.monotonic() + 60)
        while not os.path.lexists(RUN / 'go.json'):
            need(time.monotonic() < wait_deadline, 'READY_GO_DEADLINE')
            kernel_limits(own)
            time.sleep(.2)
        go_raw, _ = private_read('go.json')
        go = json.loads(go_raw)
        need(go['kind'] == 'SNORT_REAL_WEB_GO' and go['run_id'] == RUN.name and go['unit_name'] == UNIT
             and go['plan_sha256'] == args.plan_sha256 and go['self_sha256'] == args.self_sha256
             and go['ready_sha256'] == ready_sha and go['pid'] == own['pid'] and go['start_ticks'] == own['start_ticks']
             and go['invocation_id'] == own['invocation_id'] and re.fullmatch('[a-f0-9]{32}', go['nonce']), 'EXACT_READY_GO_BINDING_REQUIRED')
        props_raw, _ = private_read('unit-properties.json')
        need(sha(props_raw) == go['unit_properties_sha256'], 'VERIFIED_PROPERTY_RECEIPT_BINDING_REQUIRED')
        report['unit_properties_sha256'] = sha(props_raw)
        need(proc_identity(os.getpid()) == {key:own[key] for key in ('pid','start_ticks','cmdline_sha256','cgroup_sha256')}, 'OWNED_JOB_CHANGED_BEFORE_GO')
        production(plan, report['production_before'])
        kernel_limits(own)
        filesystem_proof(plan)
        os.mkdir(RUN / 'logs', 0o700)
        for name in ('T', 'normal', 'sql', 'work'):
            os.mkdir(RUN / 'logs' / name, 0o700)
        for tag, argv in commands():
            run_command(tag, argv, plan, own, report, deadline)
        report['behavior'] = [alert_summary(case) for case in ('normal', 'sql')]
        report['production_after'] = production(plan, report['production_before'])
        report['inputs_after'] = input_identity(plan)
        report['prefix_after'] = prefix_identity(plan)
        report['filesystem_after'] = filesystem_proof(plan)
        report['hardcaps_after'] = kernel_limits(own)
        need(report['inputs_after'] == report['inputs_before'] and report['prefix_after'] == report['prefix_before'], 'SOURCE_OR_PREFIX_CHANGED_AFTER_NATIVE')
        before = report['hardcaps_before']['memory.events']
        after = report['hardcaps_after']['memory.events']
        need(all(after.get(k,0) == before.get(k,0) for k in ('oom','oom_kill','oom_group_kill')), 'OWNED_OOM_OBSERVED')
        matched = all(row['actual_selected_count'] == row['expected_selected_count'] for row in report['behavior'])
        report.update(result='PASS' if matched else 'FAIL', native_execution_result='PASS',
                      behavior_result='PASS' if matched else 'FAIL',
                      reason='Selected HTTP URI candidate counts matched' if matched else 'HTTP_URI_CANDIDATE_SELECTED_COUNTS_DIFFER_PRESERVED',
                      parent_full_guard_acceptance='PENDING_PARENT_POSTFLIGHT_NOT_INFERRED')
    except BaseException as exc:
        report.update(result='FAIL' if str(exc) == 'NATIVE_NONZERO_EXIT' else 'BLOCKED',
                      error_type=type(exc).__name__, reason=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__)
        if isinstance(exc, FilesystemGuardFailure):
            report['filesystem_guard_failure'] = exc.proof
    try:
        report['outputs'] = outputs(finalized=True)
    except BaseException as exc:
        report.update(result='BLOCKED', output_finalization_error=type(exc).__name__, partial_files_preserved=True)
    report['ended_at_utc'] = utc()
    if claimed:
        create_report('result.json', report)
    else:
        print(json.dumps(dict(result=report['result'], reason=report.get('reason'), scope=report['scope'])))
    return 0 if report['result'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
