"""Pinned private exact-four-measurement transaction, never a policy/service change.

Bootstrap supplies PHASE, RUN_ID, CONTRACT_SOURCE/CONTRACT_SHA256,
OBSERVER_SOURCE/OBSERVER_SHA256, SOURCE_FILES, REVIEWED_PROOF, REVIEWED_PINS.
Apply also supplies CANDIDATE_OBSERVED_AT and REVIEWED_CANDIDATE_SHA256 from
the independently reviewed prepare result. Prepare performs no filesystem writes.
Journal facts are operator attestations copied from reviewed receipts, not facts
this wrapper authenticates. The requesting actor remains explicitly unverified.
"""
import base64
import copy
import datetime
import fcntl
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import types

BASE = Path('/var/lib/soc-lab-web/20261124-01')
CONTROLLER = BASE / 'web-policy-step.py'
FROZEN = '359f4893a0c316b9c6f3dbd2a17050da8ef97dcd5c6040247651930da28cddcd'
CONTRACT_PIN = '1d18b079f67e9591479b2b9549b9837f6ed792acc4c5cc752228ac2daec958ec'
UNITS = ('suricata.service', 'systemd-networkd.service')
ARGV = {
 'suricata.service': '73eb5155ed7ddf4ff406f4f9e40dece2f5349abb0f831edb10d1b16297d6a087',
 'systemd-networkd.service': '9af229b196db6e831e1cf4b9a10893bba77d92c967ffebda90342c507f136de0',
}
UIDS = {'suricata.service': ['110'] * 4, 'systemd-networkd.service': ['998'] * 4}
READ_GLOBS = (
 '/etc/suricata/rules/*.rules', '/etc/netplan/*.yaml', '/etc/systemd/network/*.network',
 '/run/systemd/network/*.network',
 '/etc/systemd/system/suricata.service.d/*.conf',
 '/etc/systemd/system/systemd-networkd.service.d/*.conf',
 '/run/systemd/system/suricata.service.d/*.conf',
 '/run/systemd/system/systemd-networkd.service.d/*.conf',
 '/usr/lib/systemd/system/suricata.service.d/*.conf',
 '/usr/lib/systemd/system/systemd-networkd.service.d/*.conf',
)
FIXED_SOURCES = {
 '/etc/suricata/suricata.yaml', '/var/lib/suricata/rules/suricata.rules',
 '/usr/lib/systemd/system/suricata.service',
 '/usr/lib/systemd/system/systemd-networkd.service',
 '/etc/tmpfiles.d/soc-suricata.conf',
}
INACTIVE_LOCAL_RULE = {
 'path': '/etc/suricata/rules/local.rules', 'bytes': 2620,
 'sha256': 'bc6bf9c37423c27b07210c85999dc78f771df58c41751f0f660bb6158dfd19e7',
}
INACTIVE_BASIS_YAML = 'c5ec320c6f2a5a7fb4b55e192afa370e3a098642b373ee6a6cd8d36d1b443bad'


def need(value, code):
 if not value:
  raise RuntimeError(code)


def sha(raw):
 return hashlib.sha256(raw).hexdigest()


def utc():
 return datetime.datetime.now(datetime.timezone.utc)


def iso(value):
 return value.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def instant(value):
 need(type(value) is str, 'EXPLICIT_UTC_TIMESTAMP_REQUIRED')
 parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
 need(parsed.tzinfo is not None and parsed.utcoffset() == datetime.timedelta(0),
      'EXPLICIT_UTC_TIMESTAMP_REQUIRED')
 return parsed


def load_module(source, digest, name):
 need(type(source) is bytes and 0 < len(source) <= 131072 and sha(source) == digest,
      'EXTERNAL_MODULE_SOURCE_PIN_DIFFERS')
 module = types.ModuleType(name)
 sys.modules[name] = module
 exec(compile(source, '<' + name + '>', 'exec'), module.__dict__)
 return module


def identity(path):
 observed = path.lstat()
 need(not stat.S_ISLNK(observed.st_mode) and stat.S_ISREG(observed.st_mode) and
      observed.st_nlink == 1, 'REGULAR_SINGLE_LINK_STATE_REQUIRED')
 return tuple(getattr(observed, field) for field in (
  'st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink'))


def require_fresh(proof, candidate_at=None):
 now = utc()
 at = instant(proof['observed_at'])
 need(0 <= (now - at).total_seconds() <= 300, 'EXTERNAL_PROOF_STALE_OR_FUTURE')
 if candidate_at is not None:
  need(at <= candidate_at <= now and (now - candidate_at).total_seconds() <= 300,
       'REVIEWED_CANDIDATE_TIME_STALE_OR_FUTURE')


def same_proof(left, right):
 a, b = copy.deepcopy(left), copy.deepcopy(right)
 a.pop('observed_at', None)
 b.pop('observed_at', None)
 need(a == b, 'CURRENT_PROOF_DIFFERS_FROM_REVIEWED_CONTEXT')


def source_metadata(item, *, suricata_yaml_sha256, suricata_argv_sha256):
 """One reviewed unused file, never a blanket service-owned source allowance.

 The pinned YAML excludes local.rules and the unchanged argv has no extra -s/-S.
 This preserves its exact observed metadata; it neither loads it nor chmods it.
 """
 descriptor = {key: item[key] for key in ('path', 'bytes', 'sha256')}
 metadata = item['metadata']
 if item['path'] == INACTIVE_LOCAL_RULE['path']:
  need(descriptor == INACTIVE_LOCAL_RULE and
       suricata_yaml_sha256 == INACTIVE_BASIS_YAML and
       suricata_argv_sha256 == ARGV['suricata.service'] and
       all(type(metadata.get(field)) is int for field in ('st_uid', 'st_gid', 'st_mode', 'st_nlink')) and
       metadata['st_uid'] == metadata['st_gid'] == 110 and
       stat.S_ISREG(metadata['st_mode']) and stat.S_IMODE(metadata['st_mode']) == 0o644 and
       metadata['st_nlink'] == 1, 'EXACT_INACTIVE_LOCAL_RULE_METADATA_OR_BASIS_DIFFERS')
  return 'PINNED_YAML_AND_UNCHANGED_ARGV_EXCLUDE_EXACT_LOCAL_RULE'
 need(metadata['st_uid'] == 0 and not metadata['st_mode'] & 0o022,
      'SOURCE_OWNER_OR_PERMISSIONS_DIFFERS')
 return 'ROOT_OWNED_NOT_GROUP_OR_WORLD_WRITABLE'


def socket_owned_by(pid):
 """Observe the exact runtime bind alias; kernel inode differs from FS inode."""
 with Path('/proc/net/unix').open('rb') as source:
  raw = source.read(256 * 1024 + 1)
 need(len(raw) <= 256 * 1024, 'BOUNDED_UNIX_SOCKET_TABLE_REQUIRED')
 rows = [line.split() for line in raw.decode('ascii', errors='strict').splitlines()[1:]]
 fds = list((Path('/proc') / str(pid) / 'fd').iterdir())
 need(len(fds) <= 512, 'BOUNDED_PROCESS_SOCKET_OWNERSHIP_REQUIRED')
 owned = set()
 for fd in fds:
  try:
   match = re.fullmatch(r'socket:\[([0-9]+)\]', os.readlink(fd))
   if match:
    owned.add(match[1])
  except FileNotFoundError:
   continue
 paths = ('/', '/var', '/run', '/var/run', '/run/suricata', '/var/run/suricata',
          '/run/suricata/suricata-command.socket', '/var/run/suricata/suricata-command.socket')
 metadata = {}
 for path in paths:
  observed = Path(path).lstat()
  metadata[path] = {'dev': observed.st_dev, 'inode': observed.st_ino,
   'uid': observed.st_uid, 'gid': observed.st_gid, 'type': stat.S_IFMT(observed.st_mode),
   'mode': stat.S_IMODE(observed.st_mode), 'nlink': observed.st_nlink,
   'mtime_ns': observed.st_mtime_ns, 'ctime_ns': observed.st_ctime_ns}
 return reviewed_socket_identity(rows, owned, metadata, os.readlink('/var/run'), pid)


def reviewed_socket_identity(rows, owned_inodes, metadata, alias_target, pid):
 """Pure validation of the exact alias/listener observed in socket03 evidence.

 Only /var/run -> /run is allowed. Connected rows are not listening servers.
 No arbitrary resolve(), socket rename, IPC-path change or owner exception.
 """
 canonical = '/run/suricata/suricata-command.socket'
 bind_alias = '/var/run/suricata/suricata-command.socket'
 need(type(pid) is int and pid > 0 and type(rows) is list and len(rows) <= 4096 and
      type(owned_inodes) is set and type(metadata) is dict,
      'TYPED_BOUNDED_SOCKET_OBSERVATIONS_REQUIRED')
 paths = {'/', '/var', '/run', '/var/run', '/run/suricata', '/var/run/suricata', canonical, bind_alias}
 need(set(metadata) == paths and alias_target == '/run', 'EXACT_REVIEWED_VAR_RUN_ALIAS_REQUIRED')
 for value in metadata.values():
  need(type(value) is dict and set(value) == {
       'dev', 'inode', 'uid', 'gid', 'type', 'mode', 'nlink', 'mtime_ns', 'ctime_ns'} and
       all(type(item) is int and item >= 0 for item in value.values()) and
       value['inode'] > 0 and value['nlink'] > 0, 'EXACT_FILESYSTEM_SOCKET_METADATA_REQUIRED')
 for path in ('/', '/var', '/run'):
  value = metadata[path]
  need(value['type'] == stat.S_IFDIR and value['uid'] == value['gid'] == 0 and
       not value['mode'] & 0o022, 'ROOT_ALIAS_ANCESTOR_IDENTITY_DIFFERS')
 link = metadata['/var/run']
 need(link['type'] == stat.S_IFLNK and link['uid'] == link['gid'] == 0 and link['nlink'] == 1,
      'ROOT_VAR_RUN_SYMLINK_IDENTITY_DIFFERS')
 directory = metadata['/run/suricata']
 need(directory['type'] == stat.S_IFDIR and directory['uid'] == directory['gid'] == 110 and
      directory['mode'] == 0o750 and directory == metadata['/var/run/suricata'],
      'EXACT_PASSIVE_SOCKET_DIRECTORY_DIFFERS')
 node = metadata[canonical]
 need(node['type'] == stat.S_IFSOCK and node['uid'] == node['gid'] == 110 and
      node['mode'] == 0o660 and node['nlink'] == 1 and node == metadata[bind_alias],
      'EXACT_REVIEWED_SOCKET_NODE_DIFFERS')
 protected = [row for row in rows if type(row) is list and len(row) == 8 and
              row[7] in {canonical, bind_alias}]
 need(all(re.fullmatch(r'[0-9a-f]{8}', row[3]) is not None for row in protected),
      'EXACT_PROTECTED_SOCKET_FLAGS_REQUIRED')
 # Count every listening endpoint across BOTH aliases before requiring the
 # one observed stream listener; unknown extra flags/types cannot hide one.
 listeners = [row for row in protected if int(row[3], 16) & 0x10000]
 need(len(listeners) == 1 and listeners[0][7] == bind_alias and
      listeners[0][2:6] == ['00000000', '00010000', '0001', '01'] and
      re.fullmatch(r'[1-9][0-9]*', listeners[0][6]) is not None,
      'UNIQUE_REVIEWED_STREAM_LISTENER_REQUIRED')
 inode = listeners[0][6]
 need(inode in owned_inodes, 'RUNTIME_SOCKET_PROCESS_OWNER_DIFFERS')
 return {'canonical_path': canonical, 'kernel_bind_path': bind_alias,
         'kernel_socket_inode': inode, 'owner_pid': pid,
         'listener_flags': '00010000', 'listener_type': '0001', 'listener_state': '01',
         'filesystem_socket_identity': node, 'filesystem_directory_identity': directory,
         'root_var_run_alias_identity': link,
         'root_alias_ancestor_identities': {path: metadata[path] for path in ('/', '/var', '/run')}}


def ipc(observer):
 values = {}
 observer.reconcile_ipc_metadata = values
 for name in ('version', 'capture-mode', 'running-mode', 'ruleset-stats',
              'ruleset-failed-rules', 'iface-list'):
  raw = observer.cmd(['suricatasc', '-c', name], cap=65536)
  value = json.loads(raw)
  need(type(value) is dict and value.get('return') == 'OK' and 'message' in value,
       'SUCCESSFUL_BOUNDED_READONLY_IPC_REQUIRED')
  values[name] = value['message']
 need(re.fullmatch(r'(?:Suricata version )?8[.]0[.]6(?: RELEASE)?',
                   str(values['version'])) is not None, 'RUNTIME_SURICATA_VERSION_DIFFERS')
 need(values['capture-mode'] == 'AF_PACKET_DEV', 'RUNTIME_PASSIVE_CAPTURE_MODE_DIFFERS')
 need(values['running-mode'] == 'workers', 'RUNTIME_WORKER_MODE_DIFFERS')
 need(type(values['iface-list']) is dict and values['iface-list'].get('ifaces') == ['ens38'] and
      values['iface-list'].get('count') == 1, 'RUNTIME_MONITOR_LIST_DIFFERS')
 rows = values['ruleset-stats']
 if type(rows) is dict and 'rules_loaded' in rows:
  rows = [rows]
 need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict,
      'RULESET_STATS_FORMAT_NOT_ADMITTED')
 row = rows[0]
 need(all(type(row.get(key)) is int for key in ('rules_loaded', 'rules_failed', 'rules_skipped')) and
      (row['rules_loaded'], row['rules_failed'], row['rules_skipped']) == (52601, 0, 0),
      'PINNED_RULESET_COUNTS_DIFFER')
 failed = values['ruleset-failed-rules']
 need(failed == [] or failed == {'failed_rules': []}, 'FAILED_RULES_FORMAT_OR_CONTENT_NOT_ADMITTED')
 return values


def snapshot(observer, contract, reviewed_context):
 observer.TOTAL = 0
 observer.LOG = []
 boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 units = {}
 for unit in UNITS:
  properties = observer.props(unit)
  need(all(properties.get(key) == expected for key, expected in (
   ('Id', unit), ('LoadState', 'loaded'), ('ActiveState', 'active'), ('SubState', 'running'),
   ('NeedDaemonReload', 'no'), ('DropInPaths', ''), ('Result', 'success'))),
       'EXACT_REVIEWED_UNIT_STATE_DIFFERS')
  process = observer.process(unit, properties)
  need(process['argv_sha256'] == ARGV[unit] and process['uids'] == UIDS[unit],
       'REVIEWED_ARGV_OR_UID_DIFFERS')
  need(abs(int(properties['ExecMainStartTimestampMonotonic']) / 1_000_000 -
           process['start_ticks'] / os.sysconf('SC_CLK_TCK')) < 1,
       'PROCESS_START_CLOCK_IDENTITY_DIFFERS')
  units[unit] = {'properties': properties, 'process': process}
 need(type(SOURCE_FILES) is list and 5 <= len(SOURCE_FILES) <= 64,
      'EXACT_REVIEWED_SOURCE_MANIFEST_REQUIRED')
 expected = {item['path']: item for item in SOURCE_FILES}
 need(len(expected) == len(SOURCE_FILES) and list(SOURCE_FILES) == sorted(SOURCE_FILES, key=lambda v: v['path']),
      'UNIQUE_SORTED_REVIEWED_SOURCE_MANIFEST_REQUIRED')
 discovered = FIXED_SOURCES | {name for pattern in READ_GLOBS for name in glob.glob(pattern)}
 need(discovered == set(expected), 'SOURCE_OR_DROPIN_SET_DIFFERS')
 measured = []
 for path in sorted(discovered):
  item = observer.filehash(path)
  descriptor = {key: item[key] for key in ('path', 'bytes', 'sha256')}
  need(descriptor == expected[path], 'REVIEWED_SOURCE_CONTENT_DIFFERS')
  source_metadata(item, suricata_yaml_sha256=expected['/etc/suricata/suricata.yaml']['sha256'],
                  suricata_argv_sha256=units['suricata.service']['process']['argv_sha256'])
  measured.append(descriptor)
 pid = units['suricata.service']['process']['pid']
 socket = socket_owned_by(pid)
 values = ipc(observer)
 need(socket_owned_by(pid) == socket, 'RUNTIME_SOCKET_OWNER_CHANGED_DURING_IPC')
 addresses = json.loads(observer.cmd(['ip', '-j', 'address', 'show']))
 monitor = [row for row in addresses if row['ifname'] == 'ens38']
 need(len(monitor) == 1 and monitor[0].get('addr_info') == [] and
      'UP' in monitor[0].get('flags', []), 'PASSIVE_MONITOR_STATE_DIFFERS')
 suri = units['suricata.service']['process']
 need(suri.get('loaded_binary_version') == 'This is Suricata version 8.0.6 RELEASE' and
      suri.get('af_packet_argument') is True and suri.get('af_packet_build_support') is True,
      'LOADED_SURICATA_VERSION_OR_AF_PACKET_DIFFERS')
 sources = {
  'suricata_binary': suri['loaded_binary']['sha256'],
  'networkd_binary': units['systemd-networkd.service']['process']['loaded_binary']['sha256'],
  'suricata_yaml': expected['/etc/suricata/suricata.yaml']['sha256'],
  'suricata_rules': expected['/var/lib/suricata/rules/suricata.rules']['sha256'],
  'persistent_manifest': contract.canonical_sha256(measured),
 }
 proof = {'schema_version': 1, 'observed_at': iso(utc()), 'boot_id': boot, 'sources': sources,
  'processes': {unit: {
   'pid': value['process']['pid'],
   'start_monotonic': int(value['properties']['ExecMainStartTimestampMonotonic']),
   'proc_start_ticks': value['process']['start_ticks'], 'cgroup_unit': unit,
   'loaded_exe_sha256': value['process']['loaded_binary']['sha256'],
   'installed_exe_sha256': value['process']['installed_binary']['sha256'],
  } for unit, value in units.items()},
  'suricata': {'version': '8.0.6', 'af_packet': True, 'monitor_iface': 'ens38', 'monitor_l3': []},
  'journal': copy.deepcopy(reviewed_context['journal'])}
 for unit in UNITS:
  need(observer.props(unit) == units[unit]['properties'], 'UNIT_CHANGED_DURING_SNAPSHOT')
 need(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == boot,
      'BOOT_CHANGED_DURING_SNAPSHOT')
 same_proof(proof, reviewed_context)
 return proof, {'source_manifest': measured, 'ipc': values, 'socket_owner': socket,
                'read_bytes': observer.TOTAL,
                'inactive_local_rule_metadata_basis': {
                 **INACTIVE_LOCAL_RULE, 'uid': 110, 'gid': 110, 'mode': '0644', 'nlink': 1,
                 'basis': 'PINNED_YAML_AND_UNCHANGED_ARGV_EXCLUDE_EXACT_LOCAL_RULE',
                 'loaded_or_permissions_changed': False}}


def pins(contract, proof, original_sha, replace_proof_pin=False):
 need(type(REVIEWED_PINS) is dict and set(REVIEWED_PINS) ==
      {'state_sha256', 'proof_sha256', 'boot_id', 'sources'}, 'EXPLICIT_EXTERNAL_REVIEW_PINS_REQUIRED')
 value = copy.deepcopy(REVIEWED_PINS)
 need(value['state_sha256'] == original_sha, 'CURRENT_STATE_EXTERNAL_PIN_DIFFERS')
 if replace_proof_pin:
  value['proof_sha256'] = contract.canonical_sha256(proof)
 value['sources'] = tuple(tuple(row) for row in value['sources'])
 return contract.ReviewPins(**value)


def main():
 out = {'result': 'BLOCKED', 'uid': os.geteuid(), 'scope': 'EXACT_FOUR_STORED_SERVICE_IDENTITIES_ONLY',
        'started_at': iso(utc()), 'phase': PHASE, 'state_write_performed': False,
        'state_replace_attempted': False, 'state_write_outcome': 'NOT_ATTEMPTED',
        'firewall_network_service_configuration_writes': 0, 'global_gates': 'BLOCKED',
        'requestor': 'NOT VERIFIED', 'rollback': 'NOT_REQUIRED',
        'raw_config_or_binary_content_exported': False}
 lockfd = None
 h = None
 candidate_raw = None
 original = None
 original_meta = None
 written_meta = None
 lock_acquired = False
 path = BASE / 'state.json'
 try:
  need(os.geteuid() == 0 and os.uname().nodename == 'sensor' and PHASE in {'prepare', 'apply'} and
       type(RUN_ID) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', RUN_ID),
       'EXPLICIT_SENSOR_ROOT_PHASE_AND_RUN_REQUIRED')
  need(CONTRACT_SHA256 == CONTRACT_PIN, 'FROZEN_CONTRACT_SOURCE_DIFFERS')
  contract = load_module(CONTRACT_SOURCE, CONTRACT_SHA256, 'reviewed_reconcile_contract')
  observer = load_module(OBSERVER_SOURCE, OBSERVER_SHA256, 'reviewed_identity_observer')
  controller = observer.filehash(CONTROLLER, limit=1048576)
  need(controller['sha256'] == FROZEN, 'FROZEN_CONTROLLER_SOURCE_DIFFERS')
  body = CONTROLLER.read_bytes()
  need(sha(body) == FROZEN, 'FROZEN_CONTROLLER_SOURCE_CHANGED')
  h = {'__name__': 'unchanged_private_frozen_controller', '__file__': str(CONTROLLER)}
  exec(compile(body, str(CONTROLLER), 'exec'), h)
  h.update(ROLE='sensor', TABLE='soc_fw_sensor_20261124', DEADLINE=time.monotonic() + 150, LOG=[])
  h['safe'](BASE)
  need(stat.S_IMODE(BASE.lstat().st_mode) == 0o700, 'PRIVATE_CONTROLLER_DIRECTORY_REQUIRED')
  if PHASE == 'apply':
   require_fresh(REVIEWED_PROOF, instant(CANDIDATE_OBSERVED_AT))
   lock = h['safe'](BASE / '.lock')
   lockfd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
   current = os.fstat(lockfd)
   need(stat.S_ISREG(current.st_mode) and current.st_nlink == 1 and current.st_uid == 0 and
        (current.st_dev, current.st_ino) == (lock.lstat().st_dev, lock.lstat().st_ino),
        'EXACT_EXISTING_CONTROLLER_LOCK_REQUIRED')
   fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
   lock_acquired = True
   out['existing_lock_acquired'] = True
  original = h['read'](path)
  original_meta = identity(path)
  state = contract._decode(original)
  h['inputs'](state)
  proof, observation = snapshot(observer, contract, REVIEWED_PROOF)
  actual = h['network']()
  if PHASE == 'prepare':
   selected_proof = proof
   selected_pins = pins(contract, proof, sha(original), replace_proof_pin=True)
   candidate_at = utc()
  else:
   selected_proof = REVIEWED_PROOF
   selected_pins = pins(contract, REVIEWED_PROOF, sha(original))
   require_fresh(REVIEWED_PROOF, instant(CANDIDATE_OBSERVED_AT))
   candidate_at = instant(CANDIDATE_OBSERVED_AT)
  candidate, changes, receipt = contract.build_candidate(original_state=original,
   actual_network=actual, proof=selected_proof, pins=selected_pins, observed_at=candidate_at)
  h['inputs'](candidate)
  h['guard'](candidate, 'online')
  candidate_raw = json.dumps(candidate, sort_keys=True, indent=2).encode()
  need(h['read'](path) == original and identity(path) == original_meta,
       'ORIGINAL_STATE_CHANGED_BEFORE_BACKUP')
  out.update(original_state_sha256=sha(original), original_state_bytes=len(original),
   candidate_sha256=sha(candidate_raw), candidate_bytes=len(candidate_raw),
   candidate_observed_at=iso(candidate_at), changes=changes, pure_contract_receipt=receipt,
   unchanged_frozen_guard_candidate='PASS', snapshot=observation)
  if PHASE == 'prepare':
   out.update(result='PASS', proof=proof, proof_sha256=contract.canonical_sha256(proof),
    original_state_base64=base64.b64encode(original).decode(),
    requires_external_review_before_apply=True, prepare_filesystem_writes=0)
   return out
  need(type(REVIEWED_CANDIDATE_SHA256) is str and sha(candidate_raw) == REVIEWED_CANDIDATE_SHA256,
       'EXTERNALLY_REVIEWED_CANDIDATE_DIFFERS')
  require_fresh(REVIEWED_PROOF, candidate_at)
  again, _ = snapshot(observer, contract, REVIEWED_PROOF)
  same_proof(again, selected_proof)
  need(h['read'](path) == original and identity(path) == original_meta,
       'ORIGINAL_STATE_CHANGED_BEFORE_BACKUP')
  h['inputs'](candidate)
  h['guard'](candidate, 'online')
  backup = BASE / ('state-before-identity-reconcile-' + RUN_ID + '.json')
  h['create'](backup, original)
  need(h['read'](backup) == original and stat.S_IMODE(backup.lstat().st_mode) == 0o600,
       'EXCLUSIVE_BACKUP_READBACK_DIFFERS')
  out['backup'] = {'path': str(backup), 'bytes': len(original), 'sha256': sha(original), 'mode': '0600'}
  need(h['read'](path) == original and identity(path) == original_meta,
       'ORIGINAL_STATE_CHANGED_BEFORE_REPLACE')
  h['inputs'](candidate)
  h['guard'](candidate, 'online')
  require_fresh(REVIEWED_PROOF, candidate_at)
  out.update(state_replace_attempted=True, state_write_performed=None,
             state_write_outcome='NOT VERIFIED')
  h['replace'](path, candidate_raw, {sha(original)})
  out['state_write_performed'] = True
  out['state_write_outcome'] = 'COMPLETED'
  written_meta = identity(path)
  h['inputs'](candidate)
  h['guard'](candidate, 'online')
  after, _ = snapshot(observer, contract, REVIEWED_PROOF)
  same_proof(after, selected_proof)
  need(h['read'](path) == candidate_raw and h['identity'](path) ==
       {'uid': original_meta[2], 'gid': original_meta[3], 'mode': stat.S_IMODE(original_meta[4])},
       'WRITTEN_STATE_BYTES_OR_OWNER_MODE_DIFFERS')
  out.update(result='PASS', actual_state_sha256=sha(h['read'](path)),
   full_unchanged_frozen_guard_after='PASS', source_and_process_after='PASS',
   owner_group_mode_preserved=True)
 except Exception as error:
  message = str(error)
  out.update(error_type=type(error).__name__, error_code=message if
             re.fullmatch(r'[A-Z][A-Z0-9_]{1,100}', message) else 'TRANSACTION_DID_NOT_COMPLETE')
  if 'observer' in locals() and hasattr(observer, 'reconcile_ipc_metadata'):
   out['readonly_ipc_observed'] = observer.reconcile_ipc_metadata
  # A replace may have succeeded before a postcondition raised. Reconcile bytes,
  # never infer that an exception means no write and never clobber a third state.
  if PHASE == 'apply' and lock_acquired and h is not None and original is not None and candidate_raw is not None:
   try:
    current_meta = identity(path)
    expected_owner_mode = (original_meta[2], original_meta[3], stat.S_IMODE(original_meta[4]))
    actual_owner_mode = (current_meta[2], current_meta[3], stat.S_IMODE(current_meta[4]))
    metadata_known = (actual_owner_mode == expected_owner_mode and
                      (written_meta is None or current_meta == written_meta))
    if not metadata_known:
     out['rollback'] = 'BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'
    else:
     current = h['read'](path)
     if current == candidate_raw and out['state_replace_attempted']:
      out['state_write_performed'] = True
      h['replace'](path, original, {sha(candidate_raw)})
      need(h['read'](path) == original, 'CONDITIONAL_ORIGINAL_RESTORE_DIFFERS')
      out['rollback'] = 'ORIGINAL_BYTES_RESTORED_FROM_EXACT_CANDIDATE'
      out['state_write_outcome'] = 'COMPLETED_THEN_CONDITIONAL_RESTORE'
     elif current == original:
      out['rollback'] = 'ORIGINAL_BYTES_PRESENT'
     else:
      out['rollback'] = 'BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'
   except Exception:
    out['rollback'] = 'BLOCKED_RECONCILE_ACTUAL_STATE_REQUIRED'
 finally:
  if lockfd is not None:
   os.close(lockfd)
  out['completed_at'] = iso(utc())
 return out


if __name__ == '__main__':
 print(json.dumps(main()))
