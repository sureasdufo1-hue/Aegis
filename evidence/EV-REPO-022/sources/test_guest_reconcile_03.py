"""Local transaction harness only. No SSH/guest/service or real controller calls."""
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import sys
import types

import pytest


def digest(raw):
 return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def harness(tmp_path, monkeypatch):
 fake_fcntl = types.ModuleType('fcntl')
 fake_fcntl.LOCK_EX, fake_fcntl.LOCK_NB = 2, 4
 fake_fcntl.flock = lambda *_: None
 monkeypatch.setitem(sys.modules, 'fcntl', fake_fcntl)
 spec = importlib.util.spec_from_file_location('local_transaction_harness', Path(__file__).with_name('guest_reconcile_03.py'))
 module = importlib.util.module_from_spec(spec)
 spec.loader.exec_module(module)
 hooks = types.ModuleType('reconcile_harness_hooks')
 hooks.guards = hooks.writes = hooks.backups = 0
 hooks.metadata_changed = False
 hooks.mode = 'success'
 hooks.path = tmp_path / 'state.json'
 monkeypatch.setitem(sys.modules, hooks.__name__, hooks)
 controller = b'''import hashlib,json,stat,sys
from pathlib import Path
hooks=sys.modules['reconcile_harness_hooks']
def safe(path):return Path(path)
def read(path):return Path(path).read_bytes()
def identity(path):return {'uid':0,'gid':0,'mode':0o600}
def inputs(state):
 if hooks.mode=='input_drift':raise RuntimeError('SIMULATED_SOURCE_DRIFT')
def network():return {'unchanged':True}
def guard(state,mode):
 hooks.guards+=1
 if hooks.mode=='before_state_drift' and hooks.guards==1:hooks.path.write_bytes(b'{"unknown":true}')
 if hooks.mode=='external_candidate_before_write' and hooks.guards==1:hooks.path.write_bytes(json.dumps(state,sort_keys=True,indent=2).encode())
 if hooks.writes and hooks.mode in ('post_failure','unknown_after_write','metadata_after_write'):
  if hooks.mode=='unknown_after_write':hooks.path.write_bytes(b'{"intervening":true}')
  if hooks.mode=='metadata_after_write':hooks.metadata_changed=True
  raise RuntimeError('SIMULATED_POST_GUARD_FAILURE')
def create(path,raw):
 with Path(path).open('xb') as f:f.write(raw)
 hooks.backups+=1
def replace(path,raw,allowed):
 assert hashlib.sha256(read(path)).hexdigest() in allowed
 Path(path).write_bytes(raw);hooks.writes+=1
 if hooks.mode=='replace_post_failure' and hooks.writes==1:raise RuntimeError('SIMULATED_REPLACE_POST_FAILURE')
 if hooks.mode=='replace_unknown_post_failure' and hooks.writes==1:
  hooks.path.write_bytes(b'{"intervening_after_attempt":true}')
  raise RuntimeError('SIMULATED_REPLACE_UNKNOWN_POST_FAILURE')
'''
 original = b'{"original":true}'
 hooks.path.write_bytes(original)
 (tmp_path / '.lock').write_bytes(b'')
 controller_path = tmp_path / 'web-policy-step.py'
 controller_path.write_bytes(controller)
 monkeypatch.setattr(module, 'BASE', tmp_path)
 monkeypatch.setattr(module, 'CONTROLLER', controller_path)
 monkeypatch.setattr(module, 'FROZEN', digest(controller))
 monkeypatch.setattr(module.os, 'geteuid', lambda: 0, raising=False)
 monkeypatch.setattr(module.os, 'uname', lambda: types.SimpleNamespace(nodename='sensor'), raising=False)
 monkeypatch.setattr(module.os, 'O_NOFOLLOW', getattr(module.os, 'O_NOFOLLOW', 0), raising=False)
 monkeypatch.setattr(module.os, 'O_CLOEXEC', getattr(module.os, 'O_CLOEXEC', 0), raising=False)
 real_lstat = Path.lstat
 def fake_lstat(path):
  info = real_lstat(path)
  if not path.is_relative_to(tmp_path):return info
  fields = {name:getattr(info,name) for name in dir(info) if name.startswith('st_')}
  fields['st_uid'] = fields['st_gid'] = 0
  fields['st_mode'] = (stat.S_IFDIR | 0o700) if stat.S_ISDIR(info.st_mode) else (stat.S_IFREG | (0o400 if hooks.metadata_changed and path==hooks.path else 0o600))
  return types.SimpleNamespace(**fields)
 monkeypatch.setattr(Path, 'lstat', fake_lstat)
 class FakePins:
  def __init__(self, **values):self.__dict__.update(values)
 def candidate(**values):
  assert values['original_state'] == original
  return {'original':True,'measurement':values['observed_at'].isoformat()}, [{'field':'EXACT_FOUR_TESTED_BY_PURE_CONTRACT'}], {'runtime_or_state_write_performed':False}
 contract = types.SimpleNamespace(ReviewPins=FakePins, _decode=json.loads, build_candidate=candidate,
  canonical_sha256=lambda value:digest(json.dumps(value,sort_keys=True,separators=(',',':')).encode()))
 observer = types.SimpleNamespace(filehash=lambda *_,**__: {'sha256':digest(controller)})
 monkeypatch.setattr(module, 'load_module', lambda source, digest, name: contract if name=='reviewed_reconcile_contract' else observer)
 now = datetime.now(timezone.utc)
 proof = {'observed_at':(now-timedelta(seconds=2)).isoformat(),'boot_id':'fixture-boot','journal':{'requestor':'NOT VERIFIED'}}
 snapshots = {'calls':0,'fail_call':None}
 def snapshot(*_):
  snapshots['calls'] += 1
  if snapshots['calls'] == snapshots['fail_call']:raise RuntimeError('SIMULATED_CURRENT_PROCESS_OR_SOURCE_DRIFT')
  value = copy.deepcopy(proof);value['observed_at']=datetime.now(timezone.utc).isoformat()
  return value, {'fixture':'SYNTHETIC_LOCAL_SNAPSHOT'}
 monkeypatch.setattr(module, 'snapshot', snapshot)
 module.PHASE = 'apply'
 module.RUN_ID = 'local-fixture'
 module.CONTRACT_SOURCE = module.OBSERVER_SOURCE = b'fixture'
 module.CONTRACT_SHA256 = module.CONTRACT_PIN
 module.OBSERVER_SHA256 = '0'*64
 module.REVIEWED_PROOF = proof
 module.REVIEWED_PINS = {'state_sha256':digest(original),'proof_sha256':contract.canonical_sha256(proof),'boot_id':'fixture-boot','sources':[]}
 module.CANDIDATE_OBSERVED_AT = (now-timedelta(seconds=1)).isoformat()
 selected,_,_ = candidate(original_state=original,observed_at=datetime.fromisoformat(module.CANDIDATE_OBSERVED_AT))
 expected = json.dumps(selected,sort_keys=True,indent=2).encode()
 module.REVIEWED_CANDIDATE_SHA256 = digest(expected)
 return module,hooks,original,expected,snapshots


def test_exact_success_has_backup_and_postchecks(harness):
 module,hooks,original,expected,calls = harness
 result=module.main()
 assert result['result']=='PASS'
 assert result['state_write_performed'] is True
 assert result['full_unchanged_frozen_guard_after']=='PASS'
 assert hooks.path.read_bytes()==expected
 assert (module.BASE/'state-before-identity-reconcile-local-fixture.json').read_bytes()==original
 assert hooks.writes==1 and hooks.backups==1 and calls['calls']==3


def test_prepare_never_creates_backup_or_writes_state(harness):
 module,hooks,original,_,_ = harness
 module.PHASE='prepare'
 result=module.main()
 assert result['result']=='PASS'
 assert result['state_write_performed'] is False
 assert result['requires_external_review_before_apply'] is True
 assert hooks.path.read_bytes()==original and hooks.writes==hooks.backups==0


@pytest.mark.parametrize('call',[1,2])
def test_current_process_or_source_drift_refuses_before_state_write(harness,call):
 module,hooks,original,_,calls=harness
 calls['fail_call']=call
 result=module.main()
 assert result['result']=='BLOCKED' and not result['state_write_performed']
 assert hooks.path.read_bytes()==original and hooks.writes==hooks.backups==0


def test_frozen_input_drift_refuses_before_backup_or_write(harness):
 module,hooks,original,_,_=harness
 hooks.mode='input_drift'
 result=module.main()
 assert result['result']=='BLOCKED' and not result['state_write_performed']
 assert hooks.path.read_bytes()==original and hooks.writes==hooks.backups==0


def test_unknown_intervening_state_before_write_is_preserved(harness):
 module,hooks,_,_,_=harness
 hooks.mode='before_state_drift'
 result=module.main()
 assert result['result']=='BLOCKED' and not result['state_write_performed']
 assert hooks.path.read_bytes()==b'{"unknown":true}' and hooks.writes==hooks.backups==0
 assert result['rollback']=='BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'


@pytest.mark.parametrize('mode',['post_failure','replace_post_failure'])
def test_postfailure_conditionally_restores_exact_candidate_only(harness,mode):
 module,hooks,original,_,_=harness
 hooks.mode=mode
 result=module.main()
 assert result['result']=='BLOCKED' and result['state_write_performed']
 assert hooks.path.read_bytes()==original and hooks.writes==2
 assert result['rollback']=='ORIGINAL_BYTES_RESTORED_FROM_EXACT_CANDIDATE'


def test_postfailure_does_not_clobber_unknown_intervening_state(harness):
 module,hooks,_,_,_=harness
 hooks.mode='unknown_after_write'
 result=module.main()
 assert result['result']=='BLOCKED' and result['state_write_performed']
 assert hooks.path.read_bytes()==b'{"intervening":true}' and hooks.writes==1
 assert result['rollback']=='BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'


def test_stale_proof_rejected_before_lock_and_snapshot(harness):
 module,hooks,original,_,calls=harness
 module.REVIEWED_PROOF['observed_at']=(datetime.now(timezone.utc)-timedelta(seconds=301)).isoformat()
 result=module.main()
 assert result['result']=='BLOCKED' and result['error_code']=='EXTERNAL_PROOF_STALE_OR_FUTURE'
 assert hooks.path.read_bytes()==original and hooks.writes==0 and calls['calls']==0


def test_reviewed_candidate_hash_mismatch_refuses_before_backup(harness):
 module,hooks,original,_,_=harness
 module.REVIEWED_CANDIDATE_SHA256='0'*64
 result=module.main()
 assert result['result']=='BLOCKED' and not result['state_write_performed']
 assert hooks.path.read_bytes()==original and hooks.writes==hooks.backups==0


def test_metadata_only_intervening_state_is_not_overwritten(harness):
 module,hooks,_,expected,_=harness
 hooks.mode='metadata_after_write'
 result=module.main()
 assert result['result']=='BLOCKED' and result['state_write_performed'] is True
 assert hooks.path.read_bytes()==expected and hooks.writes==1
 assert result['rollback']=='BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'


def test_unknown_state_after_replace_attempt_never_claims_no_write(harness):
 module,hooks,_,_,_=harness
 hooks.mode='replace_unknown_post_failure'
 result=module.main()
 assert result['result']=='BLOCKED' and result['state_replace_attempted'] is True
 assert result['state_write_performed'] is None and result['state_write_outcome']=='NOT VERIFIED'
 assert hooks.path.read_bytes()==b'{"intervening_after_attempt":true}' and hooks.writes==1
 assert result['rollback']=='BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'


def test_external_candidate_before_own_replace_is_not_rolled_back(harness):
 module,hooks,_,_,_=harness
 hooks.mode='external_candidate_before_write'
 result=module.main()
 assert result['result']=='BLOCKED' and result['state_replace_attempted'] is False
 assert hooks.writes==0 and hooks.path.read_bytes()!=b'{"original":true}'
 assert result['rollback']=='BLOCKED_UNKNOWN_INTERVENING_STATE_PRESERVED'


def ipc_observer(mutation=None):
 values={'version':'8.0.6','capture-mode':'AF_PACKET_DEV','running-mode':'workers',
  'ruleset-stats':[{'rules_loaded':52601,'rules_failed':0,'rules_skipped':0}],
  'ruleset-failed-rules':[],'iface-list':{'count':1,'ifaces':['ens38']}}
 if mutation:mutation(values)
 return types.SimpleNamespace(cmd=lambda argv,**kwargs:json.dumps({'return':'OK','message':values[argv[-1]]}).encode())


def test_readonly_ipc_requires_exact_passive_mode_counts_and_monitor(harness):
 module,*_=harness
 result=module.ipc(ipc_observer())
 assert result['capture-mode']=='AF_PACKET_DEV' and result['running-mode']=='workers'


@pytest.mark.parametrize('mutation',[
 lambda v:v.update({'capture-mode':'AF_PACKET_IPS'}),
 lambda v:v.update({'capture-mode':'AF_PACKET_DEV_BYPASS'}),
 lambda v:v.update({'running-mode':'autofp'}),
 lambda v:v.update({'ruleset-stats':[{'rules_loaded':52600,'rules_failed':0,'rules_skipped':0}]}),
 lambda v:v.update({'ruleset-failed-rules':[{'rule':'synthetic-failed-rule'}]}),
 lambda v:v.update({'iface-list':{'count':1,'ifaces':['ens33']}}),
 lambda v:v.update({'ruleset-stats':{'unknown-count':52601}}),
])
def test_readonly_ipc_rejects_ips_or_unreviewed_runtime_contract(harness,mutation):
 module,*_=harness
 with pytest.raises(RuntimeError):module.ipc(ipc_observer(mutation))


def inactive_source(module):
 return {**module.INACTIVE_LOCAL_RULE,
  'metadata': {'st_uid':110,'st_gid':110,'st_mode':stat.S_IFREG|0o644,'st_nlink':1}}


def test_exact_inactive_local_rule_retains_observed_metadata_without_loading_or_chmod(harness):
 module,*_=harness
 item=inactive_source(module);before=copy.deepcopy(item)
 result=module.source_metadata(item,suricata_yaml_sha256=module.INACTIVE_BASIS_YAML,
  suricata_argv_sha256=module.ARGV['suricata.service'])
 assert result=='PINNED_YAML_AND_UNCHANGED_ARGV_EXCLUDE_EXACT_LOCAL_RULE'
 assert item==before


@pytest.mark.parametrize('mutation',[
 lambda i:i.update(path='/etc/suricata/rules/9010-web-validation.rules'),
 lambda i:i.update(path='/etc/suricata/rules/another.rules'),
 lambda i:i.update(bytes=2619),
 lambda i:i.update(sha256='0'*64),
 lambda i:i['metadata'].update(st_uid=0),
 lambda i:i['metadata'].update(st_uid=111),
 lambda i:i['metadata'].update(st_uid=110.0),
 lambda i:i['metadata'].update(st_gid=0),
 lambda i:i['metadata'].update(st_mode=stat.S_IFREG|0o664),
 lambda i:i['metadata'].update(st_mode=stat.S_IFREG|0o600),
 lambda i:i['metadata'].update(st_mode=stat.S_IFLNK|0o644),
 lambda i:i['metadata'].update(st_nlink=2),
 lambda i:i['metadata'].update(st_nlink=True),
])
def test_inactive_metadata_allowance_rejects_other_path_or_any_unreviewed_change(harness,mutation):
 module,*_=harness
 item=inactive_source(module);mutation(item)
 with pytest.raises(RuntimeError):
  module.source_metadata(item,suricata_yaml_sha256=module.INACTIVE_BASIS_YAML,
   suricata_argv_sha256=module.ARGV['suricata.service'])


@pytest.mark.parametrize('yaml_pin,argv_pin',[('0'*64,None),(None,'0'*64)])
def test_inactive_allowance_requires_both_actual_exclusion_basis_pins(harness,yaml_pin,argv_pin):
 module,*_=harness
 with pytest.raises(RuntimeError):
  module.source_metadata(inactive_source(module),
   suricata_yaml_sha256=yaml_pin or module.INACTIVE_BASIS_YAML,
   suricata_argv_sha256=argv_pin or module.ARGV['suricata.service'])


def test_active_source_still_requires_root_and_no_group_or_world_write(harness):
 module,*_=harness
 item={'path':'/etc/suricata/rules/9010-web-validation.rules','bytes':2998,'sha256':'1'*64,
  'metadata':{'st_uid':0,'st_gid':0,'st_mode':stat.S_IFREG|0o644,'st_nlink':1}}
 assert module.source_metadata(item,suricata_yaml_sha256='0'*64,suricata_argv_sha256='0'*64).startswith('ROOT_OWNED')
 item['metadata']['st_uid']=110
 with pytest.raises(RuntimeError):module.source_metadata(item,suricata_yaml_sha256='0'*64,suricata_argv_sha256='0'*64)
 item['metadata'].update(st_uid=0,st_mode=stat.S_IFREG|0o646)
 with pytest.raises(RuntimeError):module.source_metadata(item,suricata_yaml_sha256='0'*64,suricata_argv_sha256='0'*64)


def socket_fixture():
 def info(inode,uid,gid,kind,mode,nlink=1):
  return {'dev':25,'inode':inode,'uid':uid,'gid':gid,'type':kind,'mode':mode,
          'nlink':nlink,'mtime_ns':1000,'ctime_ns':1000}
 directory=info(8000,110,110,stat.S_IFDIR,0o750,2)
 node=info(8821,110,110,stat.S_IFSOCK,0o660)
 metadata={'/':info(1,0,0,stat.S_IFDIR,0o755,2),
  '/var':info(2,0,0,stat.S_IFDIR,0o755,2),'/run':info(3,0,0,stat.S_IFDIR,0o755,2),
  '/var/run':info(4,0,0,stat.S_IFLNK,0o777),'/run/suricata':directory,
  '/var/run/suricata':copy.deepcopy(directory),'/run/suricata/suricata-command.socket':node,
  '/var/run/suricata/suricata-command.socket':copy.deepcopy(node)}
 rows=[['ffff1234','00000002','00000000','00010000','0001','01','775332',
        '/var/run/suricata/suricata-command.socket']]
 return rows,{'775332'},metadata,'/run',48708


def test_exact_observed_var_run_listener_alias_has_distinct_kernel_and_fs_inodes(harness):
 module,*_=harness
 result=module.reviewed_socket_identity(*socket_fixture())
 assert result['kernel_socket_inode']=='775332'
 assert result['filesystem_socket_identity']['inode']==8821
 assert result['kernel_bind_path'].startswith('/var/run/')


def test_accepted_connection_is_excluded_without_weakening_unique_listener(harness):
 module,*_=harness
 rows,owned,metadata,link,pid=socket_fixture()
 accepted=copy.deepcopy(rows[0]);accepted[3]='00000000';accepted[5]='03';accepted[6]='999999'
 rows.append(accepted)
 result=module.reviewed_socket_identity(rows,owned,metadata,link,pid)
 assert result['kernel_socket_inode']=='775332'


@pytest.mark.parametrize('mutation',[
 lambda rows,owned,m:rows[0].__setitem__(7,'/run/suricata/suricata-command.socket'),
 lambda rows,owned,m:rows[0].__setitem__(7,'/tmp/suricata-command.socket'),
 lambda rows,owned,m:rows[0].__setitem__(3,'00000000'),
 lambda rows,owned,m:rows[0].__setitem__(4,'0002'),
 lambda rows,owned,m:rows[0].__setitem__(5,'03'),
 lambda rows,owned,m:owned.clear(),
 lambda rows,owned,m:rows.append(copy.deepcopy(rows[0])),
 lambda rows,owned,m:rows.append([*rows[0][:6],'999999','/run/suricata/suricata-command.socket']),
 lambda rows,owned,m:rows.append([*rows[0][:3],'00010001',*rows[0][4:6],'999999','/run/suricata/suricata-command.socket']),
 lambda rows,owned,m:rows.append([*rows[0][:4],'0005','01','999999','/run/suricata/suricata-command.socket']),
 lambda rows,owned,m:m['/var/run'].update(type=stat.S_IFDIR),
 lambda rows,owned,m:m['/var/run'].update(uid=110),
 lambda rows,owned,m:m['/run'].update(type=stat.S_IFLNK),
 lambda rows,owned,m:m['/var'].update(mode=0o777),
 lambda rows,owned,m:m['/run/suricata'].update(uid=0),
 lambda rows,owned,m:m['/run/suricata'].update(mode=0o770),
 lambda rows,owned,m:m['/var/run/suricata/suricata-command.socket'].update(inode=8822),
 lambda rows,owned,m:m['/run/suricata/suricata-command.socket'].update(type=stat.S_IFLNK),
 lambda rows,owned,m:m['/run/suricata/suricata-command.socket'].update(uid=0),
 lambda rows,owned,m:m['/run/suricata/suricata-command.socket'].update(gid=0),
 lambda rows,owned,m:m['/run/suricata/suricata-command.socket'].update(mode=0o666),
 lambda rows,owned,m:m['/run/suricata/suricata-command.socket'].update(nlink=2),
])
def test_socket_alias_listener_owner_and_filesystem_deviations_are_rejected(harness,mutation):
 module,*_=harness
 rows,owned,metadata,link,pid=socket_fixture();mutation(rows,owned,metadata)
 with pytest.raises(RuntimeError):module.reviewed_socket_identity(rows,owned,metadata,link,pid)


@pytest.mark.parametrize('alias_target',['../run','/tmp/run','/run/suricata',''])
def test_var_run_alias_target_is_literal_reviewed_root_link_only(harness,alias_target):
 module,*_=harness
 rows,owned,metadata,_,pid=socket_fixture()
 with pytest.raises(RuntimeError):module.reviewed_socket_identity(rows,owned,metadata,alias_target,pid)
