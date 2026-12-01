"""Root-reviewed new-run stage/launch/collect/terminal-only cleanup controller.

BUNDLE is embedded by the source-pinned host builder. No production actions or
automatic retry. Only the exact NEW private run and exact owned unit are writable.
"""
import base64
import copy
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid

RUN=Path(BUNDLE['plan_template']['run_dir'])
UNIT=BUNDLE['plan_template']['unit_name']
assert re.fullmatch(r'/var/lib/soc-lab-web-auth/20261125-snort-default-[0-9]{2}',str(RUN))
assert UNIT == 'soc-snort-default-20261125-' + RUN.name[-2:] + '.service'
CORE_PROPS={
 'Type':'exec','RemainAfterExit':'yes','MemoryAccounting':'yes',
 'MemoryMax':'1073741824','MemoryHigh':'939524096','MemorySwapMax':'0','TasksMax':'64',
 'CPUAccounting':'yes','CPUQuota':'100%','RuntimeMaxSec':'180s','TimeoutStopSec':'10s',
 'LimitCPU':'120','LimitCORE':'0','LimitFSIZE':'8388608','KillMode':'control-group',
 'OOMPolicy':'stop','NoNewPrivileges':'yes','UMask':'0077','User':'root','Group':'root',
 'ProtectSystem':'strict','ReadWritePaths':str(RUN),'ReadOnlyPaths':'/run/suricata /run/suricata.pid','PrivateNetwork':'yes',
 'CapabilityBoundingSet':'','RestrictNamespaces':'yes','ProtectControlGroups':'yes',
 'ProtectKernelTunables':'yes','ProtectKernelModules':'yes',
 'SystemCallFilter':'~@network-io @mount @raw-io @reboot @swap @module',
 'StandardOutput':'append:'+str(RUN/'job.stdout'),
 'StandardError':'append:'+str(RUN/'job.stderr')}
SHOW=['LoadState','ActiveState','SubState','MainPID','InvocationID','ExecMainStatus','Result',
      'Type','RemainAfterExit','MemoryAccounting','MemoryMax','MemoryHigh','MemorySwapMax','TasksMax',
      'CPUAccounting','CPUQuotaPerSecUSec','RuntimeMaxUSec','TimeoutStopUSec','LimitCPU','LimitCORE',
      'LimitFSIZE','KillMode','OOMPolicy','NoNewPrivileges','UMask','User','Group','ProtectSystem',
      'ReadWritePaths','PrivateNetwork','CapabilityBoundingSet','RestrictNamespaces','SystemCallFilter',
      'ReadOnlyPaths','ControlGroup','ExecMainStartTimestampMonotonic','ProtectControlGroups','ProtectKernelTunables','ProtectKernelModules']
CHECK={'Type':'exec','RemainAfterExit':'yes','MemoryAccounting':'yes','MemoryMax':'1073741824',
       'MemoryHigh':'939524096','MemorySwapMax':'0','TasksMax':'64','CPUAccounting':'yes',
       'CPUQuotaPerSecUSec':'1s','RuntimeMaxUSec':'3min','TimeoutStopUSec':'10s','LimitCPU':'120',
       'LimitCORE':'0','LimitFSIZE':'8388608','KillMode':'control-group','OOMPolicy':'stop',
       'NoNewPrivileges':'yes','UMask':'0077','User':'root','Group':'root','ProtectSystem':'strict',
       'ReadWritePaths':str(RUN),'ReadOnlyPaths':'/run/suricata /run/suricata.pid','PrivateNetwork':'yes','CapabilityBoundingSet':'',
       'ProtectControlGroups':'yes','ProtectKernelTunables':'yes','ProtectKernelModules':'yes'}
_RUN_IDENTITY=None

def need(v,c):
    if not v: raise RuntimeError(c)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encode(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def safe_parent():
    for q in [*reversed(RUN.parent.parents),RUN.parent]:
        s=q.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'ROOT_PARENT_REQUIRED')
def check_run():
    safe_parent();s=RUN.lstat()
    need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,'OWNED_PRIVATE_RUN_REQUIRED')
    expected=_RUN_IDENTITY if _RUN_IDENTITY is not None else tuple(BUNDLE['run_identity'])
    need((s.st_dev,s.st_ino)==expected,'OWNED_RUN_IDENTITY_CHANGED')
def private(name,cap=4*1024**2):
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',name),'PRIVATE_BASENAME_REQUIRED')
    check_run();p=RUN/name
    s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=cap,'PRIVATE_FILE_REQUIRED')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(cap+1);b=os.fstat(f.fileno())
    sig=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mode,x.st_uid,x.st_gid,x.st_nlink,x.st_mtime_ns,x.st_ctime_ns)
    need(sig(s)==sig(a)==sig(b)==sig(p.lstat()) and len(raw)==s.st_size,'PRIVATE_FILE_CHANGED')
    return raw
def write_new(name,body):
    need(type(body)is bytes and len(body)<=4*1024**2 and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',name),'BOUNDED_NEW_FILE_REQUIRED')
    check_run();fd=os.open(RUN/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(body);f.flush();os.fsync(f.fileno())
    need(private(name)==body,'STAGE_READBACK_DIFFERS')
def publish(name,value):
    body=encode(value);temp='tmp-'+uuid.uuid4().hex
    write_new(temp,body);os.link(RUN/temp,RUN/name,follow_symlinks=False);os.unlink(RUN/temp)
    need(private(name)==body,'ATOMIC_PUBLICATION_DIFFERS')
    return sha(body)
def command(argv,seconds=15,allow_nonzero=False):
    r=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=seconds,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    need(len(r.stdout)+len(r.stderr)<1024**2,'COMMAND_OUTPUT_BOUND')
    need(allow_nonzero or r.returncode==0,'CONTROL_COMMAND_NONZERO')
    return {'argv':argv,'exit_code':r.returncode,'stdout':r.stdout.decode(),'stderr':r.stderr.decode()}
def unit():
    row=command(['systemctl','show',UNIT,'--no-pager','--property='+','.join(SHOW)],allow_nonzero=True)
    props={line.split('=',1)[0]:line.split('=',1)[1] for line in row['stdout'].splitlines() if '=' in line}
    need('LoadState'in props,'UNIT_OBSERVATION_REQUIRED')
    return props
def normalize_fs(value):
    v=copy.deepcopy(value)
    for key in ['socket','pid_file']:
        for row in v[key]['ancestor_metadata']:
            if row['path']=='/run':
                row['metadata'].pop('mtime_ns',None);row['metadata'].pop('ctime_ns',None)
    return v
def deployed_files():
    expected=BUNDLE['plan_template']['deployed_files'];rows=[]
    need({r['path'] for r in expected}=={'/usr/local/etc/snort/snort.lua','/usr/local/etc/snort/snort_defaults.lua','/usr/local/etc/snort/rules/9100-local.rules'},'EXACT_CANONICAL_FILES_REQUIRED')
    def m(s):return dict(device=s.st_dev,inode=s.st_ino,bytes=s.st_size,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns,uid=s.st_uid,gid=s.st_gid,mode=stat.S_IMODE(s.st_mode),nlink=s.st_nlink)
    for row in expected:
        p=Path(row['path'])
        for q in [*reversed(p.parent.parents),p.parent]:
            z=q.lstat();need(stat.S_ISDIR(z.st_mode) and not stat.S_ISLNK(z.st_mode) and z.st_uid==z.st_gid==0 and not z.st_mode&0o022,'CANONICAL_ROOT_ANCESTOR_REQUIRED')
        z=p.lstat();need(stat.S_ISREG(z.st_mode) and z.st_uid==z.st_gid==0 and stat.S_IMODE(z.st_mode)==0o644 and z.st_nlink==1 and z.st_size<=1024**2,'CANONICAL_FILE_MODE_REQUIRED')
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno());raw=f.read(1024**2+1);c=os.fstat(f.fileno())
        need(m(z)==m(a)==m(c)==m(p.lstat()),'CANONICAL_READ_CHANGED')
        actual=dict(path=str(p),bytes=len(raw),sha256=sha(raw),metadata=m(c));need(actual==row,'DEPLOYED_CANONICAL_DESCRIPTOR_CHANGED');rows.append(actual)
    return rows


def probe():
    raw=gzip.decompress(base64.b64decode(BUNDLE['discovery_gzip_base64']))
    need(sha(raw)==BUNDLE['discovery_sha256'],'DISCOVERY_SOURCE_CHANGED')
    h={'__name__':'pinned_new_sensor_readonly'}
    exec(compile(raw,'<pinned-sensor-observer>','exec'),h)
    observed=h['main']()
    need(observed['result']=='PASS','FRESH_OBSERVATION_REQUIRED')
    p=observed['production'];p['host_mount_namespace']=os.readlink('/proc/1/ns/mnt')
    p['uids']=[int(x) for x in re.search(r'^Uid:\s+(.+)$',Path('/proc/'+str(p['pid'])+'/status').read_text(),re.M)[1].split()]
    need(p['uids'][1]==110,'APPROVED_PRIMARY_UID_REQUIRED')
    observed['snort_default_files']=deployed_files()
    return observed
def compare(a,b):
    need(a['snort_default_files']==b['snort_default_files'],'CANONICAL_FILES_CHANGED_BETWEEN_PHASES')
    need(a['production']==b['production'],'PRIMARY_SOURCE_OR_IDENTITY_CHANGED')
    need(a['snort_manifest']==b['snort_manifest'] and a['snort_prefix_files']==b['snort_prefix_files'],'SNORT_PREFIX_CHANGED')
    need(a['web_guard']==b['web_guard'],'WEB_FULL_GUARD_CHANGED')
    need(normalize_fs(a['production_files'])==normalize_fs(b['production_files']),'CACHE_SOCKET_PID_GUARD_CHANGED')
def admitted(a):
    need(a['web_guard']['current']=='online' and a['web_guard']['phase']=='finalized' and a['web_guard']['armed'] is False,'ONLINE_FINALIZED_REQUIRED')
    for row in a['resources']:
        need(row['memory_kib']['MemAvailable']*1024>=2147483648 and row['memory_kib']['SwapTotal']==0 and row['guest_disk_free_bytes']>=1073741824+8*1024**2,'RESOURCE_ADMISSION')
        m=re.search(r'^full avg10=([0-9.]+)',row['pressure_memory'],re.M)
        need(m and float(m[1])<=1,'PRESSURE_ADMISSION')
    monitor=[row for row in a['interfaces'] if row['ifname']=='ens38']
    need(len(monitor)==1 and monitor[0]['addr_info']==[],'PASSIVE_MONITOR_NO_L3_REQUIRED')
def files_from_bundle():
    return {key:base64.b64decode(row['base64'],validate=True) for key,row in BUNDLE['files'].items()}
def check_plan():
    raw=private('plan.json');need(sha(raw)==BUNDLE['plan_sha256'],'EXACT_PARENT_PLAN_REQUIRED')
    plan=json.loads(raw);need(plan['run_dir']==str(RUN) and plan['unit_name']==UNIT,'EXACT_PARENT_RUN_REQUIRED')
    for key,row in BUNDLE['files'].items():
        data=private(key);need(len(data)==row['bytes'] and sha(data)==row['sha256'],'STAGED_SOURCE_CHANGED')
    return plan
def stage():
    global _RUN_IDENTITY
    need(not os.path.lexists(RUN),'NEW_RUN_REQUIRED_NO_PARTIAL_ADOPTION')
    need(unit()['LoadState']=='not-found','NEW_UNIT_REQUIRED')
    a=probe();admitted(a)
    # Compare the reviewed discovery's stable fields before any creation.
    prior=BUNDLE['reviewed_discovery']
    p0=copy.deepcopy(a['production']);p0.pop('host_mount_namespace');p0.pop('uids')
    need(p0==prior['production'] and a['web_guard']==prior['web_guard'],'REVIEWED_SOURCE_PROFILE_DRIFT')
    need(sha(encode(normalize_fs(a['production_files'])))==prior['normalized_production_files_sha256'],'REVIEWED_FULL_GUARD_DRIFT')
    safe_parent();os.mkdir(RUN,0o700)
    s=RUN.lstat();_RUN_IDENTITY=(s.st_dev,s.st_ino);check_run()
    for name,raw in files_from_bundle().items():write_new(name,raw)
    plan=copy.deepcopy(BUNDLE['plan_template']);plan['production']=a['production']
    write_new('plan.json',encode(plan));plan_sha=sha(private('plan.json'))
    # Small current YAML recovery copy only; no 45MB rules/VM duplication.
    backup=Path('/etc/suricata/suricata.yaml').read_bytes()
    need(sha(backup)==a['production']['source_files'][0]['sha256'],'RECOVERY_COPY_SOURCE_CHANGED')
    write_new('rollback-current-suricata.yaml',backup)
    b=probe();compare(a,b)
    report={'result':'PASS','role':'sensor','phase':'stage','run_dir':str(RUN),'unit_name':UNIT,
            'before':a,'after':b,'plan_sha256':plan_sha,'plan':plan,'run_identity':list(_RUN_IDENTITY),
            'files':[{'name':k,'bytes':v['bytes'],'sha256':v['sha256']} for k,v in BUNDLE['files'].items()],
            'recovery_yaml_sha256':sha(backup),'new_native_commands':0,'production_actions':0}
    publish('parent-stage.json',report)
    return report
def launch():
    plan=check_plan();need(unit()['LoadState']=='not-found','NEW_UNIT_REQUIRED')
    stage=json.loads(private('parent-stage.json'));a=probe();compare(stage['after'],a);admitted(a)
    argv=['systemd-run','--quiet','--no-block','--unit='+UNIT]
    for key,value in CORE_PROPS.items():argv+=['--property='+key+'='+value]
    argv+=['/usr/bin/python3','-B',str(RUN/'job.py'),'--run-dir',str(RUN),'--plan-sha256',BUNDLE['plan_sha256'],
           '--self-sha256',BUNDLE['files']['job.py']['sha256']]
    # Claim before submitting exactly once. Unknown outcomes are reconciled, never relaunched.
    publish('parent-launch-claim.json',{'plan_sha256':BUNDLE['plan_sha256'],'argv':argv,'at_utc':now()})
    started=command(argv);end=time.monotonic()+45
    ready=None
    while time.monotonic()<end:
        if os.path.lexists(RUN/'ready.json'):
            raw=private('ready.json');ready=json.loads(raw);ready_sha=sha(raw);break
        if os.path.lexists(RUN/'result.json'):break
        time.sleep(.2)
    props=unit()
    need(re.fullmatch('[a-f0-9]{32}',props.get('InvocationID','')),'LAUNCHED_INVOCATION_REQUIRED')
    publish('parent-launched-unit.json',{'plan_sha256':BUNDLE['plan_sha256'],'unit':props,'submit':started})
    if ready is None:
        return {'result':'BLOCKED','role':'sensor','phase':'launch','reason':'READY_NOT_RECEIVED',
                'unit':props,'submit':started,'job_result':json.loads(private('result.json')) if (RUN/'result.json').exists() else None}
    need(ready['result']=='PASS' and ready['plan_sha256']==BUNDLE['plan_sha256'] and ready['self_sha256']==BUNDLE['files']['job.py']['sha256'],'EXACT_READY_REQUIRED')
    handle=ready['own_handle']
    need(props['MainPID']==str(handle['pid']) and props['InvocationID']==handle['invocation_id'] and props['ActiveState']=='active','OWNED_READY_UNIT_REQUIRED')
    need(all(props.get(k)==v for k,v in CHECK.items()),'APPLIED_UNIT_PROPERTY_DIFFERS')
    filter_text=props.get('SystemCallFilter','');need(filter_text.startswith('~') and set(filter_text[1:].split()) == set(['accept', 'accept4', 'bind', 'chroot', 'connect', 'delete_module', 'finit_module', 'fsconfig', 'fsmount', 'fsopen', 'fspick', 'getpeername', 'getsockname', 'getsockopt', 'init_module', 'ioperm', 'iopl', 'kexec_file_load', 'kexec_load', 'listen', 'mount', 'mount_setattr', 'move_mount', 'open_tree', 'pciconfig_iobase', 'pciconfig_read', 'pciconfig_write', 'pivot_root', 'reboot', 'recv', 'recvfrom', 'recvmmsg', 'recvmmsg_time64', 'recvmsg', 's390_pci_mmio_read', 's390_pci_mmio_write', 'send', 'sendmmsg', 'sendmsg', 'sendto', 'setsockopt', 'shutdown', 'socket', 'socketcall', 'socketpair', 'swapoff', 'swapon', 'umount', 'umount2']),'EXACT_EXPANDED_NETWORK_MOUNT_SYSCALL_DENY_REQUIRED')
    b=probe();compare(a,b);admitted(b)
    props_sha=publish('unit-properties.json',props)
    go={'kind':'SNORT_DEFAULT_GO','run_id':RUN.name,'unit_name':UNIT,'plan_sha256':BUNDLE['plan_sha256'],
        'self_sha256':BUNDLE['files']['job.py']['sha256'],'ready_sha256':ready_sha,
        'pid':handle['pid'],'start_ticks':handle['start_ticks'],'invocation_id':handle['invocation_id'],
        'nonce':uuid.uuid4().hex,'unit_properties_sha256':props_sha}
    go_sha=publish('go.json',go)
    report={'result':'PASS','role':'sensor','phase':'launch-go','submit':started,'ready':ready,
            'unit':props,'before':a,'before_GO':b,'go_sha256':go_sha,'native_completion':'NOT VERIFIED'}
    publish('parent-launch.json',report);return report
def cgroup_empty(props):
    name=props.get('ControlGroup','')
    if not name:return True
    need(name.startswith('/') and '..' not in Path(name).parts and name.endswith('/'+UNIT),'OWNED_CGROUP_PATH_REQUIRED')
    target=Path('/sys/fs/cgroup'+name)/'cgroup.procs'
    if not target.exists():return True
    return target.read_text().strip()==''
def collect():
    plan=check_plan();props=unit()
    need(props.get('MainPID')=='0' and props.get('SubState') in ['exited','failed','dead'] and cgroup_empty(props),'TERMINAL_JOB_REQUIRED')
    result_raw=private('result.json');result=json.loads(result_raw)
    launch=json.loads(private('parent-launched-unit.json'))
    need(launch['plan_sha256']==BUNDLE['plan_sha256'] and props['InvocationID']==launch['unit']['InvocationID'],'TERMINAL_INVOCATION_CHANGED')
    stage=json.loads(private('parent-stage.json'));after=probe();compare(stage['after'],after)
    artifacts=[]
    count=0
    for p in sorted(RUN.rglob('*')):
        count+=1;need(count<=160 and len(p.relative_to(RUN).parts)<=4,'COLLECTION_TREE_BOUND')
        need(not p.is_symlink(),'ARTIFACT_SYMLINK_REFUSED')
        if p.is_file() and (p.name.startswith('native-') or p.name in ['result.json','ready.json','go.json','unit-properties.json','filesystem-failure.json','filesystem-failure.mountinfo','job.stdout','job.stderr'] or p.relative_to(RUN).parts[0]=='logs'):
            s=p.lstat();need(s.st_uid==0 and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=8*1024**2,'BOUNDED_ARTIFACT_REQUIRED')
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                a=os.fstat(f.fileno());raw=f.read(8*1024**2+1);b=os.fstat(f.fileno())
            sig=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_mtime_ns,x.st_ctime_ns)
            need(sig(s)==sig(a)==sig(b)==sig(p.lstat()) and len(raw)==s.st_size,'ARTIFACT_READ_CHANGED')
            artifacts.append({'path':str(p.relative_to(RUN)),'bytes':len(raw),'sha256':sha(raw),'base64':base64.b64encode(raw).decode()})
    need(sum(r['bytes'] for r in artifacts)<=2*1024**2,'EXACT_COLLECTION_BOUND')
    report={'result':'PASS','role':'sensor','phase':'collect','unit':props,'job_result':result,
            'job_execution_result':result['result'],'before':stage['after'],'after':after,'artifacts':artifacts,
            'parent_full_guard':'PASS','global_gates':'BLOCKED'}
    publish('parent-collection.json',report);return report
def cleanup():
    check_plan();collection=json.loads(private('parent-collection.json'));props=unit()
    need(props.get('MainPID')=='0' and props.get('SubState') in ['exited','failed','dead'] and cgroup_empty(props) and props.get('InvocationID')==collection['unit']['InvocationID'],'EXACT_TERMINAL_OWNED_UNIT_REQUIRED')
    before=probe();compare(collection['after'],before)
    actions=[command(['systemctl','stop',UNIT]),command(['systemctl','reset-failed',UNIT],allow_nonzero=True)]
    terminal=unit();need(terminal['LoadState']=='not-found' and terminal.get('MainPID')=='0','OWNED_UNIT_NOT_REMOVED')
    after=probe();compare(before,after)
    report={'result':'PASS','role':'sensor','phase':'cleanup','before_unit':props,'actions':actions,'unit':terminal,
            'before':before,'after':after,'production_actions':0,'source_files_deleted':0,'global_gates':'BLOCKED'}
    publish('parent-cleanup.json',report);return report
def status():
    check_plan();props=unit()
    return {'result':'PASS','role':'sensor','phase':'status','unit':props,
            'ready':json.loads(private('ready.json')) if (RUN/'ready.json').exists() else None,
            'job_result':json.loads(private('result.json')) if (RUN/'result.json').exists() else None,
            'native_completion':'OBSERVE_RESULT_ONLY','control_actions':0}

def main():
    need(os.geteuid()==0 and BUNDLE['action'] in ['stage','launch','collect','cleanup','status'],'EXACT_PARENT_ACTION_REQUIRED')
    return {'stage':stage,'launch':launch,'collect':collect,'cleanup':cleanup,'status':status}[BUNDLE['action']]()
