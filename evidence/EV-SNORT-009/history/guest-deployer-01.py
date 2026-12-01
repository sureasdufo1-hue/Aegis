"""Root create-only canonical Snort deployment with byte backups and owned rollback.

No binary replacement, native execution, service, VM or network control. A new
recovery directory records prior absence and every file's inode before publish.
"""
import base64
import copy
import datetime
import gzip
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import uuid

REC=Path('/var/lib/soc-lab-web-auth/20261125-snort-default-recovery-01')
CANON=Path('/usr/local/etc/snort')
TARGETS={'config':CANON/'snort.lua','defaults':CANON/'snort_defaults.lua','rules':CANON/'rules/9100-local.rules'}
DIRS=[CANON,CANON/'rules']
META=('device','inode','bytes','mtime_ns','ctime_ns','uid','gid','mode','nlink')


def need(value,code):
    if not value:raise RuntimeError(code)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def meta(s):return dict(device=s.st_dev,inode=s.st_ino,bytes=s.st_size,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns,uid=s.st_uid,gid=s.st_gid,mode=stat.S_IMODE(s.st_mode),nlink=s.st_nlink)


def safe_dirs(path):
    for p in [*reversed(path.parents),path]:
        s=p.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and s.st_gid==0 and not s.st_mode&0o022,'ROOT_PROTECTED_DIRECTORY_REQUIRED')


def read(path,cap=262144,private=False):
    safe_dirs(path.parent);s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1 and s.st_size<=cap,'ROOT_REGULAR_FILE_REQUIRED')
    need(stat.S_IMODE(s.st_mode)==(0o600 if private else 0o644),'EXACT_FILE_MODE_REQUIRED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(cap+1);z=os.fstat(f.fileno())
    need(meta(s)==meta(a)==meta(z)==meta(path.lstat()) and len(raw)==s.st_size,'STABLE_FILE_IDENTITY_REQUIRED')
    return raw,dict(path=str(path),bytes=len(raw),sha256=sha(raw),metadata=meta(s))


def private_write(name,raw):
    need('/' not in name and name not in ('','.','..') and len(raw)<=2*1024**2,'BOUNDED_PRIVATE_FILENAME_REQUIRED')
    safe_dirs(REC);fd=os.open(REC/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need(read(REC/name,2*1024**2,True)[0]==raw,'PRIVATE_READBACK_DIFFERS')


def publish(name,value):
    body=enc(value);tmp='tmp-'+uuid.uuid4().hex
    private_write(tmp,body);os.link(REC/tmp,REC/name,follow_symlinks=False);os.unlink(REC/tmp)
    need(read(REC/name,2*1024**2,True)[0]==body,'ATOMIC_REPORT_DIFFERS')
    return sha(body)


def normalize_fs(value):
    item=copy.deepcopy(value)
    for key in ('socket','pid_file'):
        for row in item[key]['ancestor_metadata']:
            if row['path']=='/run':row['metadata'].pop('mtime_ns',None);row['metadata'].pop('ctime_ns',None)
    return item


def probe(admit=True):
    raw=gzip.decompress(base64.b64decode(BUNDLE['discovery_gzip_base64']));need(sha(raw)==BUNDLE['discovery_sha256'],'DISCOVERY_PIN_REQUIRED')
    h={'__name__':'read_only_before_deploy'};exec(compile(raw,'<reviewed-readonly-discovery>','exec'),h);d=h['main']()
    need(d['result']=='PASS','PRIMARY_OBSERVATION_REQUIRED');prior=BUNDLE['reviewed_discovery']
    need(d['production']==prior['production'] and d['web_guard']==prior['web_guard'],'REVIEWED_PRIMARY_OR_WEB_DRIFT')
    need(sha(enc(normalize_fs(d['production_files'])))==prior['normalized_production_files_sha256'],'FULL_CACHE_SOCKET_PID_DRIFT')
    need(d['web_guard']['current']=='online' and d['web_guard']['phase']=='finalized' and not d['web_guard']['armed'],'ONLINE_UNARMED_REQUIRED')
    need(next(x for x in d['interfaces'] if x['ifname']=='ens38')['addr_info']==[],'PASSIVE_NO_L3_REQUIRED')
    snort_pids=[]
    for q in Path('/proc').iterdir():
        if q.name.isdecimal():
            try:
                if (q/'comm').read_text().strip()=='snort':snort_pids.append(int(q.name))
            except FileNotFoundError:pass
    need(not snort_pids,'OFFLINE_SNORT_PROCESS_ACTIVE')
    d['snort_processes_observed']=snort_pids
    if admit:
        for x in d['resources']:
            need(x['memory_kib']['MemAvailable']*1024>=2147483648 and x['memory_kib']['SwapTotal']==0 and x['guest_disk_free_bytes']>=1073741824,'RESOURCE_ADMISSION_REQUIRED')
            m=re.search(r'^full avg10=([0-9.]+)',x['pressure_memory'],re.M);need(m and float(m[1])<=1,'MEMORY_PRESSURE_ADMISSION_REQUIRED')
    return d


def compare(a,z):
    need(a['production']==z['production'] and a['web_guard']==z['web_guard'],'PRIMARY_OR_WEB_CHANGED')
    need(a['snort_manifest']==z['snort_manifest'] and a['snort_prefix_files']==z['snort_prefix_files'],'PINNED_BINARY_INSTALL_CHANGED')
    need(normalize_fs(a['production_files'])==normalize_fs(z['production_files']),'FULL_PRODUCTION_FILES_CHANGED')


def absent():
    safe_dirs(Path('/usr/local/etc'))
    for p in [*DIRS,*TARGETS.values()]:need(not os.path.lexists(p),'CREATE_ONLY_TARGET_MUST_BE_ABSENT')
    return [dict(path=str(p),exists=False) for p in [*DIRS,*TARGETS.values()]]


def sources():
    result={}
    for key,row in BUNDLE['sources'].items():
        need(key in TARGETS and row['target']==str(TARGETS[key]),'EXACT_SOURCE_TARGET_REQUIRED')
        if key=='defaults':
            need(row['source']=='/opt/soc-lab/snort-3.12.2.0/etc/snort/snort_defaults.lua','PINNED_DEFAULT_SOURCE_REQUIRED')
            raw,_=read(Path(row['source']))
        else:raw=base64.b64decode(row['base64'],validate=True)
        need(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'SOURCE_BYTES_PIN_DIFFERS');result[key]=raw
    need(set(result)==set(TARGETS),'EXACT_THREE_SOURCES_REQUIRED');return result


def recovery():
    safe_dirs(REC);need(stat.S_IMODE(REC.lstat().st_mode)==0o700,'PRIVATE_RECOVERY_REQUIRED')
    raw,_=read(REC/'backup-report.json',2*1024**2,True)
    need(sha(raw)==BUNDLE['backup_report_sha256'],'ACTUAL_BACKUP_REPORT_PIN_REQUIRED')
    saved=json.loads(raw);need(saved['result']=='PASS','BACKUP_NOT_ACCEPTED')
    m=meta(REC.lstat());need(all(m[k]==saved['recovery_identity'][k] for k in ('device','inode','uid','gid','mode')),'RECOVERY_DIRECTORY_IDENTITY_CHANGED')
    for key,body in sources().items():
        need(read(REC/('backup-'+key),private=True)[0]==body==read(REC/('restore-check-'+key),private=True)[0],'RECOVERY_ROUNDTRIP_CHANGED')
    return saved


def backup():
    need(not os.path.lexists(REC),'NEW_RECOVERY_ONLY');safe_dirs(REC.parent)
    before=probe();prior=absent();data=sources();os.mkdir(REC,0o700);rows=[]
    for key,raw in data.items():
        private_write('backup-'+key,raw);restored=read(REC/('backup-'+key),private=True)[0]
        private_write('restore-check-'+key,restored);_,a=read(REC/('backup-'+key),private=True);_,z=read(REC/('restore-check-'+key),private=True)
        need(a['metadata']['inode']!=z['metadata']['inode'] and a['sha256']==z['sha256'],'INDEPENDENT_RECOVERY_COPY_REQUIRED')
        rows.append(dict(key=key,target=str(TARGETS[key]),backup=a,restore_check=z,base64=base64.b64encode(raw).decode()))
    after=probe();compare(before,after);need(absent()==prior,'CANONICAL_ABSENCE_CHANGED')
    report=dict(result='PASS',role='sensor',phase='backup',at_utc=now(),recovery_dir=str(REC),recovery_identity=meta(REC.lstat()),before=before,after=after,canonical_before=prior,files=rows,canonical_writes=0,production_service_actions=0,physical_DR_independence='NOT_CLAIMED')
    digest=publish('backup-report.json',report);return dict(result='PASS',role='sensor',phase='backup',report=report,backup_report_sha256=digest)


def deploy():
    saved=recovery();before=probe();compare(saved['after'],before);prior=absent();data=sources()
    publish('deploy-claim.json',dict(at_utc=now(),backup_report_sha256=BUNDLE['backup_report_sha256'],targets={k:str(v) for k,v in TARGETS.items()}))
    created_dirs=[];installed=[]
    for i,p in enumerate(DIRS):
        safe_dirs(p.parent);os.mkdir(p,0o755);os.chmod(p,0o755);safe_dirs(p)
        row=dict(path=str(p),metadata=meta(p.lstat()));publish('created-dir-'+str(i)+'.json',row);created_dirs.append(row)
    for key,raw in data.items():
        p=TARGETS[key];safe_dirs(p.parent);tmp=p.parent/('.soc-snort-'+uuid.uuid4().hex)
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fchown(f.fileno(),0,0);os.fchmod(f.fileno(),0o644);os.fsync(f.fileno())
        _,intent=read(tmp);publish('file-intent-'+key+'.json',dict(target=str(p),temporary=str(tmp),**{k:v for k,v in intent.items() if k!='path'}))
        os.link(tmp,p,follow_symlinks=False);os.unlink(tmp);body,row=read(p);need(body==raw,'DEPLOYED_BYTES_DIFFERS');installed.append(row)
        publish('file-installed-'+key+'.json',row)
    after=probe();compare(before,after)
    report=dict(result='PASS',role='sensor',phase='deploy',at_utc=now(),backup_report_sha256=BUNDLE['backup_report_sha256'],before=before,after=after,canonical_before=prior,deployed_files=installed,created_directories=created_dirs,production_service_actions=0,binary_or_VM_network_changes=0)
    digest=publish('deployment-report.json',report);return dict(result='PASS',role='sensor',phase='deploy',report=report,deployment_report_sha256=digest)


def status():
    recovery();before=probe(False);rows=[]
    for key,p in TARGETS.items():
        if os.path.lexists(p):_,row=read(p);rows.append(row)
        else:rows.append(dict(path=str(p),exists=False))
    return dict(result='PASS',role='sensor',phase='status',at_utc=now(),canonical=rows,primary=before['production'],control_actions=0)


def rollback():
    saved=recovery();before=probe(False);compare(saved['after'],before);actions=[]
    for key,p in reversed(list(TARGETS.items())):
        intent_path=REC/('file-intent-'+key+'.json')
        if not intent_path.exists():need(not os.path.lexists(p),'UNOWNED_TARGET_REFUSED');continue
        intent=json.loads(read(intent_path,private=True)[0])
        if os.path.lexists(p):
            _,actual=read(p);need(actual['metadata']['device']==intent['metadata']['device'] and actual['metadata']['inode']==intent['metadata']['inode'] and actual['sha256']==intent['sha256'],'ROLLBACK_TARGET_OWNERSHIP_CHANGED')
            os.unlink(p);actions.append(dict(action='UNLINK_EXACT_OWN_CREATED_FILE',path=str(p)))
        t=Path(intent['temporary']);need(t.parent==p.parent and t.name.startswith('.soc-snort-'),'OWN_TEMP_NAME_REQUIRED')
        if os.path.lexists(t):
            _,row=read(t);need(row['metadata']['inode']==intent['metadata']['inode'] and row['sha256']==intent['sha256'],'TEMP_OWNERSHIP_CHANGED');os.unlink(t)
    for i,p in reversed(list(enumerate(DIRS))):
        state=REC/('created-dir-'+str(i)+'.json')
        if not state.exists():continue
        row=json.loads(read(state,private=True)[0]);m=meta(p.lstat());need(m['device']==row['metadata']['device'] and m['inode']==row['metadata']['inode'] and not any(p.iterdir()),'OWN_EMPTY_DIRECTORY_REQUIRED');os.rmdir(p)
    need(absent()==saved['canonical_before'],'PRIOR_ABSENCE_NOT_RESTORED');after=probe(False);compare(before,after)
    report=dict(result='PASS',role='sensor',phase='rollback',at_utc=now(),actions=actions,canonical_before_restored=True,production_service_actions=0);publish('rollback-report.json',report);return report


def main():
    need(os.geteuid()==0 and BUNDLE['action'] in ('backup','deploy','status','rollback'),'EXACT_ROOT_ACTION_REQUIRED')
    return {'backup':backup,'deploy':deploy,'status':status,'rollback':rollback}[BUNDLE['action']]()
