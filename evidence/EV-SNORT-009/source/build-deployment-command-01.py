"""Build reviewed backup/deploy/status/rollback actions, without executing them."""
from pathlib import Path
import argparse
import base64
import copy
import gzip
import hashlib
import json
import re
import shlex

ROOT=Path(__file__).resolve().parents[2]
BASE=Path(__file__).resolve().parent


def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['backup','deploy','status','rollback']);p.add_argument('--output',required=True);p.add_argument('--backup-report',type=Path);a=p.parse_args()
    need=lambda v,m:v or (_ for _ in ()).throw(ValueError(m))
    need(re.fullmatch(r'snort-default-[a-z0-9-]{1,60}',a.output),'EXACT_NEW_OUTPUT_REQUIRED')
    source=(BASE/'guest-deployer-02.py').read_bytes();need(sha(source)=='fbb625699bd63753d6db42d29095eb8d0181d91dbdbf6b181d576b7a8e8159bd','FROZEN_DEPLOYER_SOURCE_REQUIRED')
    discovery=(ROOT/'runtime/snort-web-validation-2026-11-25/guest-discover-02.py').read_bytes();need(sha(discovery)=='b50ccc9c1a75171793b7f77dfce7564d98dbf978ad47a53feef0b9ae2e0883ad','DISCOVERY_SOURCE_REQUIRED')
    actual=json.loads((ROOT/'runtime/ops-validation-2026-11-24/root-20261124-01/snort-default-discover-01.json').read_bytes());need(actual['result']==actual['helper']['result']=='PASS','ACTUAL_FRESH_DISCOVERY_REQUIRED');d=actual['helper']
    need(not d['snort_runtime_processes'],'NO_RUNNING_SNORT_REQUIRED')
    props={x.split('=',1)[0]:x.split('=',1)[1] for x in d['snort_service_properties'].splitlines() if '=' in x}
    fs=copy.deepcopy(d['production_files'])
    for key in ('socket','pid_file'):
        for row in fs[key]['ancestor_metadata']:
            if row['path']=='/run':row['metadata'].pop('mtime_ns',None);row['metadata'].pop('ctime_ns',None)
    prior=dict(production=d['production'],web_guard=d['web_guard'],snort_manifest=d['snort_manifest'],prefix_inventory_sha256=sha(enc(d['snort_prefix_files'])),snort_service_properties=props,normalized_production_files_sha256=sha(enc(fs)))
    sources={}
    for key,path,target,pin in [('config','snort/config/snort.lua','/usr/local/etc/snort/snort.lua','fe462391de116b99f74bc7a9426e1cef4a2113d56e19228602bba1880a95cbd8'),('rules','snort/rules/9100-local.rules','/usr/local/etc/snort/rules/9100-local.rules','d2eaee5d106c75cf78a47385104bb8404a9e22ea500971b1ae50cc6df1eb2117')]:
        raw=(ROOT/path).read_bytes();need(sha(raw)==pin,'CANONICAL_SOURCE_DRIFT');sources[key]=dict(target=target,bytes=len(raw),sha256=pin,base64=base64.b64encode(raw).decode())
    row=d['default_lua_source'];need(row['bytes']==55688 and row['sha256']=='080c0ee5d9fdbe55ad0beec9cd406dc719aa87af193bbf768b229be6bd482eba','PINNED_DEFAULT_LUA_REQUIRED')
    sources['defaults']=dict(source=row['path'],target='/usr/local/etc/snort/snort_defaults.lua',bytes=row['bytes'],sha256=row['sha256'])
    bundle=dict(action=a.action,sources=sources,reviewed_discovery=prior,discovery_sha256=sha(discovery),discovery_gzip_base64=base64.b64encode(gzip.compress(discovery)).decode())
    if a.action!='backup':
        need(a.backup_report is not None,'ACTUAL_BACKUP_RECEIPT_REQUIRED');v=json.loads(a.backup_report.read_bytes());need(v['result']==v['helper']['result']=='PASS' and v['helper']['phase']=='backup','BACKUP_NOT_ACCEPTED');bundle['backup_report_sha256']=v['helper']['backup_report_sha256']
        local=BASE/'host-recovery-01'/'backup-receipt.json';need(local.is_file(),'HOST_BACKUP_DOWNLOAD_REQUIRED');saved=json.loads(local.read_bytes());need(saved['result']=='PASS' and saved['guest_backup_report_sha256']==bundle['backup_report_sha256'],'HOST_RECOVERY_RECEIPT_DIFFERS')
        for row in saved['files']:
            raw=(BASE/'host-recovery-01'/row['basename']).read_bytes();need(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'HOST_RECOVERY_BYTES_CHANGED')
    payload=gzip.compress(json.dumps(dict(source=base64.b64encode(source).decode(),bundle=bundle)).encode())
    wrapper="""import base64,gzip,hashlib,json
p=json.loads(gzip.decompress(base64.b64decode(PAYLOAD)));s=base64.b64decode(p['source']);assert hashlib.sha256(s).hexdigest()==SOURCE_PIN
h={'__name__':'reviewed_canonical_deployer','BUNDLE':p['bundle']}
try:
 exec(compile(s,'<reviewed-canonical-deployer>','exec'),h);d=h['main']()
 out={'kind':'snort-default-deployer-01','result':d['result'],'exit_code':0,'stdout':json.dumps(d)}
except BaseException as e:
 d={'result':'BLOCKED','role':'sensor','phase':p['bundle']['action'],'reason':str(e) if isinstance(e,RuntimeError) else type(e).__name__,'reconcile_actual_state_before_retry':True}
 out={'kind':'snort-default-deployer-01','result':'BLOCKED','exit_code':1,'stdout':json.dumps(d)}
print('SOC_REVIEW_TRANSPORT_BEGIN');print(base64.b64encode(gzip.compress(json.dumps(out).encode())).decode());print('SOC_REVIEW_TRANSPORT_END')
""".replace('PAYLOAD',repr(base64.b64encode(payload).decode())).replace('SOURCE_PIN',repr(sha(source)))
    raw=('/usr/bin/python3 -B -c '+shlex.quote(wrapper)).encode();need(len(raw)<=96*1024,'TRANSPORT_SIZE_REQUIRED')
    target=ROOT/'runtime/ops-validation-2026-11-24'/(a.output+'.txt');target.open('xb').write(raw)
    record=dict(action=a.action,source_sha256=sha(source),command_sha256=sha(raw),command_bytes=len(raw),sources={k:{z:y for z,y in v.items() if z!='base64'} for k,v in sources.items()},backup_report_sha256=bundle.get('backup_report_sha256'),remote_execution=False)
    (BASE/(a.output+'-build.json')).open('xb').write(enc(record));print(json.dumps(record))


if __name__=='__main__':main()
