"""Root builds one pinned controller action; no network or native execution."""
from pathlib import Path
import argparse
import base64
import copy
import gzip
import hashlib
import json
import re
import shlex

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def enc(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=['stage','launch','status','collect','cleanup'])
    p.add_argument('--run', required=True)
    p.add_argument('--spec', type=Path, required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--stage-report', type=Path)
    a = p.parse_args()
    assert re.fullmatch(r'[0-9]{2}', a.run)
    assert re.fullmatch(r'snort-default-[a-z0-9-]{1,60}', a.output)
    spec = json.loads(a.spec.read_bytes())
    dep=json.loads((ROOT/'runtime/ops-validation-2026-11-24/root-20261124-01/snort-default-deploy-01.json').read_bytes())
    assert dep['result']==dep['helper']['result']=='PASS' and dep['helper']['phase']=='deploy'
    assert spec['deployed_files']==dep['helper']['report']['deployed_files']

    parent = (BASE/'guest-default-parent-01.py').read_bytes()
    job = (BASE/'guest-default-job-01.py').read_bytes()
    discovery = (ROOT/'runtime/snort-web-validation-2026-11-25/guest-discover-02.py').read_bytes()
    assert sha(parent) == 'caaf8cd17e115cfd23973181f91441609bf0eca2593e4be69b6b98627aeb52c1'
    assert sha(job) == 'd82dda73a1b807e8c91110a51b10413a1810aad68b89dcb1bcbf48e793908a61'
    assert sha(discovery) == 'b50ccc9c1a75171793b7f77dfce7564d98dbf978ad47a53feef0b9ae2e0883ad'
    observed = json.loads((ROOT/'runtime/ops-validation-2026-11-24/root-20261124-01/snort-default-discover-01.json').read_bytes())
    assert observed['result'] == observed['helper']['result'] == 'PASS'
    h = observed['helper']
    run = '/var/lib/soc-lab-web-auth/20261125-snort-default-' + a.run
    unit = 'soc-snort-default-20261125-' + a.run + '.service'
    contents = {'job.py':job}
    inputs = {}
    for key, row in spec['inputs'].items():
        assert re.fullmatch(r'[a-z][a-z0-9_]{0,23}', key)
        assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', row['basename'])
        source = ROOT/row['source']
        assert source.resolve().is_relative_to(ROOT)
        raw = source.read_bytes()
        assert len(raw) == row['bytes'] <= 1024**2 and sha(raw) == row['sha256']
        assert row['basename'] not in contents
        contents[row['basename']] = raw
        inputs[key] = {k:row[k] for k in ('basename','bytes','sha256')}
    caseplan = dict(schema_version=1, run_id=run.rsplit('/',1)[1],
                    cases=spec['cases'], rules_inventory=spec['rules_inventory'],
                    detection_expectations=spec.get('detection_expectations', []))
    contents['case-plan.json'] = enc(caseplan)
    inputs['caseplan'] = dict(basename='case-plan.json', bytes=len(contents['case-plan.json']), sha256=sha(contents['case-plan.json']))
    files = {name:dict(bytes=len(body),sha256=sha(body),base64=base64.b64encode(body).decode()) for name,body in contents.items()}
    plan = dict(schema_version=1,run_id=run.rsplit('/',1)[1],run_dir=run,unit_name=unit,
                snort_prefix='/opt/soc-lab/snort-3.12.2.0',snort_manifest_sha256=h['snort_manifest']['sha256'],
                production=h['production'],inputs=inputs,profile=spec['profile'],cases=spec['cases'],
                rules_inventory=spec['rules_inventory'],deployed_files=spec['deployed_files'],
                scope='PINNED_GENERAL_SNORT_OFFLINE_CONFIGURATION_AND_EXPLICIT_FROZEN_CASES_ONLY')
    fs=copy.deepcopy(h['production_files'])
    for name in ('socket','pid_file'):
        for row in fs[name]['ancestor_metadata']:
            if row['path']=='/run':
                row['metadata'].pop('mtime_ns',None);row['metadata'].pop('ctime_ns',None)
    bundle=dict(action=a.action,files=files,plan_template=plan,
                reviewed_discovery=dict(production=h['production'],web_guard=h['web_guard'],normalized_production_files_sha256=sha(enc(fs))),
                discovery_sha256=sha(discovery),discovery_gzip_base64=base64.b64encode(gzip.compress(discovery)).decode())
    if a.action!='stage':
        assert a.stage_report is not None
        s=json.loads(a.stage_report.read_bytes());assert s['result']==s['helper']['result']=='PASS'
        stage=s['helper'];assert stage['phase']=='stage' and stage['run_dir']==run and stage['unit_name']==unit
        assert {v['name']:v['sha256'] for v in stage['files']}=={k:v['sha256'] for k,v in files.items()}
        bundle.update(plan_sha256=stage['plan_sha256'],run_identity=stage['run_identity'])
    payload=gzip.compress(json.dumps(dict(controller=base64.b64encode(parent).decode(),bundle=bundle)).encode())
    wrapper="""import base64,gzip,hashlib,json
p=json.loads(gzip.decompress(base64.b64decode(PAYLOAD)))
s=base64.b64decode(p['controller']);assert hashlib.sha256(s).hexdigest()==PARENT_SHA
h={'__name__':'reviewed_general_parent','BUNDLE':p['bundle']}
try:
 exec(compile(s,'<reviewed-general-parent>','exec'),h);d=h['main']()
 out={'kind':'snort-default-parent-01','result':d['result'],'exit_code':0,'stdout':json.dumps(d)}
except BaseException as e:
 d={'result':'BLOCKED','role':'sensor','action':p['bundle']['action'],'error_type':type(e).__name__,'reason':str(e) if isinstance(e,RuntimeError) else type(e).__name__}
 out={'kind':'snort-default-parent-01','result':'BLOCKED','exit_code':1,'stdout':json.dumps(d)}
print('SOC_REVIEW_TRANSPORT_BEGIN');print(base64.b64encode(gzip.compress(json.dumps(out).encode())).decode());print('SOC_REVIEW_TRANSPORT_END')
""".replace('PAYLOAD',repr(base64.b64encode(payload).decode())).replace('PARENT_SHA',repr(sha(parent)))
    command=('/usr/bin/python3 -B -c '+shlex.quote(wrapper)).encode()
    assert len(command)<=96*1024
    path=ROOT/'runtime/ops-validation-2026-11-24'/(a.output+'.txt')
    path.open('xb').write(command)
    record=dict(action=a.action,run=a.run,spec_source=str(a.spec),spec_sha256=sha(a.spec.read_bytes()),
                parent_sha256=sha(parent),job_sha256=sha(job),plan_template=plan,
                command_path=str(path),command_bytes=len(command),command_sha256=sha(command),remote_execution=False)
    (BASE/(a.output+'-build.json')).open('xb').write(enc(record))
    print(json.dumps({k:record[k] for k in ('action','run','command_bytes','command_sha256','job_sha256','parent_sha256')}))


if __name__=='__main__':
    main()
