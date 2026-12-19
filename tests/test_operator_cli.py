import json
import subprocess
import sys
import time
import os
import pytest
from pathlib import Path

ROOT=Path(__file__).parents[1]


@pytest.mark.skipif(sys.platform!='win32',reason='Windows PowerShell entry point')
def test_offline_file_import_through_powershell_from_another_directory(tmp_path):
    powershell=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    selected=tmp_path/'user documents'; selected.mkdir()
    file=selected/'actual repository.csv'
    import csv
    with file.open('w',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=['key','text']); writer.writeheader()
        writer.writerow({'key':'repository.overview','text':(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]})
    database=tmp_path/'separate database'/'memory.sqlite'
    command=[str(powershell),'-NoProfile','-ExecutionPolicy','Bypass','-File',str(ROOT/'run.ps1'),'--db',str(database),'inbox-import',str(file),'--import-id','powershell-import']
    result=subprocess.run(command,cwd=tmp_path,env={**os.environ,'MEMORY_LAB_PYTHON':sys.executable},capture_output=True,text=True,timeout=20)
    assert result.returncode==0,result.stderr+result.stdout
    packet=json.loads(result.stdout)
    assert packet['complete'] and packet['receipts'][0]['state']=='QUARANTINED' and database.exists()


def test_actual_cli_operator_workflow_and_keyed_capsule(tmp_path):
    db=tmp_path/'operator.sqlite'
    def run(*args,code=0):
        result=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--db',str(db),'--manifest',str(tmp_path/'missing-model.json'),*map(str,args)],cwd=ROOT,capture_output=True,text=True,timeout=15)
        assert result.returncode==code,result.stdout+result.stderr
        return json.loads(result.stdout) if result.stdout else result.stderr
    rule_file=tmp_path/'rules.json'
    rule_file.write_text(json.dumps([{'id':'incident','field':'key','operator':'prefix','value':'incident.','action':'quarantine'}]),encoding='utf-8')
    preview=run('rules-preview',rule_file)
    assert preview['checked']==0 and run('rules')['revision']==0
    assert run('rules-set',rule_file,'--expected-revision',0,'--expected-head',preview['head'])['revision']==1
    assert run('rules-inspect','Actual content.','--key','incident.context')['matches']
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    original=run('fact-state','incident.context')
    record=run('write','incident.context',text,'--channel','user','--session','cli','--request-id','first','--expected-etag',original['etag'])
    assert record['state']=='QUARANTINED' and 'rule:quarantine:incident' in record['reasons']
    assert run('write','incident.context',text,'--channel','user','--session','cli','--request-id','first','--expected-etag',original['etag'])['id']==record['id']
    assert 'Fact set changed' in run('write','incident.context','Stale replacement.','--channel','user','--expected-etag',original['etag'],code=1)
    key=tmp_path/'private.key'; wrong=tmp_path/'wrong.key'; artifact=tmp_path/'capsule.json'
    run('seal-keygen',key); run('seal-keygen',wrong)
    exported=run('capsule-export',record['id'],'--output',artifact,'--key-file',key)
    assert exported['authenticated']
    assert run('capsule-verify',artifact,'--key-file',key)['authenticated'] is True
    assert run('capsule-verify',artifact)['authenticated'] is None
    assert not run('capsule-verify',artifact,'--key-file',wrong,code=2)['ok']
    assert run('capsule-check',artifact)['membership_checked']
    before=artifact.read_bytes()
    run('capsule-export',record['id'],'--output',artifact,code=1)
    assert artifact.read_bytes()==before
    deadline=time.time()+300
    lifetime=run('lifetime-plan',record['id'],'--expires-at',deadline)
    applied=run('lifetime-apply',record['id'],'--expires-at',deadline,'--reason','Short-lived context','--expected-head',lifetime['head'])
    assert run('lifetime-resume',applied['batch'])['reused']
    assert run('lifetimes')[0]['complete']
    assert run('capsule-check',artifact)['ledger_extended']
    scan=run('memory-scan','--ids',record['id'])
    assert scan['checked']==1 and scan['flagged']==1
    assert run('scan-contain',record['id'],'--action','rollback','--reason','Contain actual finding','--expected-head',scan['head'])['complete']
    held=run('namespace-hold-set','--blocked','read','write','sink','--reason','Incident hold','--expected-revision',0)
    assert held['revision']==1
    assert 'on hold' in run('write','held','Held input.',code=1)
    assert not run('namespace-hold-set','--blocked','--reason','Release','--expected-revision',1)['blocked']
    assert run('metrics')['gpu_reviews']==0 and not (tmp_path/'cuda.log').exists()
