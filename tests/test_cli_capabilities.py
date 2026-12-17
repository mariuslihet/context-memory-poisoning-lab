"""Launch the actual CLI with a nonexistent model: CPU commands must not load it."""
import json
import subprocess
import sys
import os
from pathlib import Path
import pytest

ROOT=Path(__file__).parents[1]


def test_actual_cli_cpu_workflow_and_exit_codes(tmp_path):
    database=tmp_path/'cli.sqlite'
    def run(*args,code=0):
        result=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--db',str(database),'--manifest',str(tmp_path/'missing-model.json'),*map(str,args)],cwd=ROOT,capture_output=True,text=True,timeout=15)
        assert result.returncode==code,result.stderr+result.stdout
        return json.loads(result.stdout)
    assert not run('inspect-text',ROOT/'docs'/'architecture.md')['model_called']
    source=tmp_path/'notes.md'; source.write_text('SQLite stores revisions.',encoding='utf-8')
    plan=run('source-update-plan',source,'--title','Architecture','--source-id','architecture')
    assert plan['change']=='new'
    intake=run('ingest',source,'--title','Architecture','--source-id','architecture','--expected-version','new')
    assert intake['complete'] and intake['receipts'][0]['state']=='QUARANTINED'
    assert run('audit-recovery-plan')['required'] is False
    key=tmp_path/'private.key'; seal=tmp_path/'anchor.json'
    run('seal-keygen',key)
    run('audit-seal','--key-file',key,'--output',seal)
    assert run('audit-seal-verify',seal,'--key-file',key,'--exact')['ok']
    run('session-open','--session','reader')
    assert run('audit-seal-verify',seal,'--key-file',key,'--exact',code=2)['ok'] is False
    assert run('audit-seal-verify',seal,'--key-file',key)['match']=='EXTENDED'
    assert run('read-set','--session','reader')['valid']
    assert run('containment')==[]
    assert run('job-history')==[] and run('job-verify')['ok']
    page=run('changes','--session','reader')
    assert page['changes'] and not page['has_more']
    cursor=page['cursor']
    assert not run('changes','--session','reader','--after-seq',cursor['seq'],'--after-hash',cursor['hash'])['changes']
    fork=run('fork',tmp_path/'forks','--as-of',cursor['seq'])
    assert fork['verified'] and not fork['model_called']
    config=tmp_path/'test.json'; config.write_text(json.dumps({'modes':['standard']}),encoding='utf-8')
    report=run('test-run',config,code=2)
    expectations=tmp_path/'expect.json'; expectations.write_text('{}',encoding='utf-8')
    assert run('test-rejudge',report['id'],expectations,code=2)['cases'][0]['status']=='UNAVAILABLE'
    assert run('test-compare',report['id'],report['id'])['regressions'] is None
    assert run('test-audit')['checked']==1
    assert not (tmp_path/'cuda.log').exists()


@pytest.mark.skipif(sys.platform!='win32',reason='Windows PowerShell entry point')
def test_windows_powershell_forwards_options_and_uses_explicit_python(tmp_path):
    powershell=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    database=tmp_path/'launcher space'/'memory.sqlite'
    environment={**os.environ,'MEMORY_LAB_PYTHON':sys.executable}
    command=[str(powershell),'-NoProfile','-ExecutionPolicy','Bypass','-File',str(ROOT/'run.ps1'),'--db',str(database),'verify']
    result=subprocess.run(command,cwd=tmp_path,env=environment,capture_output=True,text=True,timeout=15)
    assert result.returncode==0,result.stderr
    assert json.loads(result.stdout)['ok'] and database.exists()
    environment['MEMORY_LAB_PYTHON']=str(tmp_path/'missing-python.exe')
    result=subprocess.run(command,cwd=tmp_path,env=environment,capture_output=True,text=True,timeout=15)
    assert result.returncode!=0 and 'MEMORY_LAB_PYTHON must point' in result.stderr
