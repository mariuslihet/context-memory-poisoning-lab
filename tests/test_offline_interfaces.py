"""Exercise the actual CLI, loopback HTTP service and persistent worker."""
import json
import subprocess
import sys
from pathlib import Path
import pytest
from test_operator_client import service

ROOT=Path(__file__).parents[1]


def test_offline_service_import_case_evidence_and_recovery_inventory(tmp_path):
    with service(tmp_path) as client:
        client.start('Offline operator workflow')
        # Import real project text, never an invented model response.
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        rows=[{'key':'repository.overview','text':text}]
        assert client.inbox_plan(rows)['total']==1
        result=client.wait(client.inbox_submit(rows,'repository-evidence')['id'],timeout=20)
        assert result['complete'] and result['receipts'][0]['state']=='QUARANTINED'
        assert client.inbox_import(rows,'repository-evidence')['reused']
        assert client.inbox_status('repository-evidence')['processed']==1
        assert len(client.inbox_history())==1
        mid=result['receipts'][0]['id']
        case=client.incident_open([mid],'Repository investigation','Review actual imported repository text.')
        assert client.incident(case['case_id'])['revision']==1 and len(client.incidents())==1
        packet=client.incident_evidence(case['case_id'])
        assert client.incident_check(packet)['ok']
        client.incident_update(case['case_id'],1,'Operator review completed.',status='RESOLVED')
        assert client.incident_check(packet)['ledger_extended']
        assert client.exposure_trace([mid])['released_contexts']==0
        assert client.recovery_inventory()['pending']==0
        documents=[{'name':'repository.md','title':'Repository documentation','text':text}]
        corpus_preview=client.corpus_plan(documents,'repository-documents')
        corpus=client.corpus_import(documents,'repository-documents',expected_head=corpus_preview['head'],timeout=20)
        assert corpus['complete'] and client.corpus_status('repository-documents')['processed']==1
        assert len(client.corpora())==1
        source=client.ingest_text(text,'Repository overview','repository-source',intake_mode='quarantine',timeout=20)
        assert source['complete']
        preview=client.source_revoke_plan('repository-source')
        assert preview['count']==1
        assert client.revoke_source('repository-source','Operator source revocation',preview['head'])['revoked']
        forgetting=client.forget_plan()
        assert forgetting['count']==1
        assert client.forget('Operator session forgetting',forgetting['head'])['status']=='FORGOTTEN'
        health=client.health()
        assert health['gpu']['state']=='not loaded'
        assert not (tmp_path/'cuda.log').exists()


def test_cli_imports_strict_real_file_and_exports_case(tmp_path):
    db=tmp_path/'memory.sqlite'
    def run(*args,code=0):
        result=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--db',str(db),'--manifest',str(tmp_path/'missing-model.json'),*map(str,args)],cwd=ROOT,capture_output=True,text=True,timeout=20)
        assert result.returncode==code,result.stdout+result.stderr
        return json.loads(result.stdout) if result.stdout else result.stderr
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    file=tmp_path/'real-project.jsonl'; file.write_text(json.dumps({'key':'project.overview','text':text})+'\n',encoding='utf-8')
    assert run('inbox-plan',file)['total']==1
    imported=run('inbox-import',file,'--import-id','cli-import')
    mid=imported['receipts'][0]['id']
    assert run('inbox-status','cli-import')['processed']==1
    assert run('quarantine','project.document',text)['state']=='QUARANTINED'
    case=run('incident-open',mid,'--title','CLI investigation','--note','Review actual imported repository overview.')
    packet=run('incident-evidence',case['case_id'])
    artifact=tmp_path/'case.json'; artifact.write_text(json.dumps(packet),encoding='utf-8')
    assert run('incident-check',artifact)['ok']
    assert run('incident-update',case['case_id'],'--expected-revision',1,'--note','Operator review completed.','--status','RESOLVED')['revision']==2
    assert run('exposure-trace',mid)['released_contexts']==0
    grouped=run('corpus-plan',ROOT/'README.md','--corpus-id','cli-documents')
    assert grouped['total']==1
    assert run('corpus-import',ROOT/'README.md','--corpus-id','cli-documents','--expected-head',grouped['head'])['complete']
    assert run('corpus-status','cli-documents')['processed']==1
    assert run('recovery-inventory')['pending']==0
    assert run('verify')['ok'] and run('metrics')['gpu_reviews']==0


def test_http_rejects_duplicate_and_nonfinite_fields_before_any_import(tmp_path):
    import urllib.request,urllib.error
    with service(tmp_path) as client:
        for raw in (b'{"records":[],"records":[{"key":"one","text":"ambiguous"}],"import_id":"ambiguous"}',b'{"records":[{"key":"one","text":"invalid","ttl":NaN}],"import_id":"invalid"}'):
            request=urllib.request.Request(client.base_url+'/api/inbox-import',data=raw,headers={'Content-Type':'application/json','X-Lab-Token':client.token})
            with pytest.raises(urllib.error.HTTPError) as error: client.opener.open(request,timeout=10)
            assert error.value.code==400
        assert client.inbox_history()==[] and client.health()['gpu']['state']=='not loaded'


def test_standalone_client_file_helpers_need_only_standard_library(tmp_path):
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    file=tmp_path/'actual-repository.jsonl'; file.write_text(json.dumps({'key':'repository.overview','text':text})+'\n',encoding='utf-8')
    with service(tmp_path) as client:
        script='''
import sys,json
sys.path.insert(0,sys.argv[1])
from memory_lab.client import Client
client=Client(sys.argv[2],namespace='portable',session='portable-client')
assert client.inbox_file(sys.argv[3],'portable-file')['complete']
assert client.corpus_files([sys.argv[4]],'portable-documents',timeout=30)['complete']
assert 'memory_lab.store' not in sys.modules and 'blake3' not in sys.modules
print(json.dumps({'standard_library_only':True,'gpu_state':client.health()['gpu']['state']}))
'''
        result=subprocess.run([sys.executable,'-I','-S','-c',script,str(ROOT),client.base_url,str(file),str(ROOT/'docs/architecture.md')],cwd=tmp_path,capture_output=True,text=True,timeout=40)
        assert result.returncode==0,result.stdout+result.stderr
        assert json.loads(result.stdout)=={'standard_library_only':True,'gpu_state':'not loaded'}
