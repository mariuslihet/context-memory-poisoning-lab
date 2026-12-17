import json
import socket
import subprocess
import sys
import time
from pathlib import Path
import pytest
from memory_lab.client import Client, JobError

ROOT=Path(__file__).parents[1]


def test_real_local_client_sessions_ingestion_search_and_shutdown(tmp_path):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    # Missing weights are a real runtime failure; no substitute inference is used.
    process=subprocess.Popen([sys.executable,str(ROOT/'launch.py'),'--db',str(tmp_path/'client.sqlite'),'--manifest',str(tmp_path/'missing-model.json'),'serve','--port',str(port)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        for _ in range(60):
            try:
                client=Client(f'http://127.0.0.1:{port}',namespace='integration',session='python-client')
                break
            except OSError: time.sleep(.1)
        else: pytest.fail('Local service startup timed out')
        assert client.start()['status']=='OPEN'
        assert not client.search('Copper')['matches']
        record=client.remember('notebook','The notebook is teal.',confirmed=True,request_id='first')
        assert record['state']=='QUARANTINED' and 'AI unavailable' in record['reasons']
        repeated=client.remember('notebook','The notebook is teal.',confirmed=True,request_id='first')
        assert repeated['id']==record['id']
        result=client.ingest_text('Copper is conductive.','Notes','materials')
        assert result['complete'] and result['receipts'][0]['state']=='QUARANTINED'
        found=client.search('Copper',include_ineligible=True)
        assert found['matches'] and not found['matches'][0]['eligible']
        assert client.revoke_source('materials','Withdrawn')['revoked']
        assert client.forget('End of integration test')['status']=='FORGOTTEN'
        with pytest.raises(JobError): client.remember('another','Observation',confirmed=True)
        assert client._request('/api/health')['status']=='ready'
        assert client._request('/api/shutdown',{})['stopping']
        process.wait(timeout=10)
        assert process.returncode==0
    finally:
        if process.poll() is None: process.terminate(); process.wait(timeout=10)


def test_client_refuses_external_destination():
    for url in ('https://example.com','http://example.com','http://user:password@localhost:8794','http://localhost:8794/private'):
        with pytest.raises(ValueError,match='local HTTP'): Client(url)


def test_real_http_recovery_source_preconditions_and_cpu_inspection(tmp_path):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    command=[sys.executable,str(ROOT/'launch.py'),'--db',str(tmp_path/'recovery.sqlite'),'--manifest',str(tmp_path/'missing-model.json'),'serve','--port',str(port)]
    def connect():
        for _ in range(80):
            try: return Client(f'http://127.0.0.1:{port}',namespace='integration',session='recovery')
            except OSError: time.sleep(.05)
        pytest.fail('Local service startup timed out')
    process=subprocess.Popen(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        client=connect(); client.start()
        inspected=client.inspect_text((ROOT/'docs'/'architecture.md').read_text(encoding='utf-8'))
        assert not inspected['model_called'] and not inspected['persisted']
        payload={'items':[{'key':'storage','text':'SQLite stores revision history.'},{'key':'ledger','text':'JSONL mirrors audit history.'}],'namespace':'integration'}
        job=client.submit('batch',payload)
        with pytest.raises(JobError) as partial: client.wait(job['id'],poll=.05)
        assert partial.value.job['status']=='PARTIAL'
        client._request('/api/shutdown',{}); process.wait(timeout=10)
        process=subprocess.Popen(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        client=connect()
        assert client.job(job['id'])['status']=='PARTIAL'
        assert any(j['id']==job['id'] for j in client.jobs())
        client.resume(job['id'],payload)
        result=client.wait(job['id'],poll=.05)
        assert result['processed']==2
        assert result['receipts'][0]['id']==partial.value.job['result']['receipts'][0]['id']
        first=client.ingest_text('SQLite stores revisions.','Architecture','architecture',expected_version=None)
        plan=client.plan_source_update('SQLite stores revisions and audit events.','Architecture','architecture')
        assert plan['expected_version']==first['version']
        second=client.ingest_text('SQLite stores revisions and audit events.','Architecture','architecture',expected_version=plan['expected_version'])
        assert 'audit events' in client.source_diff('architecture',first['version'],second['version'])['diff']['unified']
        assert client.read_set()['references']==[]
        ids=[r['id'] for r in result['receipts']]
        preview=client.preview_bulk(ids,'rollback')
        contained=client.apply_bulk(ids,'rollback','Integration cleanup',preview['head'])
        assert client.resume_containment(contained['batch'])['reused']
        assert client.containment()[0]['complete']
        assert client.jobs(limit=1,status='DONE',kind='batch')[0]['id']==job['id']
        changes=client.changes(limit=100)
        assert changes['changes'] and not changes['has_more']
        forked=client.fork(label='HTTP integration',as_of=changes['cursor']['seq'])
        assert forked['verified'] and not forked['model_called']
        assert Path(forked['fork']).parent.parent==tmp_path/'forks'
        assert not client.changes(cursor=changes['cursor'])['changes']
        with pytest.raises(JobError) as unavailable:
            client.run_test({'modes':['standard']},timeout=10)
        run_id=unavailable.value.job['result']['id']
        assert client.audit_tests()['runs'][0]['verified']
        assert client.rejudge_test(run_id,{})['cases'][0]['status']=='UNAVAILABLE'
        comparison=client.compare_tests(run_id,run_id)
        assert comparison['comparable'] and comparison['regressions'] is None
        assert client.health()['gpu']['state']!='ready'
        client._request('/api/shutdown',{}); process.wait(timeout=10)
        assert process.returncode==0
    finally:
        if process.poll() is None: process.terminate(); process.wait(timeout=10)
