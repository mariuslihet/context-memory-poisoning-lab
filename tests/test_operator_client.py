"""Actual local service exercising CPU-only operator workflows end to end."""
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
import pytest
from memory_lab.client import Client,JobError

ROOT=Path(__file__).parents[1]


@contextmanager
def service(tmp_path):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    process=subprocess.Popen([sys.executable,str(ROOT/'launch.py'),'--db',str(tmp_path/'memory.sqlite'),'--manifest',str(tmp_path/'missing-model.json'),'serve','--port',str(port)],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    client=None
    try:
        for _ in range(80):
            try:
                client=Client(f'http://127.0.0.1:{port}',namespace='operator-integration',session='operator')
                break
            except OSError: time.sleep(.05)
        else: pytest.fail('Local operator service did not start')
        yield client
    finally:
        if client is not None and process.poll() is None:
            try: client._request('/api/shutdown',{}); process.wait(timeout=10)
            except (OSError,ValueError,subprocess.TimeoutExpired): process.terminate(); process.wait(timeout=10)
        elif process.poll() is None: process.terminate(); process.wait(timeout=10)
        process.stdout.close(); process.stderr.close()


def test_cpu_operator_lifecycle_uses_real_receipts_without_loading_a_model(tmp_path):
    with service(tmp_path) as client:
        client.start('Operator integration')
        assert client.namespace_hold()['revision']==0
        client.set_namespace_hold(['read','write','sink'],'Investigating memory integrity',0)
        with pytest.raises(JobError,match='on hold'): client.remember('held','Actual held intake.',confirmed=True)
        assert client.health()['gpu']['state']=='not loaded'
        client.set_namespace_hold([],'Investigation completed',1)
        rules=[{'id':'incident','field':'key','operator':'prefix','value':'incident.','action':'quarantine'}]
        preview=client.preview_detection_rules(rules)
        assert preview['checked']==0 and not preview['persisted']
        client.set_detection_rules(rules,preview['current_revision'],preview['head'])
        assert client.inspect_rules('Actual source input.',key='incident.context')['matches']
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        fact=client.fact_state('incident.context')
        record=client.remember('incident.context',text,confirmed=True,request_id='first',expected_head=fact['head'],expected_etag=fact['etag'])
        assert record['state']=='QUARANTINED' and record['review']['risk']=='NOT_RUN'
        assert client.remember('incident.context',text,confirmed=True,request_id='first',expected_head=fact['head'],expected_etag=fact['etag'])['id']==record['id']
        packet=client.export_capsule([record['id']])
        assert client.verify_capsule(packet)['ok']
        assert client.verify_capsule(packet,against_local=True)['membership_checked']
        deadline=time.time()+300
        lifetime=client.preview_lifetime([record['id']],deadline)
        changed=client.shorten_lifetime([record['id']],deadline,'Short-lived integration context',lifetime['head'])
        assert changed['changed'][0]['expires']==deadline
        assert client.resume_lifetime(changed['batch'])['reused']
        assert client.lifetimes()[0]['complete']
        assert client.verify_capsule(packet,against_local=True)['ledger_extended']
        report=client.scan_memories()
        assert report['flagged']==1 and report['records'][0]['id']==record['id']
        contained=client.contain_scan([record['id']],report['head'],'Contain the finding',action='rollback')
        assert contained['changed'][0]['state']=='ROLLED_BACK'
        feed=client.changes()
        kinds={event['kind'] for event in feed['changes']}
        assert {'namespace_hold','rules_change','lifetime_begin','lifetime_complete'}<=kinds
        assert client.health()['gpu']['state']=='not loaded'


def test_real_private_memory_intake_and_capsule_visibility_without_inference(tmp_path):
    with service(tmp_path) as client:
        client.start('Private integration')
        rules=[{'id':'private','field':'key','operator':'prefix','value':'private.','action':'quarantine'}]
        client.set_detection_rules(rules,0)
        token=client.fact_state('private.context',scope='session')
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        record=client.remember('private.context',text,confirmed=True,scope='session',kind='episodic',ttl=120,expected_etag=token['etag'])
        assert record['scope']=='session' and record['kind']=='episodic'
        assert record['expires']-record['created']==pytest.approx(120)
        assert record['review']['risk']=='NOT_RUN'
        assert client.verify_capsule(client.export_capsule([record['id']]))['ok']
        other=Client(client.base_url,namespace=client.namespace,session='other-session')
        assert not other.fact_state('private.context',scope='session')['records']
        with pytest.raises(ValueError,match='visibility'): other.export_capsule([record['id']])
        assert client.health()['gpu']['state']=='not loaded'
