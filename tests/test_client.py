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
