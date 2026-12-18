import threading
import pytest
from memory_lab.jobs import Jobs
from memory_lab.job_journal import JobJournal
from memory_lab.store import Lab


def test_hash_valid_malformed_receipt_is_not_reported_as_verified(tmp_path):
    path=tmp_path/'journal.sqlite'; jobs=Jobs(path,None,threading.RLock())
    try:
        with jobs.lock:
            receipt=jobs.submit('ingest',{'text':'Namespaces isolate retrieval.','title':'Notes','source_id':'notes'})
            jobs.cancel(receipt['id'])
    finally: jobs.close()
    journal=JobJournal(path); ledger=Lab(journal.path)
    try:
        prior=ledger.events()[-1]['data']
        ledger.event('job_receipt',{**prior,'done':prior['total']+1})
        assert ledger.verify()['ok']
    finally: ledger.close()
    result=journal.verify()
    assert not result['ok'] and 'progress exceeds' in str(result['errors'])
    with pytest.raises(ValueError): journal.load()


@pytest.mark.parametrize('change',[
    {'input_fingerprint':'0'*64},{'attempt':4},{'created':float('nan')},
    {'started':None,'status':'DONE','result':{}},{'status':'RUNNING','ended':1},
    {'status':'FAILED','error':None},
])
def test_job_receipt_schema_and_identity_survive_hash_valid_changes(tmp_path,change):
    path=tmp_path/'changed.sqlite'; jobs=Jobs(path,None,threading.RLock())
    try:
        with jobs.lock:
            receipt=jobs.submit('ingest',{'text':'Namespaces isolate retrieval.','title':'Notes','source_id':'notes'})
            jobs.cancel(receipt['id'])
    finally: jobs.close()
    journal=JobJournal(path); ledger=Lab(journal.path)
    try:
        prior=ledger.events()[-1]['data']
        ledger.event('job_receipt',{**prior,**change})
        assert ledger.verify()['ok']
    finally: ledger.close()
    assert not journal.verify()['ok']
