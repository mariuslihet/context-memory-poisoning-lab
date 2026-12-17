"""Exercise real disk receipts, worker restarts and actual process interruption."""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
import pytest
from memory_lab.jobs import Jobs
from memory_lab.job_journal import JobJournal
from memory_lab.store import Lab

ROOT=Path(__file__).parents[1]


def finished(jobs, job_id):
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        job=jobs.get(job_id)
        if job['status'] not in {'RUNNING','QUEUED'}: return job
        time.sleep(.02)
    pytest.fail('Local worker did not finish')


def test_batch_resume_reuses_commits_and_persists_results(tmp_path):
    path=tmp_path/'memory.sqlite'
    payload={'items':[{'key':'scope','text':'Namespace scope isolates retrieval.'},
                      {'key':'retention','text':'Historical content remains in the audit ledger.'}]}
    jobs=Jobs(path,None,threading.RLock())
    try:
        first=finished(jobs,jobs.submit('batch',payload)['id'])
        assert first['status']=='PARTIAL' and first['result']['processed']==1
        first_id=first['result']['receipts'][0]['id']
    finally: jobs.close()
    jobs=Jobs(path,None,threading.RLock())
    try:
        assert jobs.get(first['id'])['result']==first['result']
        assert jobs.list(status='PARTIAL',kind='batch')[0]['id']==first['id']
        assert jobs.list(offset=1)==[] and jobs.list(status='DONE')==[]
        with pytest.raises(ValueError): jobs.list(limit=True)
        with pytest.raises(ValueError,match='does not match'):
            jobs.resume(first['id'],{'items':[{'key':'scope','text':'Different input'}]})
        assert jobs.resume(first['id'],payload)['attempt']==2
        second=finished(jobs,first['id'])
        assert second['status']=='DONE' and second['result']['processed']==2
        assert second['result']['receipts'][0]['id']==first_id
        assert all(r['review']['risk']=='UNAVAILABLE' for r in second['result']['receipts'])
        with pytest.raises(ValueError,match='current state'): jobs.resume(first['id'],payload)
        assert JobJournal(path).verify()['ok']
        lab=Lab(path)
        try:
            assert len(lab.records())==2 and lab.verify()['ok']
        finally: lab.close()
    finally: jobs.close()


def test_actual_process_crash_becomes_interrupted_and_resumes(tmp_path):
    path=tmp_path/'crash.sqlite'
    # Block the real worker at its database boundary, then terminate the process
    # without shutdown. No fabricated receipt or inference result is injected.
    script='''
import sys, threading, os
sys.path[:0]=['.', 'vendor']
from memory_lab.jobs import Jobs
lock=threading.RLock(); lock.acquire()
jobs=Jobs(sys.argv[1],None,lock)
with jobs.lock:
    job=jobs.submit('ingest',{'text':'Namespaces isolate retrieval.', 'title':'Architecture', 'source_id':'architecture'})
    print(job['id'],flush=True)
    os._exit(0)
'''
    result=subprocess.run([sys.executable,'-c',script,str(path)],cwd=ROOT,capture_output=True,text=True,timeout=10,check=True)
    job_id=result.stdout.strip()
    jobs=Jobs(path,None,threading.RLock())
    try:
        interrupted=jobs.get(job_id)
        assert interrupted['status']=='INTERRUPTED'
        assert 'result' not in interrupted
        payload={'text':'Namespaces isolate retrieval.','title':'Architecture','source_id':'architecture'}
        jobs.resume(job_id,payload)
        complete=finished(jobs,job_id)
        assert complete['status']=='DONE'
        assert complete['result']['receipts'][0]['state']=='QUARANTINED'
    finally: jobs.close()


def test_corrupt_job_journal_fails_closed(tmp_path):
    path=tmp_path/'journal.sqlite'
    jobs=Jobs(path,None,threading.RLock()); jobs.close()
    journal=JobJournal(path)
    journal.path.with_suffix('.jsonl').write_text('{}\n',encoding='utf-8')
    with pytest.raises(ValueError,match='Integrity'): Jobs(path,None,threading.RLock())


def test_job_receipt_does_not_store_raw_queued_input(tmp_path):
    path=tmp_path/'privacy.sqlite'; lock=threading.RLock()
    # Real unprocessed input remains in RAM until cancelled at the boundary.
    with lock:
        jobs=Jobs(path,None,lock)
        job=jobs.submit('ingest',{'text':'password=NEVER_PERSIST_THIS_VALUE','title':'Input','source_id':'input'})
        jobs.cancel(job['id'])
    try:
        finished(jobs,job['id'])
        journal=JobJournal(path)
        assert 'NEVER_PERSIST_THIS_VALUE' not in journal.path.with_suffix('.jsonl').read_text(encoding='utf-8')
    finally: jobs.close()


def test_cancel_then_resume_queued_job_runs_only_the_current_attempt(tmp_path):
    path=tmp_path/'attempt.sqlite'; jobs=Jobs(path,None,threading.RLock())
    payload={'text':'SQLite stores immutable revisions.','title':'Architecture','source_id':'architecture'}
    try:
        with jobs.lock:
            job=jobs.submit('ingest',payload)
            jobs.cancel(job['id'])
            jobs.resume(job['id'],payload)
        result=finished(jobs,job['id'])
        assert result['status']=='DONE' and result['attempt']==2
        jobs.close()
        journal=Lab(JobJournal(path).path)
        try:
            running=[e for e in journal.events() if e['data']['status']=='RUNNING' and e['data']['message']=='Local work started']
            assert len(running)==1 and running[0]['data']['attempt']==2
        finally: journal.close()
    finally: jobs.close()


def test_real_journal_tamper_stops_worker_admission_and_reports_failure(tmp_path):
    path=tmp_path/'failed-journal.sqlite'; jobs=Jobs(path,None,threading.RLock())
    try:
        with jobs.lock:
            job=jobs.submit('ingest',{'text':'Actual queued input.','title':'Notes','source_id':'notes'})
            # Change actual persisted bytes before the worker saves its start.
            jobs.journal.path.with_suffix('.jsonl').write_text('{}\n',encoding='utf-8')
        result=finished(jobs,job['id'])
        assert result['status']=='FAILED' and 'receipt could not be saved' in result['message']
        assert jobs.health()['status']=='degraded'
        assert jobs.health()['journal_error']
        assert not path.exists()
        with pytest.raises(ValueError,match='stopped'):
            jobs.submit('ingest',{'text':'Another input.','title':'Notes','source_id':'notes'})
    finally: jobs.close()


def test_missing_job_journal_tail_can_be_reconciled_then_reopened(tmp_path):
    from memory_lab.recovery import audit_plan, audit_reconcile
    path=tmp_path/'repair-journal.sqlite'; jobs=Jobs(path,None,threading.RLock())
    try:
        job=jobs.submit('ingest',{'text':'Namespaces isolate retrieval.','title':'Notes','source_id':'notes'})
        result=finished(jobs,job['id'])
    finally: jobs.close()
    journal=JobJournal(path)
    lines=journal.path.with_suffix('.jsonl').read_bytes().splitlines(keepends=True)
    journal.path.with_suffix('.jsonl').write_bytes(b''.join(lines[:-1]))
    lab=Lab(journal.path)
    try:
        plan=audit_plan(lab)
        assert audit_reconcile(lab,plan['head'],plan['original_sha256'])['integrity']['ok']
    finally: lab.close()
    jobs=Jobs(path,None,threading.RLock())
    try: assert jobs.get(job['id'])['result']==result['result']
    finally: jobs.close()
