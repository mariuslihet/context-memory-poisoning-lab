"""Abrupt real process exits, real disk receipts, and no fabricated reviews."""
import json
import subprocess
import sys
import threading
from pathlib import Path
import pytest
from memory_lab.jobs import Jobs
from memory_lab.job_journal import JobJournal
from memory_lab.store import Lab
from memory_lab.inbox import apply,status
from memory_lab.operations import inventory,resume
from test_job_recovery import finished

ROOT=Path(__file__).parents[1]


def test_actual_exit_after_quarantine_commit_before_inbox_receipt(tmp_path):
    path=tmp_path/'interrupted.sqlite'
    script='''
import sys,os
sys.path[:0]=['.','vendor']
from pathlib import Path
from memory_lab.store import Lab
from memory_lab.inbox import apply
class InterruptedLab(Lab):
    def event(self,kind,data,record=None):
        result=super().event(kind,data,record)
        if kind=='write': os._exit(0)
        return result
lab=InterruptedLab(sys.argv[1])
text=Path('README.md').read_text(encoding='utf-8').splitlines()[4]
apply(lab,[{'key':'repository.overview','text':text}],'interrupted-intake')
'''
    subprocess.run([sys.executable,'-c',script,str(path)],cwd=ROOT,capture_output=True,text=True,timeout=10,check=True)
    lab=Lab(path)
    try:
        assert lab.verify()['ok'] and len(lab.records())==1
        assert status(lab,'interrupted-intake')['processed']==0
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        result=apply(lab,[{'key':'repository.overview','text':text}],'interrupted-intake')
        assert result['complete'] and len(lab.records())==1 and lab.metrics()['gpu_reviews']==0
    finally: lab.close()


def test_actual_queued_inbox_exit_can_resume_without_persisted_raw_input(tmp_path):
    path=tmp_path/'worker.sqlite'
    script='''
import sys,threading,os
sys.path[:0]=['.','vendor']
from pathlib import Path
from memory_lab.jobs import Jobs
lock=threading.RLock(); lock.acquire()
jobs=Jobs(sys.argv[1],None,lock)
text=Path('README.md').read_text(encoding='utf-8').splitlines()[4]
with jobs.lock:
    job=jobs.submit('inbox',{'records':[{'key':'repository.overview','text':text}],'import_id':'queued-exit'})
    print(job['id'],flush=True)
    os._exit(0)
'''
    process=subprocess.run([sys.executable,'-c',script,str(path)],cwd=ROOT,capture_output=True,text=True,timeout=10,check=True)
    job_id=process.stdout.strip(); jobs=Jobs(path,None,threading.RLock())
    try:
        assert jobs.get(job_id)['status']=='INTERRUPTED'
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        payload={'records':[{'key':'repository.overview','text':text}],'import_id':'queued-exit'}
        with pytest.raises(ValueError): jobs.resume(job_id,{**payload,'import_id':'different'})
        assert jobs.resume(job_id,payload)['attempt']==2
        result=finished(jobs,job_id)
        assert result['status']=='DONE' and result['result']['receipts'][0]['state']=='QUARANTINED'
        assert JobJournal(path).verify()['ok']
    finally: jobs.close()


@pytest.mark.parametrize('kind',['source','session'])
def test_actual_exit_after_deny_intent_recovers_with_original_provenance(tmp_path,kind):
    path=tmp_path/'denied.sqlite'
    script='''
import sys,os
sys.path[:0]=['.','vendor']
from pathlib import Path
from memory_lab.store import Lab
from memory_lab.sources import ingest,revoke
from memory_lab.sessions import forget_session
class InterruptedLab(Lab):
    def event(self,kind,data,record=None):
        result=super().event(kind,data,record)
        if kind in {'source_revoke','session_forget'}: os._exit(0)
        return result
lab=InterruptedLab(sys.argv[1])
text=Path('README.md').read_text(encoding='utf-8').splitlines()[4]
if sys.argv[2]=='source':
    ingest(lab,text,'Repository overview','repository',intake_mode='quarantine')
    revoke(lab,'repository','Recover actual interrupted source revocation')
else:
    lab.quarantine(text,'repository.overview',session='intake')
    forget_session(lab,'intake','Recover actual interrupted session forgetting')
'''
    subprocess.run([sys.executable,'-c',script,str(path),kind],cwd=ROOT,capture_output=True,text=True,timeout=10,check=True)
    lab=Lab(path)
    try:
        current=inventory(lab); before=lab.records()[0]
        assert current['pending']==1 and lab.verify()['ok']
        result=resume(lab,current['operations'][0]['operation'],current['head'])
        after=lab.get(before['id'])
        assert result['complete'] and after['text']==before['text'] and after['trust']==before['trust'] and after['taints']==before['taints']
        assert after['state']==('REVOKED' if kind=='source' else 'FORGOTTEN') and lab.verify()['ok']
    finally: lab.close()


def test_offline_job_quota_pause_resumes_after_explicit_policy_change(tmp_path):
    from memory_lab.policy import configure
    path=tmp_path/'quota.sqlite'; lock=threading.RLock()
    lab=Lab(path)
    try: configure(lab,{'session_write_limit':1})
    finally: lab.close()
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    rows=[{'key':'repository.overview','text':text},{'key':'repository.architecture','text':(ROOT/'docs/architecture.md').read_text(encoding='utf-8').splitlines()[0]}]
    payload={'records':rows,'import_id':'quota-paused','session':'bounded-intake'}
    jobs=Jobs(path,None,lock)
    try:
        job=finished(jobs,jobs.submit('inbox',payload)['id'])
        assert job['status']=='PARTIAL' and job['result']['processed']==1
        first_id=job['result']['receipts'][0]['id']
        with lock:
            lab=Lab(path)
            try: configure(lab,{'session_write_limit':2},expected_revision=1)
            finally: lab.close()
        jobs.resume(job['id'],payload)
        result=finished(jobs,job['id'])
        assert result['status']=='DONE' and result['result']['receipts'][0]['id']==first_id and result['result']['processed']==2
        assert JobJournal(path).verify()['ok']
    finally: jobs.close()


def test_cancelled_group_job_resumes_only_the_current_attempt(tmp_path):
    from memory_lab.corpora import read_files
    path=tmp_path/'corpus.sqlite'; jobs=Jobs(path,None,threading.RLock())
    payload={'documents':read_files([str(ROOT/'docs/architecture.md')]),'corpus_id':'cancelled-group'}
    try:
        with jobs.lock:
            job=jobs.submit('corpus',payload)
            jobs.cancel(job['id'])
            assert jobs.resume(job['id'],payload)['attempt']==2
        result=finished(jobs,job['id'])
        assert result['status']=='DONE' and result['result']['processed']==1
        lab=Lab(path)
        try:
            assert len([e for e in lab.events() if e['kind']=='corpus_begin'])==1 and lab.metrics()['gpu_reviews']==0 and lab.verify()['ok']
        finally: lab.close()
        assert JobJournal(path).verify()['ok']
    finally: jobs.close()


def test_group_worker_releases_database_between_real_documents(tmp_path):
    from memory_lab.corpora import status
    path=tmp_path/'interleaved.sqlite'; lock=threading.RLock()
    boundary=threading.Event(); observed=threading.Event(); results=[]
    class ObservedJobs(Jobs):
        def _progress(self,job_id,done,total,message):
            super()._progress(job_id,done,total,message)
            if message=='Document committed; continuing group':
                boundary.set()
                if not observed.wait(8): raise TimeoutError('Database did not become available at document boundary')
    def inspect_boundary():
        if not boundary.wait(8): return
        with lock:
            lab=Lab(path)
            try: results.append((status(lab,'interleaved')['processed'],lab.verify()['ok']))
            finally: lab.close()
        observed.set()
    observer=threading.Thread(target=inspect_boundary); observer.start()
    jobs=ObservedJobs(path,None,lock)
    text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    docs=[{'name':'one.md','title':'Repository overview','text':text},{'name':'two.md','title':'Repository architecture','text':(ROOT/'docs/architecture.md').read_text(encoding='utf-8').splitlines()[0]}]
    try:
        result=finished(jobs,jobs.submit('corpus',{'documents':docs,'corpus_id':'interleaved'})['id'])
        assert result['status']=='DONE' and results==[(1,True)] and result['result']['processed']==2
    finally: observed.set(); jobs.close(); observer.join(timeout=10)
