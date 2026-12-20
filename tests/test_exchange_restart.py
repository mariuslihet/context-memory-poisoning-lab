import json,subprocess,sys,threading
from pathlib import Path
from memory_lab.store import Lab
from memory_lab.capsules import create
from memory_lab.jobs import Jobs
from memory_lab.job_journal import JobJournal
from memory_lab.exchange import status
from test_job_recovery import finished

ROOT=Path(__file__).parents[1]


def test_actual_packet_worker_exit_recovers_without_replaying_committed_memory(tmp_path):
    origin=Lab(tmp_path/'origin.sqlite',mode='baseline')
    try:
        records=[]
        for index,name in enumerate(['README.md','docs/architecture.md']):
            text=(ROOT/name).read_text(encoding='utf-8').splitlines()[4 if index==0 else 0]
            records.append(origin.write(text,name,channel='user'))
        packet=create(origin,[record['id'] for record in records])
    finally: origin.close()
    artifact=tmp_path/'actual-packet.json'; artifact.write_text(json.dumps(packet),encoding='utf-8')
    path=tmp_path/'destination.sqlite'
    script='''
import sys,os,json,threading
sys.path[:0]=['.','vendor']
from memory_lab.jobs import Jobs
class InterruptedJobs(Jobs):
    def _progress(self,job_id,done,total,message):
        super()._progress(job_id,done,total,message)
        if done==1: os._exit(0)
jobs=InterruptedJobs(sys.argv[1],None,threading.RLock())
with open(sys.argv[2],encoding='utf-8') as stream: packet=json.load(stream)
with jobs.lock:
    job=jobs.submit('exchange',{'bundle':packet,'exchange_id':'actual-exit','session':'reviewer'})
    print(job['id'],flush=True)
jobs.worker.join(timeout=12)
raise RuntimeError('Expected an actual worker process exit')
'''
    result=subprocess.run([sys.executable,'-c',script,str(path),str(artifact)],cwd=ROOT,capture_output=True,text=True,timeout=18,check=True)
    job_id=result.stdout.strip(); lab=Lab(path)
    try:
        assert lab.verify()['ok'] and len(lab.records())==1
        first_id=lab.records()[0]['id']; assert status(lab,'actual-exit',session='reviewer')['processed']==1
    finally: lab.close()
    jobs=Jobs(path,None,threading.RLock())
    try:
        assert jobs.get(job_id)['status']=='INTERRUPTED'
        assert jobs.resume(job_id,{'bundle':packet,'exchange_id':'actual-exit','session':'reviewer'})['attempt']==2
        complete=finished(jobs,job_id)
        assert complete['status']=='DONE' and complete['result']['processed']==2
        assert complete['result']['mappings'][0]['local']['id']==first_id and JobJournal(path).verify()['ok']
    finally: jobs.close()
    lab=Lab(path)
    try:
        assert len(lab.records())==2 and all(record['state'] in {'QUARANTINED','BLOCKED'} for record in lab.records())
        assert lab.metrics()['gpu_reviews']==0 and lab.verify()['ok']
    finally: lab.close()
