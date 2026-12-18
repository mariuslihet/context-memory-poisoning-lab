import time
import pytest
from memory_lab.store import Lab
from memory_lab.lifetimes import plan,apply,resume,caps
from memory_lab.maintenance import pending_ids
from memory_lab.readsets import validate_receipt


def test_shortening_lifetime_cascades_and_historical_restore_cannot_extend_it(tmp_path):
    lab=Lab(tmp_path/'lifetime.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        child=lab.write('Storage summary.','summary',channel='derived',parents=[root['id']])
        answer=lab.retrieve('summary',session='reader')
        deadline=time.time()+300
        preview=plan(lab,[root['id']],deadline)
        assert preview['count']==2
        result=apply(lab,[root['id']],deadline,'Reduce context lifetime',preview['head'])
        assert len(result['changed'])==2 and not pending_ids(lab)
        assert not validate_receipt(lab,answer['receipt'],session='reader')['valid']
        lab.rollback(root['id'],revision=1)
        assert lab.get(root['id'])['expires']<=deadline
        assert caps(lab)[child['id']]<=deadline
        assert resume(lab,result['batch'])['reused']
        assert plan(lab,[root['id']],time.time()+600)['count']==0
        assert lab.verify()['ok']
    finally: lab.close()


def test_interrupted_lifetime_intent_denies_until_resume_and_expires_at_actual_deadline(tmp_path):
    lab=Lab(tmp_path/'resume.sqlite',mode='baseline')
    try:
        root=lab.write('Temporary context.','temporary',channel='user')
        deadline=time.time()+.15
        preview=plan(lab,[root['id']],deadline)
        # Persist an actual maintenance intent at its safe interruption boundary.
        lab.event('lifetime_begin',{'batch':'interrupted','namespace':'default','reason':'Short-lived context','targets':preview['targets']})
        assert root['id'] in pending_ids(lab)
        assert not lab.retrieval_plan('Temporary')['records']
        time.sleep(.17)
        result=resume(lab,'interrupted')
        assert result['changed'][0]['state']=='EXPIRED'
        with pytest.raises(ValueError): lab.rollback(root['id'],revision=1)
        assert lab.verify()['ok']
    finally: lab.close()


def test_lifetime_plan_rejects_stale_heads_other_namespaces_and_invalid_deadlines(tmp_path):
    lab=Lab(tmp_path/'invalid.sqlite',mode='baseline')
    try:
        root=lab.write('Namespace context.','namespace',channel='user')
        deadline=time.time()+300; preview=plan(lab,[root['id']],deadline)
        lab.write('Another context.','another',channel='user')
        with pytest.raises(ValueError,match='changed'): apply(lab,[root['id']],deadline,'Stale',preview['head'])
        with pytest.raises(ValueError): plan(lab,[root['id']],deadline,'other')
        for value in (True,float('nan'),time.time()-1):
            with pytest.raises(ValueError): plan(lab,[root['id']],value)
    finally: lab.close()


def test_actual_process_exit_after_lifetime_intent_can_resume_safely(tmp_path):
    import json,subprocess,sys
    from pathlib import Path
    path=tmp_path/'crashed.sqlite'
    script='''
import sys,os,time,json
sys.path[:0]=['.','vendor']
from memory_lab.store import Lab
from memory_lab.lifetimes import plan,apply
class InterruptedLab(Lab):
    def event(self,kind,data,record=None):
        result=super().event(kind,data,record)
        if kind=='lifetime_begin': os._exit(0)
        return result
lab=InterruptedLab(sys.argv[1],mode='baseline')
record=lab.write('SQLite stores immutable revisions.','storage',channel='user')
deadline=time.time()+.3
preview=plan(lab,[record['id']],deadline)
print(json.dumps({'id':record['id'],'deadline':deadline}),flush=True)
apply(lab,[record['id']],deadline,'Short-lived context',preview['head'])
'''
    result=subprocess.run([sys.executable,'-c',script,str(path)],cwd=Path(__file__).parents[1],capture_output=True,text=True,timeout=10,check=True)
    receipt=__import__('json').loads(result.stdout)
    lab=Lab(path,mode='baseline')
    try:
        assert lab.verify()['ok'] and receipt['id'] in pending_ids(lab)
        assert not lab.retrieval_plan('SQLite')['records']
        batch=next(e['data']['batch'] for e in lab.events() if e['kind']=='lifetime_begin')
        time.sleep(max(0,receipt['deadline']-time.time())+.02)
        assert resume(lab,batch)['changed'][0]['state']=='EXPIRED'
        assert not pending_ids(lab) and lab.verify()['ok']
    finally: lab.close()
