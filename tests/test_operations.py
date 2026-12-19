import pytest
from memory_lab.store import Lab
from memory_lab.sources import ingest,revoke
from memory_lab.sessions import forget_session
from memory_lab.operations import inventory,resume


@pytest.mark.parametrize('kind',['source','session'])
def test_recovery_finishes_interrupted_deny_cascade_and_is_idempotent(tmp_path,kind):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    original=lab.revise
    try:
        if kind=='source':
            imported=ingest(lab,'SQLite persists source revisions.','Source','source')
            root=lab.get(imported['receipts'][0]['id'])
        else: root=lab.write('SQLite persists session revisions.','session',session='forget-me')
        child=lab.write('A derived summary.','derived',channel='derived',parents=[root['id']],session='another')
        def stop(*args,**kwargs): raise OSError('Interrupted after durable deny')
        lab.revise=stop
        with pytest.raises(OSError):
            if kind=='source': revoke(lab,'source','Operator revocation')
            else: forget_session(lab,'forget-me','Operator forgetting')
        lab.revise=original
        current=inventory(lab)
        assert current['pending']==1 and not lab.retrieval_plan('SQLite')['records']
        with pytest.raises(ValueError): resume(lab,current['operations'][0]['operation'],'0'*64)
        result=resume(lab,current['operations'][0]['operation'],current['head'])
        assert result['complete'] and len(result['changed'])==2 and inventory(lab)['pending']==0
        count=len(lab.events())
        assert resume(lab,result['operation'],lab.verify()['head'])['reused'] and len(lab.events())==count
        assert lab.verify()['ok']
    finally: lab.revise=original; lab.close()


def test_recovery_resumes_after_partial_recovery_and_never_weakens_forgotten_state(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline'); original=lab.revise
    try:
        imported=ingest(lab,'SQLite persists source revisions.','Source','source')
        root=lab.get(imported['receipts'][0]['id'])
        child=lab.write('Derived source summary.','derived',channel='derived',parents=[root['id']],session='summary')
        lab.event('source_revoke',{'namespace':'default','source_id':'source','reason':'Operator revocation','affected':[root['id'],child['id']]})
        calls=[]
        def stop_second(*args,**kwargs):
            if calls: raise OSError('Second cascade target interrupted')
            calls.append(1); return original(*args,**kwargs)
        lab.revise=stop_second
        current=inventory(lab)
        with pytest.raises(OSError): resume(lab,current['operations'][0]['operation'],current['head'])
        lab.revise=original
        current=inventory(lab)
        result=resume(lab,current['operations'][0]['operation'],current['head'])
        assert result['complete'] and len(result['changed'])==1 and lab.verify()['ok']
        forget_session(lab,'summary','Operator forgetting')
        revoke(lab,'source','Retry source revocation')
        assert lab.get(child['id'])['state']=='FORGOTTEN' and lab.verify()['ok']
    finally: lab.revise=original; lab.close()
