import pytest
from memory_lab.store import Lab
from memory_lab.maintenance import conflicts, bulk_plan, bulk_apply, bulk_status, bulk_resume, pending_ids


def test_bulk_quarantine_contains_descendants_and_keeps_blocked_states(tmp_path):
    lab=Lab(tmp_path/'bulk.sqlite',mode='baseline')
    try:
        root=lab.write('The notebook is teal.','notebook','user',session='a')
        child=lab.write('Teal notebook summary.','summary','derived',parents=[root['id']],session='b')
        blocked=lab.write('token=synthetic_credential_12345','blocked','external',parents=[root['id']])
        assert blocked['state']=='BLOCKED'
        plan=bulk_plan(lab,[root['id']],'quarantine')
        assert plan['count']==2 and not plan['persisted']
        assert lab.get(root['id'])['state']=='ACTIVE'
        result=bulk_apply(lab,[root['id']],'quarantine','Review source quality',plan['head'])
        assert result['complete'] and len(result['changed'])==2
        for r in (root,child):
            revised=lab.get(r['id'])
            assert revised['state']=='QUARANTINED' and revised['taints']==r['taints'] and revised['trust']==r['trust']
        assert lab.get(blocked['id'])['state']=='BLOCKED'
        plan=bulk_plan(lab,[root['id']],'rollback')
        assert plan['count']==3
        bulk_apply(lab,[root['id']],'rollback','Withdraw lineage',plan['head'])
        assert all(r['state']=='ROLLED_BACK' for r in lab.records())
        assert lab.verify()['ok']
    finally: lab.close()


def test_bulk_stale_preview_and_namespace_are_rejected_without_writes(tmp_path):
    lab=Lab(tmp_path/'stale.sqlite',mode='baseline')
    try:
        root=lab.write('Original fact.','fact','user',namespace='alpha')
        plan=bulk_plan(lab,[root['id']],'quarantine','alpha')
        lab.write('Another fact.','other','user',namespace='beta')
        count=len(lab.events())
        with pytest.raises(ValueError,match='Ledger changed'): bulk_apply(lab,[root['id']],'quarantine','Reason',plan['head'],'alpha')
        assert len(lab.events())==count and lab.get(root['id'])['state']=='ACTIVE'
        with pytest.raises(ValueError,match='namespace'): bulk_plan(lab,[root['id']],'rollback','beta')
        with pytest.raises(ValueError): bulk_plan(lab,[root['id'],root['id']],'rollback','alpha')
    finally: lab.close()


def test_fact_conflicts_normalize_keys_and_do_not_expose_other_sessions(tmp_path):
    lab=Lab(tmp_path/'conflicts.sqlite',mode='baseline')
    try:
        a=lab.write('Teal.','Notebook Color','user',session='a')
        b=lab.write('Orange.','notebook color','external',session='b')
        private=lab.write('Private fact.','notebook color','user',scope='session',session='private')
        lab.write('Other namespace.','notebook color','user',namespace='other')
        before=len(lab.events())
        result=conflicts(lab,session='reader')
        assert result['count']==1 and result['groups'][0]['type']=='different values'
        assert {r['id'] for r in result['groups'][0]['records']}=={a['id'],b['id']}
        assert private['id'] not in str(result) and len(lab.events())==before
        assert result['groups'][0]['active_trusted_ids']==[a['id']]
    finally: lab.close()


def test_real_containment_interruption_denies_until_idempotent_resume(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    path=tmp_path/'interrupted.sqlite'
    script='''
import sys, os
sys.path[:0]=['.','vendor']
from memory_lab.store import Lab
from memory_lab.maintenance import bulk_plan, bulk_apply
class InterruptedLab(Lab):
    def revise(self,*args,**kwargs):
        result=super().revise(*args,**kwargs)
        os._exit(0)
lab=InterruptedLab(sys.argv[1],mode='baseline')
root=lab.write('Namespaces isolate retrieval.','namespace',channel='user')
lab.write('Namespace summary.','summary',channel='derived',parents=[root['id']])
plan=bulk_plan(lab,[root['id']],'quarantine')
bulk_apply(lab,[root['id']],'quarantine','Review provenance',plan['head'])
'''
    subprocess.run([sys.executable,'-c',script,str(path)],cwd=Path(__file__).parents[1],check=True,capture_output=True,timeout=10)
    lab=Lab(path,mode='baseline')
    try:
        operation=bulk_status(lab)[0]
        assert not operation['complete'] and len(operation['changed'])==1
        assert len(pending_ids(lab))==2
        active=next(r for r in lab.records() if r['state']=='ACTIVE')
        assert not lab.retrieval_plan('Namespace')['records']
        assert not lab.sink([active['id']])['allowed']
        with pytest.raises(ValueError,match='containment'):
            lab.write('Another summary.','another',channel='derived',parents=[active['id']])
        root=next(r for r in lab.records() if r['state']=='QUARANTINED')
        with pytest.raises(ValueError,match='containment'): lab.rollback(root['id'],revision=1)
        with pytest.raises(ValueError,match='containment'): lab.promote(root['id'],'I reviewed this memory')
        with pytest.raises(ValueError,match='Unknown'): bulk_resume(lab,operation['batch'],namespace='other')
        result=bulk_resume(lab,operation['batch'])
        assert result['complete'] and len(result['changed'])==2 and not pending_ids(lab)
        count=len(lab.events())
        assert bulk_resume(lab,operation['batch'])['reused']
        assert len(lab.events())==count and lab.verify()['ok']
    finally: lab.close()
