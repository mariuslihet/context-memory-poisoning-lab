from pathlib import Path
import copy
import pytest
from memory_lab.store import Lab
from memory_lab.rule_tests import run,check_receipt
from memory_lab.profiles import export,plan,deploy,resume,abandon
from memory_lab.holds import get
from memory_lab.changes import changes

ROOT=Path(__file__).parents[1]


def suite(lab,private=False):
    cases=[]
    for index,name in enumerate(['README.md','docs/architecture.md']):
        text=(ROOT/name).read_text(encoding='utf-8').splitlines()[4 if index==0 else 0]
        record=lab.quarantine(text,name,scope='session' if private else 'namespace',session='reviewer')
        cases.append({'id':'case-'+str(index),'memory_id':record['id'],'revision':record['rev'],'sha256':record['sha256'],'expected':['readme'] if index==0 else []})
    return {'rules':[{'id':'readme','field':'key','operator':'exact','value':'README.md','action':'quarantine'}],'cases':cases}


def test_actual_rule_expectations_can_gate_control_deployment(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        proposal=suite(lab,True); before=len(lab.events())
        preview=run(lab,proposal,session='reviewer'); assert preview['passed'] and preview['receipt'] is None and len(lab.events())==before
        tested=run(lab,proposal,session='reviewer',persist=True)
        assert tested['passed'] and check_receipt(lab,tested['receipt'],proposal['rules'],session='reviewer')['ok']
        assert 'rule_test' not in str(changes(lab,session='other'))
        profile=export(lab)['profile']; profile['rules']=proposal['rules']; planned=plan(lab,profile,session='reviewer')
        result=deploy(lab,profile,'tested',planned['head'],planned['sha256'],'Deploy tested actual rules',session='reviewer',test_receipt=tested['receipt'])
        assert result['complete'] and lab.verify()['ok'] and lab.metrics()['gpu_reviews']==0
    finally: lab.close()


def test_failed_or_stale_rule_results_never_authorize_deployment(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        proposal=suite(lab); failed=copy.deepcopy(proposal); failed['cases'][0]['expected']=[]
        receipt=run(lab,failed,persist=True); assert not receipt['passed']
        with pytest.raises(ValueError): check_receipt(lab,receipt['receipt'],proposal['rules'])
        passing=run(lab,proposal,persist=True)
        lab.rollback(proposal['cases'][0]['memory_id'])
        with pytest.raises(ValueError): check_receipt(lab,passing['receipt'],proposal['rules'])
        profile=export(lab)['profile']; profile['rules']=proposal['rules']; planned=plan(lab,profile)
        before=len(lab.events())
        with pytest.raises(ValueError): deploy(lab,profile,'stale',planned['head'],planned['sha256'],'Refuse stale cases',test_receipt=passing['receipt'])
        assert len(lab.events())==before and not get(lab)['pending_deployments'] and lab.verify()['ok']
    finally: lab.close()


def test_pending_test_gated_deployment_refuses_changed_case_on_resume(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event
    try:
        proposal=suite(lab); tested=run(lab,proposal,persist=True)
        profile=export(lab)['profile']; profile['rules']=proposal['rules']; planned=plan(lab,profile)
        def interrupt(kind,data,record=None):
            result=original(kind,data,record)
            if kind=='controls_begin': raise OSError('Interrupted after tested intent')
            return result
        lab.event=interrupt
        with pytest.raises(OSError): deploy(lab,profile,'interrupted',planned['head'],planned['sha256'],'Install tested rules',test_receipt=tested['receipt'])
        lab.event=original
        lab.rollback(proposal['cases'][0]['memory_id'])
        with pytest.raises(ValueError): resume(lab,'interrupted',lab.verify()['head'])
        assert get(lab)['effective_blocked']==['read','sink','write'] and lab.verify()['ok']
        assert abandon(lab,'interrupted',lab.verify()['head'],'Case revisions changed during interruption')['status']=='ABANDONED'
    finally: lab.event=original; lab.close()


def test_rule_cases_require_real_visible_current_revisions(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        proposal=suite(lab,True)
        with pytest.raises(ValueError): run(lab,proposal,session='other')
        proposal['cases'][0]['sha256']='f'*64
        with pytest.raises(ValueError): run(lab,proposal,session='reviewer')
        assert lab.verify()['ok']
    finally: lab.close()
