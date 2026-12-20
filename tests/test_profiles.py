import copy
from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.profiles import export,plan,deploy,resume,abandon,history
from memory_lab.holds import get as hold,configure as set_hold
from memory_lab.rules import configure as set_rules

ROOT=Path(__file__).parents[1]


def desired(lab):
    profile=export(lab)['profile']; profile['policy']['write_policy']='strict'
    profile['rules']=[{'id':'repository','field':'key','operator':'contains','value':'repository','action':'quarantine'}]
    return profile


def test_actual_profile_deployment_has_durable_steps_and_never_activates_records(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        record=lab.quarantine((ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4],'repository')
        target=desired(lab); preview=plan(lab,target)
        result=deploy(lab,target,'install',preview['head'],preview['sha256'],'Deploy reviewed controls')
        assert result['complete'] and len(result['steps'])==4 and not hold(lab)['effective_blocked']
        assert export(lab)['profile']==preview['profile'] and lab.get(record['id'])['state']=='QUARANTINED'
        assert resume(lab,'install',lab.verify()['head'])['reused'] and lab.verify()['ok']
    finally: lab.close()


@pytest.mark.parametrize('boundary',['controls_begin','namespace_hold','policy_change','rules_change','controls_step'])
def test_interrupted_deployment_is_effectively_held_and_recovers_committed_steps(tmp_path,boundary):
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event
    target=desired(lab); preview=plan(lab,target); interrupted=[]
    def interrupt(kind,data,record=None):
        result=original(kind,data,record)
        if kind==boundary and not interrupted:
            interrupted.append(True); raise OSError('Interrupted at a durable control boundary')
        return result
    try:
        lab.event=interrupt
        with pytest.raises(OSError): deploy(lab,target,'interrupted',preview['head'],preview['sha256'],'Deploy reviewed controls')
        lab.event=original
        assert hold(lab)['effective_blocked']==['read','sink','write'] and lab.verify()['ok']
        with pytest.raises(ValueError): lab.quarantine('Actual blocked write.','blocked')
        assert resume(lab,'interrupted',lab.verify()['head'])['complete'] and not hold(lab)['effective_blocked'] and lab.verify()['ok']
    finally: lab.event=original; lab.close()


def test_changed_admin_controls_are_not_overwritten_and_abandon_retains_hold(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event; target=desired(lab); preview=plan(lab,target)
    def interrupt(kind,data,record=None):
        result=original(kind,data,record)
        if kind=='controls_begin': raise OSError('Interrupted before freeze receipt')
        return result
    try:
        lab.event=interrupt
        with pytest.raises(OSError): deploy(lab,target,'interrupted',preview['head'],preview['sha256'],'Deploy reviewed controls')
        lab.event=original
        set_rules(lab,[{'id':'different','field':'key','operator':'exact','value':'actual','action':'block'}],0)
        with pytest.raises(ValueError): resume(lab,'interrupted',lab.verify()['head'])
        result=abandon(lab,'interrupted',lab.verify()['head'],'Retain administrative changes for investigation')
        assert result['status']=='ABANDONED' and hold(lab)['blocked']==['read','sink','write']
        from memory_lab.operations import inventory
        recovered=inventory(lab,include_complete=True)['operations'][0]
        assert recovered['effective_deny'] and recovered['effective_blocked']==['read','sink','write']
        with pytest.raises(ValueError): resume(lab,'interrupted',lab.verify()['head'])
        set_hold(lab,[],'Explicitly release after investigation',hold(lab)['revision'])
        assert not inventory(lab,include_complete=True)['operations'][0]['effective_deny']
        assert lab.verify()['ok']
    finally: lab.event=original; lab.close()


def test_control_plan_requires_both_input_manifest_and_ledger_head(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        target=desired(lab); preview=plan(lab,target)
        changed=copy.deepcopy(target); changed['blocked']=['read']
        with pytest.raises(ValueError): deploy(lab,changed,'changed',preview['head'],preview['sha256'],'Stale input')
        with pytest.raises(ValueError): deploy(lab,target,'changed','f'*64,preview['sha256'],'Stale state')
        with pytest.raises(ValueError): deploy(lab,target,'changed',preview['head'],preview['sha256'],'Different destination',namespace='other')
        assert not lab.events() and lab.verify()['ok']
    finally: lab.close()


def test_changes_after_final_step_never_receive_a_false_completion_receipt(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event; target=desired(lab); reviewed=plan(lab,target)
    def interrupt(kind,data,record=None):
        result=original(kind,data,record)
        if kind=='controls_step' and data['name']=='release': raise OSError('Interrupted after the final step receipt')
        return result
    try:
        lab.event=interrupt
        with pytest.raises(OSError): deploy(lab,target,'final-boundary',reviewed['head'],reviewed['sha256'],'Deploy reviewed controls')
        lab.event=original
        assert hold(lab)['blocked']==[] and hold(lab)['effective_blocked']==['read','sink','write']
        set_rules(lab,[],1)
        before=len(lab.events())
        with pytest.raises(ValueError): resume(lab,'final-boundary',lab.verify()['head'])
        assert len(lab.events())==before and lab.verify()['ok']
        assert abandon(lab,'final-boundary',lab.verify()['head'],'Retain changed configuration for review')['status']=='ABANDONED'
    finally: lab.event=original; lab.close()


def test_portable_export_refuses_an_incomplete_control_configuration(tmp_path):
    from memory_lab.profiles import write
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event; target=desired(lab); reviewed=plan(lab,target)
    def interrupt(kind,data,record=None):
        result=original(kind,data,record)
        if kind=='controls_begin': raise OSError('Interrupted before freeze')
        return result
    try:
        lab.event=interrupt
        with pytest.raises(OSError): deploy(lab,target,'incomplete',reviewed['head'],reviewed['sha256'],'Deploy reviewed controls')
        lab.event=original; output=tmp_path/'portable.json'
        with pytest.raises(ValueError): write(lab,output)
        assert not output.exists()
        abandon(lab,'incomplete',lab.verify()['head'],'Retain current controls under a full hold')
        assert write(lab,output)['sha256'] and output.exists() and lab.verify()['ok']
    finally: lab.event=original; lab.close()
