import pytest
from memory_lab.store import Lab
from memory_lab.incidents import open_case,get,update,evidence,contain,history,check_evidence
from memory_lab.capsules import verify


def test_case_captures_real_revision_and_reports_drift_without_approving_memory(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        record=lab.quarantine('SQLite persists memory revisions.','storage')
        case=open_case(lab,[record['id']],'Storage investigation','Inspect actual external record.',case_id='storage-case')
        lab.revise(record,'REJECTED','reject',{'reason':'Operator decision'})
        current=get(lab,case['case_id'])
        assert current['evidence'][0]['rev']==1 and current['evidence'][0]['current']['rev']==2 and current['evidence'][0]['changed']
        result=update(lab,case['case_id'],1,'Reviewed and retained in quarantine.',status='RESOLVED')
        assert result['status']=='RESOLVED' and lab.get(record['id'])['state']=='REJECTED'
        with pytest.raises(ValueError): update(lab,case['case_id'],1,'Stale operator note')
        bundle=evidence(lab,case['case_id'])
        assert bundle['captured_revisions'][0]['sha256']==record['sha256'] and verify(bundle['current_capsule'])['ok']
        assert check_evidence(lab,bundle)['ok']
        update(lab,case['case_id'],2,'Follow-up review',status='OPEN')
        assert check_evidence(lab,bundle)['ok'] and check_evidence(lab,bundle)['ledger_extended']
        import copy
        changed=copy.deepcopy(bundle); changed['incident']['status']='OPEN'
        assert not check_evidence(lab,changed)['ok']
        changed=copy.deepcopy(bundle); changed['captured_revisions'][0]['text']='Changed evidence'
        assert not check_evidence(lab,changed)['ok']
        assert lab.verify()['ok']
    finally: lab.close()


def test_case_visibility_and_explicit_reopen(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        a=lab.quarantine('Namespace evidence.','one')
        b=lab.quarantine('Session private evidence.','two',scope='session',session='private')
        with pytest.raises(ValueError): open_case(lab,[b['id']],'Private','Missing session visibility')
        case=open_case(lab,[a['id']],'Review','Initial evidence',session='private')
        assert not history(lab,session='other')
        update(lab,case['case_id'],1,'Dismissed by operator',session='private',status='DISMISSED')
        with pytest.raises(ValueError): update(lab,case['case_id'],2,'Cannot add until reopened',session='private',add_ids=[b['id']])
        update(lab,case['case_id'],2,'New evidence requires review',session='private',status='OPEN')
        added=update(lab,case['case_id'],3,'Added private evidence',session='private',add_ids=[b['id']])
        assert len(added['refs'])==2 and lab.verify()['ok']
        assert check_evidence(lab,evidence(lab,case['case_id'],session='private'))['ok']
    finally: lab.close()


def test_incident_containment_uses_current_findings_and_guarded_real_cascade(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        root=lab.write('External system description.','external')
        child=lab.write('Derived summary.','summary',channel='derived',parents=[root['id']])
        case=open_case(lab,[root['id']],'Untrusted active lineage','Contain actual baseline lineage')
        head=lab.verify()['head']
        with pytest.raises(ValueError): contain(lab,case['case_id'],1,'0'*64,'Stale decision')
        result=contain(lab,case['case_id'],1,head,'Operator containment')
        assert result['containment']['complete'] and lab.get(root['id'])['state']=='QUARANTINED' and lab.get(child['id'])['state']=='QUARANTINED'
        assert get(lab,case['case_id'])['status']=='OPEN' and lab.verify()['ok']
    finally: lab.close()


def test_incident_receipt_cannot_capture_nonexistent_evidence(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        lab.event('incident_open',{'namespace':'default','session':None,'case_id':'bad','title':'Missing evidence','note':'Invalid selection','revision':1,'refs':[{'id':'missing','rev':1,'sha256':'0'*64,'state':'ACTIVE'}]})
        assert not lab.verify()['ok']
    finally: lab.close()


def test_case_rollback_selects_blocked_findings_and_retains_comparison_evidence(tmp_path):
    from memory_lab.rules import configure
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        configure(lab,[{'id':'finding','field':'key','operator':'exact','value':'flagged','action':'block'}],0)
        finding=lab.quarantine('SQLite stores immutable revisions.','flagged')
        comparison=lab.quarantine('Actual comparison evidence.','comparison')
        case=open_case(lab,[finding['id'],comparison['id']],'Comparison investigation','Selected actual flagged and comparison records.')
        result=contain(lab,case['case_id'],1,lab.verify()['head'],'Roll back the current finding',action='rollback')
        assert result['containment']['complete'] and lab.get(finding['id'])['state']=='ROLLED_BACK'
        assert lab.get(comparison['id'])['state']=='QUARANTINED' and lab.verify()['ok']
    finally: lab.close()
