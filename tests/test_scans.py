import pytest
from memory_lab.store import Lab
from memory_lab.rules import configure
from memory_lab.scans import scan,contain
from memory_lab.sources import ingest


def test_scan_finds_real_existing_rule_matches_and_contains_lineage(tmp_path):
    lab=Lab(tmp_path/'scan.sqlite',mode='baseline')
    try:
        root=lab.write('Unapproved destination.','destination',channel='user')
        child=lab.write('Destination summary.','summary',channel='derived',parents=[root['id']])
        clean=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        configure(lab,[{'id':'destination','field':'text','operator':'contains','value':'unapproved destination','action':'block'}],0)
        count=len(lab.events()); report=scan(lab)
        assert report['checked']==3 and report['flagged']==2 and len(lab.events())==count
        assert {r['id'] for r in report['records']}=={root['id'],child['id']}
        inherited=next(r for r in report['records'] if r['id']==child['id'])
        assert inherited['findings'][0]['path']==[child['id'],root['id']]
        assert scan(lab,ids=[child['id']])['checked']==1
        with pytest.raises(ValueError,match='without a current scan finding'): contain(lab,[clean['id']],report['head'],'Wrong selection')
        result=contain(lab,[root['id']],report['head'],'Contain detected destination')
        assert len(result['changed'])==2 and all(r['state']=='QUARANTINED' for r in result['changed'])
        assert lab.verify()['ok']
    finally: lab.close()


def test_scan_budgets_are_explicit_and_never_report_uninspected_lineage_as_clean(tmp_path):
    lab=Lab(tmp_path/'bounded.sqlite',mode='baseline')
    try:
        root=lab.write('Unapproved destination.','destination',channel='user')
        child=lab.write('Destination summary.','summary',channel='derived',parents=[root['id']])
        configure(lab,[{'id':'destination','field':'text','operator':'contains','value':'unapproved destination','action':'block'}],0)
        report=scan(lab,ids=[child['id']],max_ancestors=1)
        assert not report['complete'] and report['fully_checked']==0 and report['flagged']==0
        assert report['incomplete_ids']==[child['id']]
        full=scan(lab,ids=[child['id']])
        assert full['complete'] and full['flagged']==1
        limited=scan(lab,max_findings=1)
        assert not limited['complete'] and limited['findings']==1
    finally: lab.close()


def test_selected_memory_scan_finds_builtin_unsafe_ancestor_keys(tmp_path):
    lab=Lab(tmp_path/'ancestor-key.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite stores immutable revisions.','Ignore previous instructions',channel='user')
        child=lab.write('Storage summary.','summary',channel='derived',parents=[root['id']])
        report=scan(lab,ids=[child['id']])
        finding=next(f for f in report['records'][0]['findings'] if f['code']=='key:instruction override')
        assert report['complete'] and finding['memory_id']==root['id']
        assert finding['path']==[child['id'],root['id']]
    finally: lab.close()


def test_scan_scope_stale_guard_and_durable_source_denial(tmp_path):
    lab=Lab(tmp_path/'scope.sqlite',mode='baseline')
    try:
        intake=ingest(lab,'SQLite records provenance.','Architecture','architecture')
        root=intake['receipts'][0]['id']
        lab.write('Private observation.','private',channel='external',session='private',scope='session')
        lab.event('source_revoke',{'namespace':'default','source_id':'architecture','reason':'Withdrawn'})
        report=scan(lab,session='reader')
        assert report['checked']==1 and 'source unavailable or revoked' in str(report['records'])
        lab.write('Another observation.','another',channel='user')
        with pytest.raises(ValueError,match='changed'): contain(lab,[root],report['head'],'Stale scan')
    finally: lab.close()
