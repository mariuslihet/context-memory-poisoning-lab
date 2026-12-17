import pytest
from memory_lab.store import Lab
from memory_lab.sources import ingest, update_plan, version_diff


def test_source_update_preview_reports_actual_lineage_and_stale_intake_is_rejected(tmp_path):
    lab=Lab(tmp_path/'updates.sqlite',mode='baseline')
    try:
        first=ingest(lab,'SQLite stores revisions.','Architecture','architecture',expected_version=None)
        root=first['receipts'][0]['id']
        child=lab.write('Revision summary.','summary',channel='derived',parents=[root])
        before=len(lab.events())
        preview=update_plan(lab,'SQLite stores revisions and audit events.','Architecture','architecture')
        assert preview['change']=='update' and preview['expected_version']==first['version']
        assert set(preview['affected_ids'])=={root,child['id']}
        assert 'audit events' in preview['diff']['unified'] and len(lab.events())==before
        second=ingest(lab,'SQLite stores revisions and audit events.','Architecture','architecture',expected_version=preview['expected_version'])
        assert second['complete']
        # Retrying the same completed replacement reuses committed receipts.
        assert ingest(lab,'SQLite stores revisions and audit events.','Architecture','architecture',expected_version=preview['expected_version'])['reused']
        before=len(lab.events())
        with pytest.raises(ValueError,match='version changed'):
            ingest(lab,'Another replacement.','Architecture','architecture',expected_version=first['version'])
        assert len(lab.events())==before
        diff=version_diff(lab,'architecture',first['version'],second['version'])
        assert 'audit events' in diff['diff']['unified'] and not diff['model_called']
    finally: lab.close()


def test_preview_redacts_credentials_and_new_source_precondition(tmp_path):
    lab=Lab(tmp_path/'redacted.sqlite')
    try:
        preview=update_plan(lab,'password=DO_NOT_RETAIN_THIS_VALUE','Input','input')
        assert preview['change']=='new' and preview['expected_version'] is None
        assert preview['redacted'] and 'DO_NOT_RETAIN' not in str(preview)
        assert not lab.events()
        ingest(lab,'First source.','Input','input',expected_version=None)
        with pytest.raises(ValueError,match='version changed'):
            ingest(lab,'Second source.','Input','input',expected_version=None)
    finally: lab.close()


def test_resuming_partial_source_keeps_version_precondition(tmp_path):
    lab=Lab(tmp_path/'partial.sqlite')
    try:
        text=('Namespaces isolate retrieval. '*20)+' Audit is append only.'
        first=ingest(lab,text,'Architecture','architecture',chunk_size=300,expected_version=None)
        assert not first['complete'] and len(first['receipts'])==1
        preview=update_plan(lab,text,'Architecture','architecture',chunk_size=300)
        assert preview['change']=='resume'
        while not first['complete']:
            first=ingest(lab,text,'Architecture','architecture',chunk_size=300,expected_version=None)
        assert len({r['id'] for r in first['receipts']})==first['total']
        assert lab.verify()['ok']
    finally: lab.close()
