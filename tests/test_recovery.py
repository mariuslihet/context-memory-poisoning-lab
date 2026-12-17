import pytest
from memory_lab.store import Lab
from memory_lab.recovery import audit_plan, audit_reconcile


@pytest.mark.parametrize('partial',[False,True])
def test_missing_audit_tail_is_recovered_without_changing_original_events(tmp_path,partial):
    lab=Lab(tmp_path/'tail.sqlite',mode='baseline')
    try:
        lab.write('SQLite stores revisions.','storage',channel='user')
        lab.write('JSONL stores audit events.','audit',channel='user')
        events=lab.events()
        original=lab.log.read_bytes()
        lines=original.splitlines(keepends=True)
        missing=lines[0]+(lines[1][:57] if partial else b'')
        lab.log.write_bytes(missing)
        assert not lab.verify()['ok']
        plan=audit_plan(lab)
        assert plan['required'] and plan['complete_jsonl_events']==1
        result=audit_reconcile(lab,plan['head'],plan['original_sha256'])
        assert result['repaired'] and result['integrity']['ok']
        from pathlib import Path
        assert Path(result['backup']).read_bytes()==missing
        assert lab.events()[:-1]==events
        plan=audit_plan(lab)
        assert not plan['required']
        assert not audit_reconcile(lab,plan['head'],plan['original_sha256'])['repaired']
    finally: lab.close()


def test_recovery_refuses_conflicting_log_or_corrupt_sqlite(tmp_path):
    lab=Lab(tmp_path/'conflict.sqlite')
    try:
        lab.write('Bounded context.','context')
        original=lab.log.read_bytes()
        lab.log.write_bytes(original.replace(b'Bounded',b'Changed'))
        with pytest.raises(ValueError,match='exact prefix'): audit_plan(lab)
        lab.log.write_bytes(original)
        lab.db.execute("UPDATE revisions SET record='{}'"); lab.db.commit()
        with pytest.raises(ValueError,match='SQLite ledger failed'): audit_plan(lab)
    finally: lab.close()


def test_recovery_requires_unchanged_preview_and_preserves_noop(tmp_path):
    lab=Lab(tmp_path/'stale.sqlite')
    try:
        lab.write('Session boundaries.','session')
        plan=audit_plan(lab)
        lab.write('Namespace boundaries.','namespace')
        with pytest.raises(ValueError,match='changed'): audit_reconcile(lab,plan['head'],plan['original_sha256'])
        lab.log.write_bytes(b'')
        plan=audit_plan(lab)
        lab.log.write_bytes(b'{')
        with pytest.raises(ValueError,match='changed'): audit_reconcile(lab,plan['head'],plan['original_sha256'])
    finally: lab.close()
