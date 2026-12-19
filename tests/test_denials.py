import pytest
from memory_lab.store import Lab
from memory_lab.sources import ingest,revoke
from memory_lab.sessions import forget_session
from memory_lab.denials import source_plan,session_plan


def test_source_revoke_plan_binds_actual_descendants_and_rejects_stale_head(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        imported=ingest(lab,'SQLite persists source revisions.','Source','source')
        mid=imported['receipts'][0]['id']
        child=lab.write('SQLite source summary.','summary',channel='derived',parents=[mid])
        lab.revise(lab.get(mid),'ACTIVE','review_note',{'note':'Exercise latest-revision ordering'})
        before=len(lab.events()); plan=source_plan(lab,'source')
        assert set(plan['affected'])=={mid,child['id']} and len(lab.events())==before
        lab.write('An unrelated record.','unrelated',channel='user')
        with pytest.raises(ValueError): revoke(lab,'source','Stale review',expected_head=plan['head'])
        assert not source_plan(lab,'source')['already_denied']
        current=source_plan(lab,'source')
        assert revoke(lab,'source','Operator revocation',expected_head=current['head'])['revoked']
        assert source_plan(lab,'source')['already_denied'] and lab.verify()['ok']
    finally: lab.close()


def test_session_forget_plan_and_planned_intent_semantics(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        record=lab.quarantine('SQLite persists session revisions.','session',session='intake')
        plan=session_plan(lab,'intake')
        assert plan['targets'][0]['sha256']==record['sha256']
        with pytest.raises(ValueError): forget_session(lab,'intake','Stale review',expected_head='0'*64)
        assert forget_session(lab,'intake','Operator forgetting',expected_head=plan['head'])['status']=='FORGOTTEN'
        assert lab.verify()['ok']
    finally: lab.close()


def test_hash_valid_planned_deny_cannot_omit_actual_targets(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        lab.quarantine('SQLite persists session revisions.','session',session='intake')
        lab.event('session_forget',{'namespace':'default','session':'intake','reason':'Invalid incomplete plan','affected':[],'targets':[],'plan_version':1})
        assert not lab.verify()['ok']
    finally: lab.close()
