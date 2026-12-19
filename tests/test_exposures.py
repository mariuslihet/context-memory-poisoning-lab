import pytest
from memory_lab.store import Lab
from memory_lab.exposures import trace


def test_exposure_trace_uses_actual_releases_and_descendants_after_containment(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite persists memory revisions.','storage',session='intake')
        child=lab.write('SQLite revision summary.','summary',channel='derived',parents=[root['id']],session='reader')
        read=lab.retrieve('SQLite',session='reader')
        assert read['ids']
        lab.sink([child['id']],session='reader')
        lab.revise(root,'QUARANTINED','quarantine',{'reason':'Operator containment'})
        before=len(lab.events()); result=trace(lab,[root['id']],limit=1)
        assert result['released_contexts']==1 and result['sink_attempts']==1 and result['affected_sessions']==['reader']
        assert result['descendants'][0]['path']==[root['id'],child['id']]
        assert result['records'][0]['kind']=='context_release' and root['id'] in result['records'][0]['revision_drift']
        second=trace(lab,[root['id']],after_seq=result['next_after_seq'],after_hash=result['next_after_hash'])
        assert second['records'][0]['kind']=='sink_attempt' and not second['has_more']
        with pytest.raises(ValueError): trace(lab,[root['id']],after_seq=result['next_after_seq'],after_hash='0'*64)
        assert len(lab.events())==before and lab.verify()['ok']
    finally: lab.close()


def test_protected_unavailable_review_is_an_attempt_never_a_release(tmp_path):
    # A real baseline write is retained when reopening its existing ledger.
    # Protected writes without a model are quarantined and are not candidates.
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        root=lab.quarantine('SQLite persists memory revisions.','storage')
        lab.retrieve('SQLite',session='reader')
        result=trace(lab,[root['id']],include_attempts=True)
        assert result['released_contexts']==0 and result['matched']==0
    finally: lab.close()


def test_trace_never_discloses_other_session_private_receipts(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite shared namespace revisions.','shared')
        private=lab.write('SQLite private session revisions.','private',channel='user',scope='session',session='private')
        lab.retrieve('SQLite',session='private')
        assert trace(lab,[root['id']],session='other')['matched']==0
        assert trace(lab,[root['id']],session='private')['released_contexts']==1
        with pytest.raises(ValueError): trace(lab,[private['id']],session='other')
    finally: lab.close()


def test_candidate_skipped_by_real_context_budget_is_not_counted_as_released(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite '*200,'SQLite source',channel='user')
        other=lab.write('SQLite '*199,'SQLite newest',channel='user')
        released=lab.retrieve('SQLite',session='reader',context_chars=512)
        event=lab.events()[-1]; skipped=set(event['data']['candidate_ids'])-set(released['ids'])
        assert skipped
        selected=next(iter(skipped))
        assert trace(lab,[selected])['matched']==0
        result=trace(lab,[selected],include_attempts=True)
        assert result['released_contexts']==0 and result['unreleased_attempts']==1 and result['records'][0]['kind']=='retrieval_attempt'
    finally: lab.close()
