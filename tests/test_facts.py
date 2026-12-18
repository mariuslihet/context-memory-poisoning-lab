import pytest
from memory_lab.store import Lab
from memory_lab.facts import state
from memory_lab.rules import configure


def test_conditional_fact_write_rejects_stale_value_but_allows_idempotent_retry(tmp_path):
    lab=Lab(tmp_path/'facts.sqlite',mode='baseline')
    try:
        token=state(lab,'storage')
        record=lab.write('SQLite stores immutable revisions.','storage',channel='user',session='writer',request_id='first',expected_etag=token['etag'])
        assert lab.events()[-1]['data']['conditions']=={'expected_etag':token['etag']}
        assert lab.write('SQLite stores immutable revisions.','storage',channel='user',session='writer',request_id='first',expected_etag=token['etag'])['id']==record['id']
        count=len(lab.events())
        with pytest.raises(ValueError,match='Fact set changed'):
            lab.write('Changed storage.','storage',channel='user',expected_etag=token['etag'])
        assert len(lab.events())==count
        token=state(lab,'STORAGE')
        lab.write('Namespace context.','namespace',channel='user')
        assert state(lab,'storage')['etag']==token['etag']
        with pytest.raises(ValueError,match='Ledger changed'):
            lab.write('Updated storage.','storage',channel='user',expected_head=token['head'])
        configure(lab,[],0) # no-op does not invalidate a fact token
        assert state(lab,'storage')['etag']==token['etag']
    finally: lab.close()


def test_session_fact_tokens_do_not_expose_other_sessions_and_bind_control_changes(tmp_path):
    from memory_lab.holds import configure as hold
    lab=Lab(tmp_path/'private.sqlite',mode='baseline')
    try:
        lab.write('Private fact.','fact',channel='user',scope='session',session='private')
        assert not state(lab,'fact',session='reader',scope='session')['records']
        token=state(lab,'fact',session='private',scope='session')
        hold(lab,['sink'],'Review marker access',0)
        assert state(lab,'fact',session='private',scope='session')['etag']!=token['etag']
        with pytest.raises(ValueError): state(lab,'fact',scope='session')
    finally: lab.close()
