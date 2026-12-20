import pytest
from memory_lab.store import Lab
from memory_lab.holds import get, configure
from memory_lab.readsets import validate_receipt
from memory_lab.sources import ingest


def test_hold_blocks_operations_before_review_and_release_invalidates_old_context(tmp_path):
    path=tmp_path/'held.sqlite'; lab=Lab(path,mode='baseline')
    try:
        record=lab.write('SQLite stores immutable revisions.','storage',channel='user',session='writer',request_id='first')
        answer=lab.retrieve('SQLite',session='reader')
        hold=configure(lab,['read','write','sink'],'Investigating memory integrity',0)
        assert hold['revision']==1
        count=len(lab.events())
        for action in (lambda:lab.retrieve('SQLite',session='reader'),lambda:lab.write('New fact.','new'),lambda:lab.sink([record['id']]),lambda:ingest(lab,'New input.','Notes','notes'),lambda:lab.write('SQLite stores immutable revisions.','storage',channel='user',session='writer',request_id='first')):
            with pytest.raises(ValueError,match='on hold'): action()
        assert len(lab.events())==count
        assert not lab.retrieval_plan('SQLite')['records']
        assert not validate_receipt(lab,answer['receipt'],session='reader')['valid']
        with pytest.raises(ValueError,match='revision changed'): configure(lab,[],'Release',0)
    finally: lab.close()
    lab=Lab(path,mode='baseline')
    try:
        assert get(lab)['blocked']==['read','sink','write']
        configure(lab,[],'Investigation completed',1)
        assert not validate_receipt(lab,answer['receipt'],session='reader')['valid']
        assert lab.retrieve('SQLite',session='fresh')['receipt']
        assert lab.verify()['ok']
    finally: lab.close()


def test_hold_is_scoped_and_investigation_remains_available(tmp_path):
    lab=Lab(tmp_path/'scoped.sqlite')
    try:
        configure(lab,['write'],'Pause intake',0,'alpha')
        assert lab.preflight(text='Namespace evidence.',key='namespace',namespace='beta')['provisional']
        assert get(lab,'alpha')['revision']==1
        assert configure(lab,['write'],'Same hold',1,'alpha')['revision']==1
        with pytest.raises(ValueError): configure(lab,['shell'],'Invalid',1,'alpha')
    finally: lab.close()


def test_read_hold_prevents_advisory_model_reinspection_without_a_receipt(tmp_path):
    from memory_lab.capabilities import reinspect
    from pathlib import Path
    lab=Lab(tmp_path/'reinspection.sqlite')
    try:
        text=(Path(__file__).parents[1]/'README.md').read_text(encoding='utf-8').splitlines()[4]
        record=lab.quarantine(text,'repository')
        configure(lab,['read'],'Pause model-facing reads',0)
        before=len(lab.events())
        with pytest.raises(ValueError,match='on hold'): reinspect(lab,record['id'])
        assert len(lab.events())==before and lab.metrics()['gpu_reviews']==0 and lab.verify()['ok']
    finally: lab.close()
