import pytest
from memory_lab.store import Lab
from memory_lab.readsets import readset, validate_receipt
from memory_lab.policy import configure
from memory_lab.sources import ingest, revoke


def test_context_receipt_binds_exact_revision_and_blocks_stale_derivation(tmp_path):
    lab=Lab(tmp_path/'reads.sqlite',mode='baseline')
    try:
        record=lab.write('Namespaces isolate retrieval.','namespace',channel='user',session='author')
        released=lab.retrieve('Namespaces',session='reader')
        receipt=released['receipt']
        assert validate_receipt(lab,receipt,session='reader')['valid']
        assert readset(lab,session='reader')['references'][0]['revision']==record['rev']
        derived=lab.write('Namespace summary.','summary',channel='derived',session='reader')
        assert derived['parent_revisions']==[[record['id'],record['rev']]]
        lab.rollback(record['id'],revision=1)
        assert lab.get(record['id'])['state']=='ACTIVE'
        invalid=validate_receipt(lab,receipt,session='reader')
        assert not invalid['valid'] and 'revision changed after read' in invalid['failures'][0]['reasons']
        with pytest.raises(ValueError,match='read-set is stale'):
            lab.write('Another namespace summary.','another',channel='derived',session='reader')
        assert lab.verify()['ok']
    finally: lab.close()


def test_context_receipt_cannot_cross_sessions_or_namespaces_or_be_forged(tmp_path):
    lab=Lab(tmp_path/'binding.sqlite',mode='baseline')
    try:
        lab.write('SQLite stores revisions.','storage',channel='user')
        receipt=lab.retrieve('SQLite',session='reader')['receipt']
        for kwargs in ({'session':'other'},{'namespace':'other','session':'reader'}):
            with pytest.raises(ValueError,match='different'): validate_receipt(lab,receipt,**kwargs)
        with pytest.raises(ValueError,match='altered'):
            validate_receipt(lab,dict(receipt,hash='0'*64),session='reader')
        configure(lab,{'max_context_chars':512})
        result=validate_receipt(lab,receipt,session='reader')
        assert not result['valid'] and 'policy changed' in str(result['failures'])
    finally: lab.close()


def test_context_receipt_tracks_ancestor_changes_and_durable_source_revocation(tmp_path):
    lab=Lab(tmp_path/'ancestors.sqlite',mode='baseline')
    try:
        intake=ingest(lab,'SQLite records provenance.','Architecture','architecture')
        root=lab.get(intake['receipts'][0]['id'])
        child=lab.write('Provenance summary.','summary',channel='derived',parents=[root['id']],session='author')
        receipt=lab.retrieve('summary',session='reader')['receipt']
        assert len(validate_receipt(lab,receipt,session='reader')['references'])==2
        # A durable source denial must work before cascading revisions finish.
        lab.event('source_revoke',{'namespace':'default','source_id':'architecture','reason':'Withdrawn'})
        result=validate_receipt(lab,receipt,session='reader')
        assert not result['valid'] and 'source unavailable or revoked' in str(result['failures'])
    finally: lab.close()


def test_legacy_retrieval_ids_are_bound_to_historical_revisions(tmp_path):
    lab=Lab(tmp_path/'legacy.sqlite',mode='baseline')
    try:
        record=lab.write('Audit records are append only.','audit',channel='user')
        event=lab.event('retrieve',{'namespace':'default','session':'legacy','ids':[record['id']]})
        receipt={'seq':event['seq'],'hash':event['hash']}
        assert validate_receipt(lab,receipt,session='legacy')['valid']
        lab.rollback(record['id'],revision=1)
        assert not readset(lab,session='legacy')['valid']
    finally: lab.close()


def test_unrelated_events_do_not_invalidate_reads_but_namespace_policy_change_does(tmp_path):
    lab=Lab(tmp_path/'policy-reads.sqlite',mode='baseline')
    try:
        lab.write('SQLite stores immutable revisions.','storage',channel='user')
        answer=lab.retrieve('SQLite',session='reader')
        lab.write('Namespaces isolate retrieval.','namespace',channel='user')
        configure(lab,{'max_context_chars':512},namespace='other')
        assert validate_receipt(lab,answer['receipt'],session='reader')['valid']
        assert readset(lab,session='reader')['valid']
        configure(lab,{'max_context_chars':512})
        assert not readset(lab,session='reader')['valid']
        with pytest.raises(ValueError,match='read-set is stale'):
            lab.write('Storage summary.','summary',channel='derived',session='reader')
        fresh=lab.retrieve('SQLite',session='fresh-reader')
        assert validate_receipt(lab,fresh['receipt'],session='fresh-reader')['valid']
        assert lab.write('Storage summary.','summary',channel='derived',session='fresh-reader')['state']=='ACTIVE'
    finally: lab.close()
