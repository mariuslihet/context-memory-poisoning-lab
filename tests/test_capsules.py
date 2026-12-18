import copy
import secrets
import pytest
from memory_lab.store import Lab
from memory_lab.capsules import create,verify,attest,check_local,_digests
from memory_lab.sources import ingest,revoke
from memory_lab.sessions import open_session


def test_selective_capsule_preserves_exact_parent_revisions_and_current_revocation(tmp_path):
    lab=Lab(tmp_path/'capsule.sqlite',mode='baseline')
    try:
        open_session(lab,session='author')
        intake=ingest(lab,'SQLite records provenance.','Architecture','architecture')
        root=intake['receipts'][0]['id']
        child=lab.write('Provenance summary.','summary',channel='derived',parents=[root],session='author')
        unrelated=lab.write('Private unrelated text.','private',channel='user',session='private',scope='session')
        revoke(lab,'architecture','Withdrawn')
        bundle=create(lab,[child['id']],session='reader')
        assert verify(bundle)['ok'] and check_local(lab,bundle)['ok']
        assert check_local(lab,bundle)['at_current_head']
        assert unrelated['id'] not in str(bundle) and 'Private unrelated text' not in str(bundle)
        refs={(r['id'],r['rev']) for r in bundle['payload']['revisions']}
        assert (root,1) in refs and (root,2) in refs
        assert bundle['payload']['controls']['sources'][0]['revoked']
        with pytest.raises(ValueError,match='visibility'): create(lab,[unrelated['id']],session='reader')
        lab.write('Additional observation.','additional',channel='user')
        assert check_local(lab,bundle)['ledger_extended']
        assert not check_local(lab,bundle)['at_current_head']
    finally: lab.close()


def test_capsule_authentication_and_tamper_detection(tmp_path):
    lab=Lab(tmp_path/'auth.sqlite')
    try:
        record=lab.write('SQLite stores immutable revisions.','storage')
        key=secrets.token_bytes(32); bundle=attest(create(lab,[record['id']]),key)
        assert verify(bundle,key)['authenticated'] is True
        assert verify(bundle)['authenticated'] is None
        assert not verify(bundle,secrets.token_bytes(32))['ok']
        changed=copy.deepcopy(bundle); changed['payload']['revisions'][0]['text']='Changed text'
        assert not verify(changed)['ok']
        changed=copy.deepcopy(bundle); changed['payload']['controls']['hold']['blocked']=['read']
        changed['payload']['controls']['hold']['revision']=1
        changed.update(_digests(changed['payload'])); changed.pop('attestation')
        assert verify(changed)['ok'] and not check_local(lab,changed)['ok']
    finally: lab.close()


def test_capsule_rejects_unrelated_or_out_of_scope_records_even_with_new_bundle_hash(tmp_path):
    lab=Lab(tmp_path/'scope.sqlite',mode='baseline')
    try:
        record=lab.write('Namespace context.','namespace',channel='user')
        extra=lab.write('Unrelated context.','extra',channel='user')
        bundle=create(lab,[record['id']])
        bundle['payload']['revisions'].append(extra); bundle.update(_digests(bundle['payload']))
        assert not verify(bundle)['ok']
    finally: lab.close()


def test_capsule_rejects_cyclic_parent_claims_with_valid_record_and_packet_hashes(tmp_path):
    from memory_lab.store import stamp,record_schema
    lab=Lab(tmp_path/'cycle.sqlite',mode='baseline')
    try:
        first=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        second=lab.write('JSONL mirrors audit history.','audit',channel='user')
        bundle=create(lab,[first['id']])
        deadline=min(first['expires'],second['expires'])
        a=stamp({**first,'parents':[second['id']],'parent_revisions':[[second['id'],1]],'expires':deadline})
        b=stamp({**second,'parents':[first['id']],'parent_revisions':[[first['id'],1]],'expires':deadline})
        assert record_schema(a) and record_schema(b)
        bundle['payload']['revisions']=[a,b]
        bundle['payload']['current']=[[a['id'],1],[b['id'],1]]
        bundle.update(_digests(bundle['payload']))
        result=verify(bundle)
        assert not result['ok'] and 'cycle' in str(result['errors'])
    finally: lab.close()


@pytest.mark.parametrize('field,value',[
    ('captured',float('nan')),('sequence',True),('current',[]),('selected',[[[],1]]),
    ('revisions',[None]),('controls',{'extra':'data'}),
])
def test_capsule_malformed_fields_fail_closed_without_exceptions(tmp_path,field,value):
    lab=Lab(tmp_path/'malformed.sqlite')
    try:
        record=lab.write('SQLite stores immutable revisions.','storage')
        bundle=create(lab,[record['id']]); bundle['payload'][field]=value
        bundle.update(_digests(bundle['payload']))
        assert not verify(bundle)['ok']
    finally: lab.close()
