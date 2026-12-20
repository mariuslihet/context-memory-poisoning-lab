from pathlib import Path
import copy
import pytest
from memory_lab.store import Lab
from memory_lab.capsules import create
from memory_lab.exchange import plan,apply,status,check,history
from memory_lab.inbox import history as inbox_history,apply as inbox_apply
from memory_lab.changes import changes

ROOT=Path(__file__).parents[1]


def packet(tmp_path,private=False):
    source=Lab(tmp_path/'origin.sqlite',mode='baseline')
    try:
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        record=source.write(text,'repository',channel='user',session='origin',scope='session' if private else 'namespace')
        return create(source,[record['id']],session='origin' if private else None),record
    finally: source.close()


def test_packet_intake_preserves_real_origin_but_never_copies_trust_or_state(tmp_path):
    bundle,original=packet(tmp_path); lab=Lab(tmp_path/'destination.sqlite')
    try:
        preview=plan(lab,bundle,session='reviewer')
        result=apply(lab,bundle,'actual-packet',session='reviewer',expected_manifest=preview['sha256'],expected_head=preview['head'])
        assert result['complete'] and result['processed']==1
        local=lab.get(result['mappings'][0]['local']['id'])
        assert local['trust']=='EXTERNAL_UNTRUSTED' and local['state']=='QUARANTINED' and local['scope']=='session'
        assert result['mappings'][0]['origin']['sha256']==original['sha256'] and not local['parents']
        assert check(lab,bundle,'actual-packet',session='reviewer')['ok']
        assert apply(lab,bundle,'actual-packet',session='reviewer',expected_manifest=preview['sha256'])['reused']
        assert not history(lab,session='other') and not inbox_history(lab,session='other')
        assert 'actual-packet' not in str(changes(lab,session='other'))
        assert lab.verify()['ok'] and lab.metrics()['gpu_reviews']==0
    finally: lab.close()


def test_private_packet_cannot_be_broadened_and_invalid_packet_has_no_side_effect(tmp_path):
    bundle,_=packet(tmp_path,private=True); lab=Lab(tmp_path/'destination.sqlite')
    try:
        with pytest.raises(ValueError): apply(lab,bundle,'private',scope='namespace')
        changed=copy.deepcopy(bundle); changed['payload']['revisions'][0]['text']='Changed evidence'
        with pytest.raises(ValueError): apply(lab,changed,'changed',session='reviewer')
        assert not lab.events()
        assert apply(lab,bundle,'private',session='reviewer')['complete'] and lab.verify()['ok']
    finally: lab.close()


def test_exchange_recovers_after_completed_inbox_before_exchange_receipt(tmp_path):
    bundle,_=packet(tmp_path); lab=Lab(tmp_path/'destination.sqlite'); original=lab.event
    def interrupt(kind,data,record=None):
        if kind=='exchange_complete': raise OSError('Interrupted at exchange receipt')
        return original(kind,data,record)
    try:
        lab.event=interrupt
        with pytest.raises(OSError): apply(lab,bundle,'interrupted',session='reviewer')
        lab.event=original
        assert not status(lab,'interrupted',session='reviewer')['complete'] and len(lab.records())==1
        assert apply(lab,bundle,'interrupted',session='reviewer')['complete'] and len(lab.records())==1 and lab.verify()['ok']
    finally: lab.event=original; lab.close()


def test_private_inbox_identity_cannot_be_reused_through_another_visibility(tmp_path):
    lab=Lab(tmp_path/'private.sqlite')
    rows=[{'key':'repository','text':(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]}]
    try:
        assert inbox_apply(lab,rows,'private',session='one',scope='session')['complete']
        before=len(lab.events())
        with pytest.raises(ValueError): inbox_apply(lab,rows,'private',session='two',scope='session')
        assert not inbox_history(lab,session='two') and len(lab.events())==before and lab.verify()['ok']
    finally: lab.close()


def test_packet_intake_does_not_adopt_an_unrelated_reserved_inbox(tmp_path):
    from memory_lab.store import digest
    from memory_lab.exchange import _prepare
    bundle,_=packet(tmp_path); lab=Lab(tmp_path/'destination.sqlite')
    try:
        rows,_,_=_prepare(bundle,'default','reviewer','session')
        import_id='exchange-'+digest({'namespace':'default','exchange_id':'occupied'})[:48]
        inbox_apply(lab,rows,import_id,session='reviewer',scope='session')
        before=len(lab.events())
        with pytest.raises(ValueError): apply(lab,bundle,'occupied',session='reviewer')
        assert len(lab.events())==before and not history(lab,session='reviewer') and lab.verify()['ok']
    finally: lab.close()
