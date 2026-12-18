import copy
import hashlib
import pytest
from blake3 import blake3
from memory_lab.store import Lab,digest
from memory_lab.gpu import canonical
from memory_lab.capabilities import evidence,verify_evidence


@pytest.mark.parametrize('changed',[
    {'data':[]},{'kind':None},{'seq':True},{'time':float('nan')},{'revision':{}},
])
def test_hash_valid_malformed_event_envelopes_fail_both_verifiers(tmp_path,changed):
    lab=Lab(tmp_path/'envelope.sqlite')
    try:
        lab.event('diagnostic',{'operation':'actual audit envelope test'})
        packet=evidence(lab); event={**lab.events()[0],**changed}
        event['hash']=digest({k:v for k,v in event.items() if k!='hash'})
        lab.db.execute('UPDATE events SET event=? WHERE seq=1',(canonical(event),)); lab.db.commit()
        lab.log.write_text(canonical(event)+'\n',encoding='utf-8')
        assert not lab.verify()['ok']
        packet['payload']['events']=[event]; packet['payload']['head']=event['hash']
        raw=canonical(packet['payload']).encode(); packet['sha256']=hashlib.sha256(raw).hexdigest(); packet['blake3']=blake3(raw).hexdigest()
        assert not verify_evidence(packet)['ok']
    finally: lab.close()
