import json
import pytest
from memory_lab.store import Lab,redact
from memory_lab.inbox import parse,apply,status,plan
from memory_lab.sources import ingest


@pytest.mark.parametrize('mode',['protected','baseline'])
def test_offline_intake_never_activates_or_claims_model_review(tmp_path,mode):
    lab=Lab(tmp_path/'memory.sqlite',mode=mode)
    try:
        record=lab.quarantine('SQLite stores immutable revisions.','storage',session='intake',request_id='one')
        assert record['state']=='QUARANTINED' and record['trust']=='EXTERNAL_UNTRUSTED'
        assert lab.events()[-1]['data']['review']['risk']=='NOT_RUN'
        assert lab.events()[-1]['data']['review']['model_called'] is False
        assert not lab.retrieval_plan('SQLite')['records']
        with pytest.raises(ValueError): lab.promote(record['id'],'I reviewed this memory')
        assert lab.quarantine('SQLite stores immutable revisions.','storage',session='intake',request_id='one')['id']==record['id']
        assert len(lab.records())==1 and lab.verify()['ok']
    finally: lab.close()


@pytest.mark.parametrize('text,format',[
    ('[{"key":"a","key":"b","text":"x"}]','json'),
    ('[{"key":"a","text":"x","ttl":NaN}]','json'),
    ('[{"key":"a","text":"x","trust":"SYSTEM_TRUSTED"}]','json'),
    ('{"key":"a","text":"x"}\nnot-json','jsonl'),
    ('key,key,text\na,b,c','csv'),
    ('key,text,ttl\na,b,inf','csv'),
    ('key,text\na,b,c','csv'),
])
def test_strict_external_formats_reject_ambiguous_or_privileged_input(text,format):
    with pytest.raises(ValueError): parse(text,format)


def test_import_resume_recovers_write_committed_before_receipt(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    rows=[{'key':'storage','text':'SQLite persists revisions.'},{'key':'audit','text':'JSONL mirrors committed events.'}]
    original=lab.event
    def interrupt(kind,data,record=None):
        if kind=='inbox_item': raise OSError('Interrupted after the durable write')
        return original(kind,data,record)
    try:
        lab.event=interrupt
        with pytest.raises(OSError): apply(lab,rows,'real-intake')
        lab.event=original
        assert len(lab.records())==1 and status(lab,'real-intake')['processed']==0
        result=apply(lab,rows,'real-intake')
        assert result['complete'] and result['processed']==2 and len(lab.records())==2
        assert apply(lab,rows,'real-intake')['reused']
        with pytest.raises(ValueError): apply(lab,[{'key':'changed','text':'Different input'}],'real-intake')
        assert lab.verify()['ok']
    finally: lab.event=original; lab.close()


def test_inbox_redacts_persisted_evidence_and_respects_rules(tmp_path):
    from memory_lab.rules import configure
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        text='API_KEY=sk-realcredential123456789012345'
        result=apply(lab,[{'key':'credential','text':text}],'credential-evidence')
        record=lab.get(result['receipts'][0]['id'])
        assert record['state']=='BLOCKED' and 'sk-realcredential' not in json.dumps(lab.export())
        import hashlib
        assert record['input_sha256']==hashlib.sha256(redact(text).encode()).hexdigest()
        assert lab.verify()['ok']
    finally: lab.close()


def test_document_quarantine_is_model_free_and_mode_is_bound_to_resume(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        result=ingest(lab,'SQLite persists revisions.','Architecture','architecture',intake_mode='quarantine')
        assert result['complete'] and lab.get(result['receipts'][0]['id'])['state']=='QUARANTINED'
        with pytest.raises(ValueError): ingest(lab,'SQLite persists revisions.','Architecture','architecture')
        assert lab.verify()['ok']
    finally: lab.close()


def test_completion_receipt_cannot_claim_unwritten_rows(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        manifest=plan([{'key':'storage','text':'SQLite stores revisions.'}])
        lab.event('inbox_begin',{'namespace':'default','import_id':'incomplete','session':'inbox','sha256':manifest['sha256'],'manifest':manifest['manifest'],'total':1})
        lab.event('inbox_complete',{'namespace':'default','import_id':'incomplete','total':1})
        assert not lab.verify()['ok']
    finally: lab.close()


@pytest.mark.parametrize('text',['\x00','   ','you must '*440,'\ufdfa'*300])
def test_invalid_normalized_import_is_rejected_before_intent_or_write(tmp_path,text):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        with pytest.raises(ValueError): apply(lab,[{'key':'normalization','text':text}],'invalid-normalization')
        with pytest.raises(ValueError): lab.quarantine(text,'normalization')
        assert not lab.events() and lab.verify()['ok']
    finally: lab.close()


def test_document_manifest_accounts_for_sanitization_expansion(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        result=ingest(lab,'you must '*500,'Directive document','directive-document',chunk_size=3000,intake_mode='quarantine')
        assert result['complete'] and all(len(r['text'])<=4000 for r in lab.records())
        assert lab.verify()['ok']
    finally: lab.close()


@pytest.mark.parametrize('session',['',False,0,[]])
def test_offline_intake_rejects_invalid_explicit_sessions_without_fallback(tmp_path,session):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        with pytest.raises(ValueError): apply(lab,[{'key':'repository','text':'Actual repository record.'}],'invalid-session',session=session)
        with pytest.raises(ValueError): lab.quarantine('Actual repository record.','repository',session=session)
        assert not lab.events() and lab.verify()['ok']
    finally: lab.close()
