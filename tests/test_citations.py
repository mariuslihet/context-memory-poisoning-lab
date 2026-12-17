from memory_lab.store import Lab
from memory_lab.citations import verify_citations


def test_quote_must_be_in_released_excerpt_not_just_anywhere_in_record(tmp_path):
    lab=Lab(tmp_path/'quotes.sqlite',mode='baseline')
    try:
        text='Namespace scope isolates retrieval. '+('Additional architecture details. '*80)+' Audit remains append only.'
        lab.write(text,'architecture',channel='user')
        answer=lab.retrieve('Namespace',session='reader',context_chars=512)
        citation=answer['citations'][0]
        quoted={k:citation[k] for k in ('id','revision','sha256')}
        quoted['quote']='Namespace scope isolates retrieval.'
        before=len(lab.events())
        result=verify_citations(lab,answer['receipt'],[quoted],session='reader')
        assert result['valid'] and result['checks'][0]['locations']==[{'start':0,'end':35}]
        quoted['quote']='Audit remains append only.'
        result=verify_citations(lab,answer['receipt'],[quoted],session='reader')
        assert not result['valid'] and 'released excerpt' in str(result['checks'])
        quoted['quote']='Namespace scope isolates retrieval.'; quoted['sha256']='0'*64
        assert not verify_citations(lab,answer['receipt'],[quoted],session='reader')['valid']
        assert len(lab.events())==before
    finally: lab.close()


def test_quotes_fail_after_underlying_context_is_withdrawn(tmp_path):
    lab=Lab(tmp_path/'withdrawn.sqlite',mode='baseline')
    try:
        r=lab.write('SQLite stores revisions.','storage',channel='user')
        answer=lab.retrieve('SQLite',session='reader')
        c=answer['citations'][0]
        quote={k:c[k] for k in ('id','revision','sha256')}|{'quote':'SQLite stores revisions.'}
        assert verify_citations(lab,answer['receipt'],[quote],session='reader')['valid']
        lab.rollback(r['id'])
        assert not verify_citations(lab,answer['receipt'],[quote],session='reader')['valid']
    finally: lab.close()
