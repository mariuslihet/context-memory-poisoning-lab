"""Check quoted evidence against exact excerpts actually released by the app."""
from .readsets import validate_receipt


def verify_citations(lab, receipt, citations, namespace='default', session=None):
    release=validate_receipt(lab,receipt,namespace,session)
    if not isinstance(citations,list) or not 1<=len(citations)<=32:
        raise ValueError('Supply 1-32 citations')
    event=next(e for e in lab.events() if e['seq']==receipt['seq'])
    issued=event['data'].get('citations')
    if issued is None:
        raise ValueError('This older release has no stored excerpt evidence; retrieve context again')
    checks=[]
    for index,citation in enumerate(citations,1):
        if not isinstance(citation,dict) or set(citation)!={'id','revision','sha256','quote'}:
            raise ValueError('Each citation requires id, revision, sha256 and quote')
        if not isinstance(citation['id'],str) or not isinstance(citation['sha256'],str) or isinstance(citation['revision'],bool) or not isinstance(citation['revision'],int):
            raise ValueError('Invalid citation reference')
        quote=citation['quote']
        if not isinstance(quote,str) or not quote.strip() or len(quote)>4000:
            raise ValueError('Citation quotes must contain 1-4000 characters')
        match=next((c for c in issued if all(c[k]==citation[k] for k in ('id','revision','sha256'))),None)
        offsets=[]
        if match:
            position=0
            while True:
                position=match['excerpt'].find(quote,position)
                if position<0: break
                offsets.append({'start':match['excerpt_start']+position,'end':match['excerpt_start']+position+len(quote)})
                position+=len(quote)
        reasons=[]
        if not match: reasons.append('Reference was not released in this context')
        elif not offsets: reasons.append('Quote is not an exact part of the released excerpt')
        if not release['valid']: reasons.append('Context receipt is no longer valid')
        # Return locations, never echo untrusted submitted quotes into receipts.
        checks.append({'index':index,'id':citation['id'],'valid':not reasons,'locations':offsets,'reasons':reasons})
    return {'valid':release['valid'] and all(c['valid'] for c in checks),'receipt':receipt,'checks':checks,'context_failures':release['failures'],'model_called':False,'persisted':False,
            'note':'Verifies exact quoted evidence and current eligibility, not the truth of an answer or semantic entailment.'}
