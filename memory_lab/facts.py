"""Optimistic fact-set tokens for integrations updating real stored memories."""
from .store import identifier, fact_key, digest

CONTROL_PREFIXES=('source_','session_','lifetime_','bulk_')
CONTROL_KINDS={'policy_change','rules_change','namespace_hold'}


def state(lab, key, namespace='default', session=None, scope='namespace'):
    lab.require_integrity(); identifier(key,'fact key'); identifier(namespace,'namespace')
    if scope not in {'namespace','session'}: raise ValueError('Invalid fact scope')
    if session is not None: identifier(session,'session')
    if scope=='session' and session is None: raise ValueError('Session fact tokens require an explicit session')
    records=[r for r in lab.records() if r['namespace']==namespace and r['scope']==scope and (scope=='namespace' or r['session']==session) and fact_key(r['key'])==fact_key(key)]
    if len(records)>500: raise ValueError('Fact set exceeds 500 memories')
    control=next((e for e in reversed(lab.events()) if e['data'].get('namespace')==namespace and (e['kind'] in CONTROL_KINDS or e['kind'].startswith(CONTROL_PREFIXES))),None)
    basis={'namespace':namespace,'scope':scope,'session':session if scope=='session' else None,'key':fact_key(key),
           'revisions':sorted([[r['id'],r['rev'],r['sha256']] for r in records]),'control_hash':control['hash'] if control else None}
    return {'namespace':namespace,'scope':scope,'session':basis['session'],'key':basis['key'],'etag':digest(basis),'head':lab.verify()['head'],
            'records':[{k:r[k] for k in ('id','rev','sha256','text','state','trust','expires')} for r in records],
            'model_called':False,'persisted':False,'note':'Current stored fact set, including inactive records. This is not approved answer context. Namespace control changes also invalidate the token.'}


def check(lab, key, namespace, session, scope, expected_head=None, expected_etag=None):
    import re
    for token in (expected_head,expected_etag):
        if token is not None and (not isinstance(token,str) or not re.fullmatch('[a-f0-9]{64}',token)): raise ValueError('Write condition must be a SHA-256 token')
    if expected_head is not None and lab.verify()['head']!=expected_head: raise ValueError('Ledger changed; refresh the write condition')
    if expected_etag is not None and state(lab,key,namespace,session,scope)['etag']!=expected_etag: raise ValueError('Fact set changed; refresh its token before writing')
