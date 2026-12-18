"""Bounded, scoped change feed for local agent and backup integrations."""
from .store import identifier

CONTROL_FIELDS={
    'source_begin':('source_id','version','chunks'),
    'source_complete':('source_id','version','chunks'),
    'source_revoke':('source_id',),
    'session_open':('session',), 'session_close':('session',), 'session_forget':('session',),
    'policy_change':('revision','config','config_sha256'),
    'namespace_hold':('revision','blocked'),
    'rules_change':('revision','sha256'),
    'lifetime_begin':('batch',), 'lifetime_complete':('batch','changed'),
    'document_denied':('source_id','version','rules_revision','matches'),
    'bulk_begin':('batch','action'), 'bulk_complete':('batch','action','changed'),
}


def changes(lab, namespace='default', session=None, cursor=None, limit=100, include_content=False):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=500: raise ValueError('Change page limit must be 1-500')
    if not isinstance(include_content,bool): raise ValueError('include_content must be boolean')
    events=lab.events(); after=0
    if cursor is not None:
        if not isinstance(cursor,dict) or set(cursor)!={'seq','hash','namespace','session'}: raise ValueError('Invalid change cursor')
        if cursor['namespace']!=namespace or cursor['session']!=session: raise ValueError('Change cursor belongs to a different namespace or session')
        after=cursor['seq']
        if isinstance(after,bool) or not isinstance(after,int) or not 0<=after<=len(events): raise ValueError('Change cursor is beyond the available ledger')
        expected=events[after-1]['hash'] if after else '0'*64
        if cursor['hash']!=expected: raise ValueError('Change cursor no longer matches the ledger history')
    output=[]; scanned=0; position=after
    for event in events[after:after+2000]:
        position=event['seq']; scanned+=1
        base={k:event[k] for k in ('seq','hash','kind','time')}
        r=event.get('revision'); data=event['data']
        if r and r['namespace']==namespace and (r['scope']=='namespace' or r['session']==session):
            fields=('id','rev','sha256','blake3','state','trust','taints','parents','parent_revisions','scope','session','created','expires')
            base['record']={k:r[k] for k in fields}
            if r.get('source'): base['record']['source']=r['source']
            if include_content: base['record'].update(key=r['key'],text=r['text'])
            output.append(base)
        elif not r and event['kind'] in CONTROL_FIELDS and data.get('namespace')==namespace:
            # Session lifecycle metadata is visible only to that session.
            if event['kind'].startswith('session_') and data.get('session')!=session: continue
            base['data']={k:data[k] for k in CONTROL_FIELDS[event['kind']] if k in data}
            output.append(base)
        if len(output)>=limit: break
    next_cursor={'seq':position,'hash':events[position-1]['hash'] if position else '0'*64,'namespace':namespace,'session':session}
    return {'changes':output,'cursor':next_cursor,'has_more':position<len(events),'scanned':scanned,'model_called':False,'persisted':False,
            'note':'Audit/synchronization data, not approved model context. Cursor hashes bind an existing ledger prefix and do not authenticate a remote server.'}
