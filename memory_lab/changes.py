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
    'inbox_begin':('import_id','total','sha256'), 'inbox_item':('import_id','index','id','rev','sha256','state'), 'inbox_complete':('import_id','total'),
    'incident_open':('case_id','revision'), 'incident_update':('case_id','revision','status'),
    'cascade_complete':('operation','intent_seq','intent_hash','changed'),
    'corpus_begin':('corpus_id','sha256'), 'corpus_document':('corpus_id','index','source_id','version','chunks'), 'corpus_complete':('corpus_id','total'),
    'exchange_begin':('exchange_id','manifest'), 'exchange_complete':('exchange_id','import_id','total'),
    'controls_begin':('deployment_id','sha256'), 'controls_step':('deployment_id','index','name','state_sha256'), 'controls_complete':('deployment_id','sha256'), 'controls_abandon':('deployment_id',),
    'rule_test':('sha256','rules_sha256','passed'),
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
    case_sessions={(e['data']['namespace'],e['data']['case_id']):e['data']['session'] for e in events if e['kind']=='incident_open'}
    private_inboxes={(e['data']['namespace'],e['data']['import_id']):e['data']['session'] for e in events if e['kind']=='inbox_begin' and e['data'].get('scope')=='session'}
    private_exchanges={(e['data']['namespace'],e['data']['exchange_id']):e['data']['session'] for e in events if e['kind']=='exchange_begin' and e['data']['scope']=='session'}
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
            if event['kind'].startswith('inbox_') and (namespace,data.get('import_id')) in private_inboxes and private_inboxes[(namespace,data['import_id'])]!=session: continue
            if event['kind'].startswith('exchange_') and (namespace,data.get('exchange_id')) in private_exchanges and private_exchanges[(namespace,data['exchange_id'])]!=session: continue
            if event['kind']=='rule_test' and data.get('session') is not None and data['session']!=session: continue
            if event['kind'].startswith('incident_'):
                private=case_sessions.get((namespace,data.get('case_id')))
                if private is not None and private!=session: continue
            base['data']={k:data[k] for k in CONTROL_FIELDS[event['kind']] if k in data}
            output.append(base)
        if len(output)>=limit: break
    next_cursor={'seq':position,'hash':events[position-1]['hash'] if position else '0'*64,'namespace':namespace,'session':session}
    return {'changes':output,'cursor':next_cursor,'has_more':position<len(events),'scanned':scanned,'model_called':False,'persisted':False,
            'note':'Audit/synchronization data, not approved model context. Cursor hashes bind an existing ledger prefix and do not authenticate a remote server.'}
