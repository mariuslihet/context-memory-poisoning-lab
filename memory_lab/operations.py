"""Recover restrictive maintenance after interrupted cascades, without inference."""
from .store import identifier


def _closure(records,roots):
    affected=set(roots)
    if len(affected)>500: raise ValueError('Recovery impact exceeds 500 memories')
    while True:
        children={r['id'] for r in records if affected.intersection(r['parents'])}
        if children<=affected: return affected
        affected|=children
        if len(affected)>500: raise ValueError('Recovery impact exceeds 500 memories')


def _items(lab,namespace):
    records=lab.records(); current={r['id']:r for r in records}; result=[]
    for event in lab.events():
        data=event['data']; kind=event['kind']
        if data.get('namespace')!=namespace or kind not in {'source_revoke','session_forget'}: continue
        roots={r['id'] for r in records if r['namespace']==namespace and (r.get('source',{}).get('id')==data['source_id'] if kind=='source_revoke' else r['session']==data['session'])}
        affected=_closure(records,roots)
        accepted={'REVOKED','FORGOTTEN'} if kind=='source_revoke' else {'FORGOTTEN'}
        pending=[mid for mid in sorted(affected) if current[mid]['state'] not in accepted]
        result.append({'operation':kind+':'+str(event['seq']),'kind':kind,'namespace':namespace,'intent_seq':event['seq'],'intent_hash':event['hash'],
                       'subject':data.get('source_id',data.get('session')),'reason':data['reason'],'affected':sorted(affected),'pending_ids':pending,'complete':not pending,
                       'effective_deny':True,'started':event['time']})
    from .maintenance import bulk_status
    from .lifetimes import history as lifetime_history
    for kind,items in [('bulk',bulk_status(lab,namespace)),('lifetime',lifetime_history(lab,namespace))]:
        for item in items:
            affected=item['affected'] if kind=='bulk' else [target['id'] for target in item['targets']]
            if len(affected)>500: raise ValueError('Recovery impact exceeds 500 memories')
            result.append({'operation':kind+':'+item['batch'],'kind':kind,'namespace':namespace,'batch':item['batch'],'reason':item['reason'],
                           'affected':affected,'pending_ids':[] if item['complete'] else affected,'complete':item['complete'],'effective_deny':not item['complete'],'started':item['started']})
    from .profiles import history as controls_history
    from .holds import get as namespace_hold
    current_blocked=namespace_hold(lab,namespace)['effective_blocked']
    for item in controls_history(lab,namespace):
        result.append({'operation':'controls:'+item['deployment_id'],'kind':'controls','namespace':namespace,'deployment_id':item['deployment_id'],'reason':item['reason'],
                       'affected':[],'pending_ids':[],'complete':item['status']!='PENDING','status':item['status'],'effective_deny':bool(current_blocked),'effective_blocked':list(current_blocked),'started':item['started']})
    return result


def inventory(lab,namespace='default',include_complete=False,limit=100,offset=0):
    lab.require_integrity(); identifier(namespace,'namespace')
    if type(include_complete) is not bool or type(limit) is not int or not 1<=limit<=500 or type(offset) is not int or offset<0: raise ValueError('Invalid recovery page')
    all_items=_items(lab,namespace); pending=sum(not item['complete'] for item in all_items)
    selected=[item for item in all_items if include_complete or not item['complete']]
    return {'namespace':namespace,'head':lab.verify()['head'],'pending':pending,'total':len(selected),'operations':selected[offset:offset+limit],
            'offset':offset,'limit':limit,'next_offset':offset+limit if offset+limit<len(selected) else None,'model_called':False,'persisted':False,
            'note':'Durable revocation and forgetting gates already deny use. Pending rows identify unfinished bookkeeping or maintenance completion.'}


def resume(lab,operation,expected_head,namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace'); identifier(operation,'operation ID')
    if lab.verify()['head']!=expected_head: raise ValueError('Ledger changed; refresh the recovery inventory')
    item=next((x for x in _items(lab,namespace) if x['operation']==operation),None)
    if item is None: raise ValueError('Unknown recovery operation in this namespace')
    if item['kind']=='controls':
        from .profiles import resume as controls_resume
        return {**controls_resume(lab,item['deployment_id'],expected_head,namespace),'operation':operation}
    if item['complete']: return {**item,'head':expected_head,'changed':[],'reused':True,'model_called':False}
    if item['kind']=='bulk':
        from .maintenance import bulk_resume
        return {**bulk_resume(lab,item['batch'],namespace),'operation':operation,'model_called':False}
    if item['kind']=='lifetime':
        from .lifetimes import resume as lifetime_resume
        return {**lifetime_resume(lab,item['batch'],namespace),'operation':operation,'model_called':False}
    changed=[]; prior_count=0
    for event in lab.events():
        if event['data'].get('operation')!=operation: continue
        if event['kind']=='cascade_revision': prior_count+=1
        elif event['kind']=='cascade_complete': prior_count=0
    for mid in item['pending_ids']:
        record=lab.get(mid)
        if record['namespace']!=namespace: raise ValueError('Recovery target namespace mismatch')
        state='REVOKED' if item['kind']=='source_revoke' else 'FORGOTTEN'
        revised=lab.revise(record,state,'cascade_revision',{'namespace':namespace,'operation':operation,'intent_seq':item['intent_seq'],'intent_hash':item['intent_hash']})
        changed.append({k:revised[k] for k in ('id','rev','sha256','state')})
    lab.event('cascade_complete',{'namespace':namespace,'operation':operation,'intent_seq':item['intent_seq'],'intent_hash':item['intent_hash'],'changed':prior_count+len(changed)})
    current=next(x for x in _items(lab,namespace) if x['operation']==operation)
    return {**current,'changed':changed,'head':lab.verify()['head'],'reused':False,'model_called':False}


def audit_events(events):
    errors=[]; intents={}; records={}; counts={}
    for event in events:
        kind=event['kind']; data=event['data']; record=event.get('revision')
        try:
            if kind in {'source_revoke','session_forget'}: intents[event['seq']]=event
            if kind in {'cascade_revision','cascade_complete'}:
                required={'namespace','operation','intent_seq','intent_hash'}|({'changed'} if kind=='cascade_complete' else set())
                if set(data)!=required or type(data['intent_seq']) is not int: raise ValueError('invalid cascade recovery fields')
                intent=intents.get(data['intent_seq'])
                if not intent or intent['hash']!=data['intent_hash'] or data['operation']!=intent['kind']+':'+str(intent['seq']) or data['namespace']!=intent['data']['namespace']: raise ValueError('cascade lacks its durable deny intent')
                op=data['operation']
                if kind=='cascade_revision':
                    if not record or record['id'] not in records: raise ValueError('cascade lacks a prior memory')
                    prior=records[record['id']]
                    expected='REVOKED' if intent['kind']=='source_revoke' else 'FORGOTTEN'
                    if prior['namespace']!=data['namespace'] or record['state']!=expected or (prior['state']=='FORGOTTEN' and expected=='REVOKED'): raise ValueError('cascade state or namespace mismatch')
                    roots={mid for mid,r in records.items() if r['namespace']==data['namespace'] and (r.get('source',{}).get('id')==intent['data']['source_id'] if intent['kind']=='source_revoke' else r['session']==intent['data']['session'])}
                    if record['id'] not in _closure(list(records.values()),roots): raise ValueError('cascade target is unrelated to intent')
                    mutable={'rev','write_id','state','sha256','blake3'}
                    if any(record.get(k)!=prior.get(k) for k in set(prior)|set(record) if k not in mutable): raise ValueError('cascade changed memory content or authority')
                    counts[op]=counts.get(op,0)+1
                else:
                    if record is not None or type(data['changed']) is not int or data['changed']!=counts.get(op,0): raise ValueError('cascade completion count mismatch')
                    roots={mid for mid,r in records.items() if r['namespace']==data['namespace'] and (r.get('source',{}).get('id')==intent['data']['source_id'] if intent['kind']=='source_revoke' else r['session']==intent['data']['session'])}
                    accepted={'REVOKED','FORGOTTEN'} if intent['kind']=='source_revoke' else {'FORGOTTEN'}
                    if any(records[mid]['state'] not in accepted for mid in _closure(list(records.values()),roots)): raise ValueError('cascade completed before all affected memories')
                    counts[op]=0
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error:
            errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
        if isinstance(record,dict) and isinstance(record.get('id'),str): records[record['id']]=record
    return errors
