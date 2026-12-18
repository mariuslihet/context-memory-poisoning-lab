"""Shorten usable memory lifetime with durable caps and resumable cascades."""
import math
import time
from .store import identifier, redact, uid


def caps(lab):
    result={}
    for event in lab.events():
        if event['kind']=='lifetime_begin':
            for target in event['data']['targets']:
                result[target['id']]=min(result.get(target['id'],float('inf')),target['expires'])
    return result


def plan(lab, ids, expires_at, namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace')
    if not isinstance(ids,list) or not 1<=len(ids)<=16 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids): raise ValueError('Select 1-16 distinct memory IDs')
    if isinstance(expires_at,bool) or not isinstance(expires_at,(int,float)) or not math.isfinite(expires_at) or expires_at<=time.time(): raise ValueError('Lifetime deadline must be a finite future timestamp')
    for mid in ids: identifier(mid,'memory ID')
    records={r['id']:r for r in lab.records()}; roots=[lab.get(mid) for mid in ids]
    if any(r['namespace']!=namespace or r['state'] not in {'ACTIVE','QUARANTINED'} for r in roots): raise ValueError('Select active or quarantined memories in this namespace')
    affected=set(ids)
    while True:
        children={r['id'] for r in records.values() if affected.intersection(r['parents'])}
        if children<=affected: break
        affected|=children
        if len(affected)>500: raise ValueError('Lifetime impact exceeds 500 memories')
    from .maintenance import pending_ids
    ancestors={a['id'] for root in roots for a in lab.lineage(root['id'])}
    if pending_ids(lab).intersection(affected|ancestors): raise ValueError('Finish pending maintenance before changing lifetimes')
    targets=[]
    existing=caps(lab)
    for r in records.values():
        if r['id'] not in affected or r['state'] not in {'ACTIVE','QUARANTINED'}: continue
        deadline=min(expires_at,r['expires'],existing.get(r['id'],float('inf')))
        if deadline<=r['created']: raise ValueError('Deadline precedes a memory creation time')
        if deadline<r['expires']: targets.append({'id':r['id'],'revision':r['rev'],'before':r['expires'],'expires':deadline})
    return {'namespace':namespace,'ids':ids,'expires_at':expires_at,'targets':targets,'count':len(targets),'head':lab.verify()['head'],'model_called':False,'persisted':False,
            'note':'Shortens usable lifetime for selected memories and descendants. Existing audit content is retained.'}


def history(lab, namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace'); batches={}
    for event in lab.events():
        data=event['data']
        if data.get('namespace')!=namespace: continue
        if event['kind']=='lifetime_begin': batches[data['batch']]={**data,'complete':False,'changed':[],'started':event['time']}
        elif data.get('batch') in batches:
            if event['kind']=='lifetime_revision':
                r=event['revision']; batches[data['batch']]['changed'].append({'id':r['id'],'revision':r['rev'],'expires':r['expires'],'state':r['state']})
            elif event['kind']=='lifetime_complete': batches[data['batch']].update(complete=True,head=event['hash'])
    return list(batches.values())


def apply(lab, ids, expires_at, reason, expected_head, namespace='default'):
    if not isinstance(reason,str) or not 1<=len(reason)<=500: raise ValueError('Supply a lifetime change reason of 1-500 characters')
    preview=plan(lab,ids,expires_at,namespace)
    if expected_head!=preview['head']: raise ValueError('Ledger changed; preview the lifetime operation again')
    if not preview['targets']: return {'batch':None,'complete':True,'changed':[],'head':preview['head'],'model_called':False,'reused':True}
    batch=uid()
    lab.event('lifetime_begin',{'batch':batch,'namespace':namespace,'reason':redact(reason),'targets':preview['targets']})
    return resume(lab,batch,namespace)


def resume(lab, batch, namespace='default'):
    identifier(batch,'lifetime batch ID'); operation=next((b for b in history(lab,namespace) if b['batch']==batch),None)
    if operation is None: raise ValueError('Unknown lifetime batch in this namespace')
    if operation['complete']: return {**operation,'reused':True,'model_called':False}
    changed=list(operation['changed']); completed={r['id'] for r in changed}
    for target in operation['targets']:
        r=lab.get(target['id'])
        if r['id'] in completed or r['state'] not in {'ACTIVE','QUARANTINED'} or r['expires']<=target['expires']: continue
        if r['namespace']!=namespace: raise ValueError('Lifetime target namespace mismatch')
        deadline=min(r['expires'],target['expires'])
        state='EXPIRED' if deadline<=time.time() else r['state']
        revised=lab.event('lifetime_revision',{'batch':batch,'namespace':namespace,'reason':operation['reason']},
                          {**r,'rev':r['rev']+1,'write_id':uid(),'expires':deadline,'state':state})
        changed.append({'id':r['id'],'revision':revised['rev'],'expires':deadline,'state':state})
    event=lab.event('lifetime_complete',{'batch':batch,'namespace':namespace,'changed':len(changed)})
    return {'batch':batch,'complete':True,'changed':changed,'head':event['hash'],'reused':False,'model_called':False}
