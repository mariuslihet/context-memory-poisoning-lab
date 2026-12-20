"""Import actual provenance packets as new untrusted investigation evidence."""
import re
from .store import identifier,digest,redact,TRUST,STATES
from .capsules import verify as verify_capsule,MAX_BYTES
from .gpu import canonical
from .inbox import validate,plan as inbox_plan,apply as inbox_apply,history as inbox_history,status as inbox_status
from .intake_files import loads


def read(file):
    from pathlib import Path
    with Path(file).open('rb') as stream: raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Packet exceeds 8 MB')
    return loads(raw.decode('utf-8-sig'))


def _prepare(bundle,namespace,session,scope):
    identifier(namespace,'destination namespace')
    if session is not None: identifier(session,'destination session')
    if not isinstance(scope,str) or scope not in {'namespace','session'}: raise ValueError('Invalid packet intake scope')
    if scope=='session' and session is None: raise ValueError('Session-scoped packet intake requires a destination session')
    if len(canonical(bundle).encode())>MAX_BYTES: raise ValueError('Packet exceeds 8 MB')
    checked=verify_capsule(bundle)
    if not checked['ok']: raise ValueError('Invalid provenance packet: '+'; '.join(checked['errors']))
    payload=bundle['payload']; records={(r['id'],r['rev']):r for r in payload['revisions']}
    if scope=='namespace' and any(r['scope']=='session' for r in records.values()): raise ValueError('Private packet evidence requires session scope')
    rows=[]; refs=[]
    for index,(mid,revision) in enumerate(payload['selected'],1):
        record=records[(mid,revision)]
        rows.append({'key':record['key'],'text':record['text'],'kind':record['kind']})
        refs.append({'index':index,**{k:record[k] for k in ('id','rev','sha256','state','trust')}})
    rows=validate(rows); manifest=inbox_plan(rows)
    origin={'format':bundle['format'],'sha256':bundle['sha256'],'blake3':bundle['blake3'],'namespace':payload['namespace'],'session':payload['session'],
            'sequence':payload['sequence'],'ledger_head':payload['ledger_head'],'selected':refs}
    return rows,origin,manifest


def plan(lab,bundle,namespace='default',session=None,scope='session'):
    lab.require_integrity(); rows,origin,manifest=_prepare(bundle,namespace,session,scope)
    basis={'origin':origin,'manifest':manifest['sha256'],'namespace':namespace,'session':session,'scope':scope}
    return {**basis,'sha256':digest(basis),'rows':manifest['manifest'],'total':len(rows),'head':lab.verify()['head'],'model_called':False,'persisted':False,
            'authenticated':None,'note':'Packet consistency was verified. Sender authentication and foreign ledger membership are not asserted. Intake creates only new external quarantined/blocked records.'}


def history(lab,namespace='default',session=None):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    imports={}
    for event in lab.events():
        data=event['data']; key=data.get('exchange_id')
        if data.get('namespace')!=namespace: continue
        if event['kind']=='exchange_begin':
            if data['scope']=='session' and data['session']!=session: continue
            imports[key]={**data,'complete':False,'started':event['time']}
        elif event['kind']=='exchange_complete' and key in imports: imports[key]['complete']=True
    return list(imports.values())


def status(lab,exchange_id,namespace='default',session=None):
    identifier(exchange_id,'exchange ID',120)
    item=next((x for x in history(lab,namespace,session) if x['exchange_id']==exchange_id),None)
    if item is None: raise ValueError('Unknown packet intake in this visibility')
    intake=next((x for x in inbox_history(lab,namespace,item['session']) if x['import_id']==item['import_id']),None)
    receipts=inbox_status(lab,item['import_id'],namespace,item['session'])['receipts'] if intake else []
    mapped=[{'origin':item['origin']['selected'][receipt['index']-1],'local':receipt} for receipt in receipts]
    return {**item,'mappings':mapped,'processed':len(mapped),'total':len(item['origin']['selected']),'model_called':False,'authenticated':None,
            'note':'Origin references are evidence metadata. Local records retain external trust and taint; completion is not approval.'}


def apply(lab,bundle,exchange_id,namespace='default',session=None,scope='session',expected_manifest=None,expected_head=None,cancel=None,progress=None):
    identifier(exchange_id,'exchange ID',120)
    # Capsule verification snapshots nested caller-owned dictionaries as JSON.
    bundle=loads(canonical(bundle))
    rows,origin,manifest=_prepare(bundle,namespace,session,scope)
    effective_session=session if session is not None else 'exchange-'+digest({'namespace':namespace,'exchange_id':exchange_id})[:32]
    proposed=plan(lab,bundle,namespace,session,scope)
    if expected_manifest is not None and expected_manifest!=proposed['sha256']: raise ValueError('Packet intake plan changed; review its manifest again')
    from .holds import require as require_hold
    from .sessions import require_open
    require_hold(lab,namespace,'write'); require_open(lab,namespace,effective_session)
    # Search all event identities, including private imports outside this view.
    prior=next((e['data'] for e in lab.events() if e['kind']=='exchange_begin' and e['data']['namespace']==namespace and e['data']['exchange_id']==exchange_id),None)
    if prior and (prior['sha256']!=proposed['sha256'] or prior['session']!=effective_session): raise ValueError('Packet intake ID already belongs to different input or visibility')
    if prior and status(lab,exchange_id,namespace,effective_session)['complete']: return {**status(lab,exchange_id,namespace,effective_session),'reused':True}
    if not prior and expected_head is not None and expected_head!=proposed['head']: raise ValueError('Ledger changed; review the packet intake plan')
    import_id='exchange-'+digest({'namespace':namespace,'exchange_id':exchange_id})[:48]
    if not prior and any(event['kind']=='inbox_begin' and event['data']['namespace']==namespace and event['data']['import_id']==import_id for event in lab.events()):
        raise ValueError('Packet intake inbox identity is already occupied; choose a different exchange ID')
    if not prior:
        lab.event('exchange_begin',{'namespace':namespace,'exchange_id':exchange_id,'session':effective_session,'scope':scope,'sha256':proposed['sha256'],
                                  'origin':origin,'manifest':manifest['sha256'],'import_id':import_id,'requested_session':session})
    result=inbox_apply(lab,rows,import_id,namespace,effective_session,cancel=cancel,progress=progress,expected_manifest=manifest['sha256'],scope=scope)
    if result['complete']: lab.event('exchange_complete',{'namespace':namespace,'exchange_id':exchange_id,'import_id':import_id,'total':len(rows)})
    return {**status(lab,exchange_id,namespace,effective_session),'reused':False}


def check(lab,bundle,exchange_id,namespace='default',session=None):
    item=status(lab,exchange_id,namespace,session)
    _,origin,manifest=_prepare(bundle,namespace,session,item['scope'])
    matches=origin==item['origin'] and manifest['sha256']==item['manifest']
    return {'ok':matches,'errors':[] if matches else ['Packet differs from the retained intake origin'],'complete':item['complete'],'processed':item['processed'],
            'mappings':item['mappings'],'authenticated':None,'model_called':False,
            'note':'Checks the resupplied packet against the local intake and mappings. It does not prove sender identity, foreign ledger membership or current local eligibility.'}


def audit_events(events):
    errors=[]; imports={}; inboxes={}; completed=set()
    def hash_value(value): return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)
    for event in events:
        data=event['data']; kind=event['kind']
        try:
            if kind=='inbox_begin': inboxes[(data['namespace'],data['import_id'])]={'data':data,'complete':False}
            elif kind=='inbox_complete' and (data['namespace'],data['import_id']) in inboxes: inboxes[(data['namespace'],data['import_id'])]['complete']=True
            if kind not in {'exchange_begin','exchange_complete'}: continue
            ns=identifier(data.get('namespace'),'exchange namespace'); eid=identifier(data.get('exchange_id'),'exchange ID',120); key=(ns,eid)
            if event.get('revision') is not None: raise ValueError('exchange metadata cannot revise memory')
            if kind=='exchange_begin':
                fields={'namespace','exchange_id','session','scope','sha256','origin','manifest','import_id','requested_session'}
                if set(data)!=fields or key in imports: raise ValueError('invalid exchange intent')
                identifier(data['session'],'exchange session')
                if data['requested_session'] is not None: identifier(data['requested_session'],'requested session')
                effective=data['requested_session'] if data['requested_session'] is not None else 'exchange-'+digest({'namespace':ns,'exchange_id':eid})[:32]
                if data['session']!=effective or (data['scope']=='session' and data['requested_session'] is None): raise ValueError('exchange destination session differs from its plan')
                if data['scope'] not in {'namespace','session'} or not hash_value(data['manifest']): raise ValueError('invalid exchange scope or manifest')
                if data['import_id']!='exchange-'+digest({'namespace':ns,'exchange_id':eid})[:48]: raise ValueError('invalid exchange inbox binding')
                origin=data['origin']; fields={'format','sha256','blake3','namespace','session','sequence','ledger_head','selected'}
                if not isinstance(origin,dict) or set(origin)!=fields or origin['format']!='memory-lab-capsule-v1': raise ValueError('invalid exchange origin')
                identifier(origin['namespace'],'origin namespace')
                if origin['session'] is not None: identifier(origin['session'],'origin session')
                if type(origin['sequence']) is not int or origin['sequence']<0 or any(not hash_value(origin[k]) for k in ('sha256','blake3','ledger_head')): raise ValueError('invalid origin anchor')
                if not isinstance(origin['selected'],list) or not 1<=len(origin['selected'])<=16: raise ValueError('invalid origin selection')
                seen=set()
                for index,ref in enumerate(origin['selected'],1):
                    if not isinstance(ref,dict) or set(ref)!={'index','id','rev','sha256','state','trust'} or type(ref['index']) is not int or ref['index']!=index or type(ref['rev']) is not int or ref['rev']<1 or not hash_value(ref['sha256']) or ref['state'] not in STATES or ref['trust'] not in TRUST: raise ValueError('invalid origin reference')
                    identifier(ref['id'],'origin memory ID')
                    if ref['id'] in seen: raise ValueError('duplicate origin memory')
                    seen.add(ref['id'])
                basis={'origin':origin,'manifest':data['manifest'],'namespace':ns,'session':data['requested_session'],'scope':data['scope']}
                if digest(basis)!=data['sha256']: raise ValueError('exchange plan fingerprint mismatch')
                imports[key]=data
            else:
                if set(data)!={'namespace','exchange_id','import_id','total'} or key not in imports or key in completed: raise ValueError('unknown exchange completion')
                intent=imports[key]; intake=inboxes.get((ns,intent['import_id']))
                if not intake or not intake['complete'] or data['import_id']!=intent['import_id'] or type(data['total']) is not int or data['total']!=len(intent['origin']['selected']): raise ValueError('exchange completed before its inbox')
                if any(intake['data'][k]!=intent[k] for k in ('session','scope')) or intake['data']['sha256']!=intent['manifest'] or intake['data']['total']!=data['total']: raise ValueError('exchange inbox differs from its manifest')
                completed.add(key)
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error: errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
    return errors
