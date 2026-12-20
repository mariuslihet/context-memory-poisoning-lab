"""Bounded, resumable import of real external records into quarantine."""
from .store import identifier, redact, digest, sanitize
from .intake_files import MAX_BYTES,FIELDS,loads,validate_basic,parse_inbox,read_inbox


def validate(records):
    normalized=validate_basic(records)
    for index,row in enumerate(normalized,1):
        identifier(row['key'],f'row {index} key')
        safe=redact(row['text']); cleaned=sanitize(row['text'])[0]
        if not safe.strip() or len(safe)>4000 or not cleaned.strip() or len(cleaned)>4000: raise ValueError(f'Row {index}: normalized and sanitized text must contain 1-4000 characters')
    return normalized


def parse(text,format):
    return validate(parse_inbox(text,format))


def read(file):
    return validate(read_inbox(file))


def plan(records):
    rows=validate(records)
    manifest=[{'index':index,'sha256':digest({**row,'text':redact(row['text'])}),'characters':len(redact(row['text']))} for index,row in enumerate(rows,1)]
    return {'total':len(rows),'manifest':manifest,'sha256':digest(manifest),'model_called':False,'persisted':False,
            'note':'External quarantine intake only. Completion never means approval for retrieval.'}


def history(lab,namespace='default',session=None):
    lab.require_integrity(); identifier(namespace,'namespace'); result={}
    if session is not None: identifier(session,'session')
    for event in lab.events():
        data=event['data']
        if data.get('namespace')!=namespace: continue
        key=data.get('import_id')
        if event['kind']=='inbox_begin':
            if data.get('scope','namespace')=='session' and data['session']!=session: continue
            result[key]={**data,'receipts':[],'complete':False,'started':event['time']}
        elif key in result and event['kind']=='inbox_item': result[key]['receipts'].append(data)
        elif key in result and event['kind']=='inbox_complete': result[key]['complete']=True
    return list(result.values())


def status(lab,import_id,namespace='default',session=None):
    identifier(import_id,'import ID',120)
    item=next((x for x in history(lab,namespace,session) if x['import_id']==import_id),None)
    if item is None: raise ValueError('Unknown inbox import')
    receipts=[]
    for receipt in item['receipts']:
        current=lab.get(receipt['id'])
        receipts.append({**receipt,'current_revision':current['rev'],'current_state':current['state'],'current_sha256':current['sha256']})
    return {**item,'receipts':receipts,'processed':len(receipts),'model_called':False}


def apply(lab,records,import_id,namespace='default',session=None,cancel=None,progress=None,expected_manifest=None,scope='namespace'):
    lab.require_integrity(); identifier(namespace,'namespace'); identifier(import_id,'import ID',120)
    if not isinstance(scope,str) or scope not in {'namespace','session'}: raise ValueError('Invalid inbox scope')
    rows=validate(records); manifest=plan(rows)
    if expected_manifest is not None and expected_manifest!=manifest['sha256']: raise ValueError('Input manifest changed; review the inbox plan again')
    session='inbox-'+digest({'namespace':namespace,'import_id':import_id})[:32] if session is None else session
    identifier(session,'session')
    from .holds import require as require_hold
    from .sessions import require_open
    require_hold(lab,namespace,'write'); require_open(lab,namespace,session)
    identity=next((e['data'] for e in lab.events() if e['kind']=='inbox_begin' and e['data']['namespace']==namespace and e['data']['import_id']==import_id),None)
    if identity and (identity['session']!=session or identity.get('scope','namespace')!=scope): raise ValueError('Import ID already belongs to another session or scope')
    prior=next((x for x in history(lab,namespace,session) if x['import_id']==import_id),None)
    if prior and (prior['sha256']!=manifest['sha256'] or prior['session']!=session or prior.get('scope','namespace')!=scope): raise ValueError('Resume requires the original normalized input, session and scope')
    if prior and prior['complete']: return {**status(lab,import_id,namespace,session),'reused':True}
    if not prior:
        lab.event('inbox_begin',{'namespace':namespace,'import_id':import_id,'session':session,'sha256':manifest['sha256'],'manifest':manifest['manifest'],'total':len(rows),'scope':scope})
    completed={x['index'] for x in prior['receipts']} if prior else set()
    for index,row in enumerate(rows,1):
        if index in completed: continue
        if cancel and cancel(): break
        if progress: progress(len(completed),len(rows),'Quarantining external record '+str(index))
        request_id='inbox-'+digest({'namespace':namespace,'import_id':import_id,'index':index})
        record=lab.quarantine(**row,namespace=namespace,session=session,request_id=request_id,scope=scope)
        if not record.get('id'): break
        original=next(e['revision'] for e in lab.events() if e['kind']=='write' and e['data'].get('request_id')==request_id and e['revision']['namespace']==namespace and e['revision']['session']==session)
        lab.event('inbox_item',{'namespace':namespace,'import_id':import_id,'index':index,'id':original['id'],'rev':original['rev'],'sha256':original['sha256'],'state':original['state']})
        completed.add(index)
    if len(completed)==len(rows): lab.event('inbox_complete',{'namespace':namespace,'import_id':import_id,'total':len(rows)})
    result=status(lab,import_id,namespace,session)
    if progress: progress(result['processed'],result['total'],'Quarantine import complete' if result['complete'] else 'Quarantine import paused')
    return {**result,'reused':False}
