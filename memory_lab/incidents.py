"""Append-only investigations anchored to exact, real memory revisions."""
from .store import identifier, redact, uid

STATES={'OPEN','RESOLVED','DISMISSED'}
EVIDENCE_NOTE='Captured revisions show evidence when selected. The capsule separately shows current lineage and controls; case closure does not approve any memory.'


def _note(value):
    if not isinstance(value,str) or not 1<=len(value)<=2000 or not value.strip(): raise ValueError('Supply an incident note of 1-2000 characters')
    safe=redact(value)
    if not safe.strip() or len(safe)>8000: raise ValueError('Invalid normalized incident note')
    return safe


def _records(lab,ids,namespace,session):
    if not isinstance(ids,list) or not 1<=len(ids)<=16 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids): raise ValueError('Select 1-16 distinct memory IDs')
    records=[]
    for mid in ids:
        identifier(mid,'memory ID'); record=lab.get(mid)
        if record['namespace']!=namespace or (record['scope']=='session' and record['session']!=session): raise ValueError('Incident evidence is outside visibility')
        records.append(record)
    return records


def _ref(record): return {k:record[k] for k in ('id','rev','sha256','state')}


def _history(events,namespace='default',session=None,status=None):
    identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if status is not None and status not in STATES: raise ValueError('Invalid incident status')
    cases={}
    for event in events:
        data=event['data']; kind=event['kind']; case_id=data.get('case_id')
        if data.get('namespace')!=namespace or kind not in {'incident_open','incident_update'}: continue
        if kind=='incident_open':
            if data['session'] is not None and data['session']!=session: continue
            cases[case_id]={**data,'refs':[dict(ref) for ref in data['refs']],'status':'OPEN','opened':event['time'],'updated':event['time'],'events':[event['seq']]}
        elif case_id in cases:
            item=cases[case_id]; item.update(status=data['status'],revision=data['revision'],updated=event['time'])
            item['refs']+=data['added']; item['events'].append(event['seq'])
    return [item for item in cases.values() if status is None or item['status']==status]


def history(lab,namespace='default',session=None,status=None):
    lab.require_integrity()
    return _history(lab.events(),namespace,session,status)


def _detail(item,records,events):
    evidence=[]
    for ref in item['refs']:
        current=records[ref['id']]
        evidence.append({**ref,'current':_ref(current),'changed':current['sha256']!=ref['sha256']})
    indexed={e['seq']:e for e in events}
    return {**item,'evidence':evidence,'notes':[{'seq':seq,'time':indexed[seq]['time'],'note':indexed[seq]['data']['note'],'status':'OPEN' if indexed[seq]['kind']=='incident_open' else indexed[seq]['data']['status']} for seq in item['events']],
            'model_called':False,'note':'Operator investigation status never changes memory trust, taint or eligibility.'}


def get(lab,case_id,namespace='default',session=None):
    identifier(case_id,'incident ID',120)
    item=next((x for x in history(lab,namespace,session) if x['case_id']==case_id),None)
    if item is None: raise ValueError('Unknown incident in this visibility')
    return _detail(item,{r['id']:r for r in lab.records()},lab.events())


def open_case(lab,ids,title,note,namespace='default',session=None,case_id=None):
    lab.require_integrity(); identifier(namespace,'namespace'); identifier(title,'incident title',120)
    if session is not None: identifier(session,'session')
    case_id=uid() if case_id is None else case_id; identifier(case_id,'incident ID',120); safe=_note(note)
    if any(e['kind']=='incident_open' and e['data'].get('namespace')==namespace and e['data'].get('case_id')==case_id for e in lab.events()): raise ValueError('Incident ID already exists')
    records=_records(lab,ids,namespace,session)
    # Session-scoped cases can also include namespace records. A namespace case
    # cannot capture private session records through an implicit session.
    lab.event('incident_open',{'namespace':namespace,'session':session,'case_id':case_id,'title':title,'note':safe,'revision':1,'refs':[_ref(r) for r in records]})
    return get(lab,case_id,namespace,session)


def update(lab,case_id,expected_revision,note,namespace='default',session=None,status=None,add_ids=None):
    item=get(lab,case_id,namespace,session)
    if type(expected_revision) is not int or expected_revision!=item['revision']: raise ValueError('Incident changed; refresh its revision')
    if status is None: status=item['status']
    if status not in STATES: raise ValueError('Invalid incident status')
    safe=_note(note); added=[]
    if add_ids is not None:
        if item['status']!='OPEN' or status!='OPEN': raise ValueError('Reopen the incident before adding evidence')
        existing={r['id'] for r in item['refs']}; records=_records(lab,add_ids,namespace,item['session'])
        if existing.intersection(r['id'] for r in records) or len(existing)+len(records)>16: raise ValueError('Incident supports at most 16 distinct memories')
        added=[_ref(r) for r in records]
    lab.event('incident_update',{'namespace':namespace,'case_id':case_id,'revision':expected_revision+1,'note':safe,'status':status,'added':added})
    return get(lab,case_id,namespace,session)


def evidence(lab,case_id,namespace='default',session=None):
    from .capsules import create
    from .gpu import canonical
    item=get(lab,case_id,namespace,session)
    historical={(r['id'],r['rev']):r for r in lab.history()}
    bundle={'format':'memory-lab-incident-v1','incident':item,
            'captured_revisions':[historical[(ref['id'],ref['rev'])] for ref in item['refs']],
            'case_events':[e for e in lab.events() if e['seq'] in item['events']],
            'current_capsule':create(lab,[ref['id'] for ref in item['refs']],namespace,item['session']),
            'model_called':False,'note':EVIDENCE_NOTE}
    if len(canonical(bundle).encode())>8*1024*1024: raise ValueError('Incident evidence exceeds 8 MB')
    return bundle


def contain(lab,case_id,expected_revision,expected_head,reason,namespace='default',session=None,action='quarantine'):
    from .scans import contain as scan_contain,scan as memory_scan
    if not isinstance(action,str) or action not in {'quarantine','rollback'}: raise ValueError('Invalid incident containment action')
    item=get(lab,case_id,namespace,session)
    if type(expected_revision) is not int or item['revision']!=expected_revision: raise ValueError('Incident changed; refresh its revision')
    if item['status']!='OPEN': raise ValueError('Reopen the incident before containment')
    allowed={'ACTIVE'} if action=='quarantine' else {'ACTIVE','QUARANTINED','BLOCKED','REJECTED'}
    candidates=[ref['id'] for ref in item['refs'] if lab.get(ref['id'])['state'] in allowed]
    if not candidates: raise ValueError('Incident has no eligible evidence roots to contain')
    report=memory_scan(lab,namespace,item['session'],include_inactive=action=='rollback',ids=candidates)
    ids=[row['id'] for row in report['records'] if action in row['actions']]
    if not ids: raise ValueError('Incident has no current findings eligible for this action')
    result=scan_contain(lab,ids,expected_head,reason,namespace,item['session'],action)
    return {'case_id':case_id,'incident_revision':expected_revision,'containment':result,'model_called':False,
            'note':'Containment is independently durable. Add an incident note after reviewing its result.'}


def check_evidence(lab,bundle):
    """Check every case field against its actual captured local ledger prefix."""
    from .capsules import check_local
    from .gpu import canonical
    errors=[]; membership=False; extended=None
    try:
        fields={'format','incident','captured_revisions','case_events','current_capsule','model_called','note'}
        if not isinstance(bundle,dict) or set(bundle)!=fields or bundle['format']!='memory-lab-incident-v1' or bundle['model_called'] is not False or bundle['note']!=EVIDENCE_NOTE: raise ValueError('Invalid incident evidence format')
        if len(canonical(bundle).encode())>8*1024*1024: raise ValueError('Incident evidence exceeds 8 MB')
        checked=check_local(lab,bundle['current_capsule'])
        if not checked['ok']: raise ValueError('Incident capsule failed: '+'; '.join(checked['errors']))
        membership=True; extended=checked['ledger_extended']
        payload=bundle['current_capsule']['payload']; events=lab.events()[:payload['sequence']]
        item=bundle['incident']
        if not isinstance(item,dict) or item.get('namespace')!=payload['namespace'] or item.get('session')!=payload['session']: raise ValueError('Incident visibility differs from capsule')
        original=next((x for x in _history(events,payload['namespace'],payload['session']) if x['case_id']==item.get('case_id')),None)
        if original is None: raise ValueError('Incident did not exist at its captured anchor')
        records={}; historical={}
        for event in events:
            if event.get('revision'):
                record=event['revision']; records[record['id']]=record; historical[(record['id'],record['rev'])]=record
        if _detail(original,records,events)!=item: raise ValueError('Incident details differ from anchored local history')
        if bundle['case_events']!=[e for e in events if e['seq'] in original['events']]: raise ValueError('Case events differ from anchored local history')
        if bundle['captured_revisions']!=[historical[(ref['id'],ref['rev'])] for ref in original['refs']]: raise ValueError('Captured evidence differs from anchored local history')
        if {mid for mid,_ in payload['selected']}!={ref['id'] for ref in original['refs']}: raise ValueError('Incident capsule selection mismatch')
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,StopIteration) as error: errors.append(str(error))
    return {'ok':not errors,'errors':errors,'membership_checked':membership,'ledger_extended':extended,'model_called':False,
            'note':'Validates the captured case and memory evidence against local history. Later case changes and current release eligibility are not asserted.'}


def audit_events(events):
    errors=[]; cases={}; records={}
    for event in events:
        data=event['data']; kind=event['kind']; revision=event.get('revision')
        try:
            if kind in {'incident_open','incident_update'}:
                namespace=identifier(data.get('namespace'),'incident namespace'); case_id=identifier(data.get('case_id'),'incident ID',120); key=(namespace,case_id)
                if revision is not None: raise ValueError('incident metadata cannot revise memories')
                note=data.get('note')
                if not isinstance(note,str) or not 1<=len(note)<=8000 or redact(note)!=note or not note.strip(): raise ValueError('invalid incident note')
                if kind=='incident_open':
                    if set(data)!={'namespace','session','case_id','title','note','revision','refs'} or key in cases or type(data['revision']) is not int or data['revision']!=1: raise ValueError('invalid incident creation')
                    identifier(data['title'],'incident title',120)
                    if data['session'] is not None: identifier(data['session'],'incident session')
                    case={'revision':1,'status':'OPEN','session':data['session'],'ids':set()}; refs=data['refs']
                    if not isinstance(refs,list) or not 1<=len(refs)<=16: raise ValueError('invalid incident selection')
                else:
                    if set(data)!={'namespace','case_id','revision','note','status','added'} or key not in cases: raise ValueError('unknown incident update')
                    case=cases[key]; refs=data['added']
                    if type(data['revision']) is not int or data['revision']!=case['revision']+1 or data['status'] not in STATES: raise ValueError('invalid incident revision or status')
                    if not isinstance(refs,list) or (refs and (case['status']!='OPEN' or data['status']!='OPEN')): raise ValueError('evidence requires an open incident')
                for ref in refs:
                    if not isinstance(ref,dict) or set(ref)!={'id','rev','sha256','state'} or not isinstance(ref['id'],str) or ref['id'] in case['ids']: raise ValueError('invalid incident reference')
                    stored=records.get(ref['id'])
                    if not stored or type(ref['rev']) is not int or _ref(stored)!=ref or stored['namespace']!=namespace or (stored['scope']=='session' and stored['session']!=case['session']): raise ValueError('incident reference was not current or visible at capture')
                    case['ids'].add(ref['id'])
                if len(case['ids'])>16: raise ValueError('incident selection exceeds limit')
                case.update(revision=data['revision'],status='OPEN' if kind=='incident_open' else data['status']); cases[key]=case
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error:
            errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
        if isinstance(revision,dict) and isinstance(revision.get('id'),str): records[revision['id']]=revision
    return errors
