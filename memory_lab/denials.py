"""Revision-bound impact plans for source revocation and session forgetting."""
from .store import identifier,redact


def _impact(records,kind,subject,namespace):
    roots={r['id'] for r in records if r['namespace']==namespace and (r.get('source',{}).get('id')==subject if kind=='source_revoke' else r['session']==subject)}
    from .operations import _closure
    affected=_closure(records,roots)
    if any(r['namespace']!=namespace for r in records if r['id'] in affected): raise ValueError('Deny impact crosses namespace boundary')
    return roots,affected


def _plan(lab,kind,subject,namespace):
    lab.require_integrity(); identifier(namespace,'namespace'); identifier(subject,'deny subject',120 if kind=='source_revoke' else 200)
    if kind=='source_revoke':
        from .sources import sources
        existing=next((x for x in sources(lab,namespace) if x['source_id']==subject),None)
        if existing is None: raise ValueError('Unknown source')
        denied=existing['revoked']
    else:
        from .sessions import list_sessions
        existing=next((x for x in list_sessions(lab,namespace) if x['session']==subject),None)
        if existing is None: raise ValueError('Unknown session')
        denied=existing['status']=='FORGOTTEN'
    records=lab.records(); roots,affected=_impact(records,kind,subject,namespace)
    accepted={'REVOKED','FORGOTTEN'} if kind=='source_revoke' else {'FORGOTTEN'}
    targets=sorted([{k:r[k] for k in ('id','rev','sha256','state')} for r in records if r['id'] in affected],key=lambda r:r['id'])
    return {'namespace':namespace,'kind':kind,'subject':subject,'root_ids':sorted(roots),'affected':sorted(affected),'targets':targets,
            'count':len(affected),'pending_ids':[r['id'] for r in targets if r['state'] not in accepted],'already_denied':denied,
            'head':lab.verify()['head'],'model_called':False,'persisted':False,
            'note':'The apply operation persists its deny gate before cascading record changes. Historical content remains in the audit ledger.'}


def source_plan(lab,source_id,namespace='default'): return _plan(lab,'source_revoke',source_id,namespace)


def session_plan(lab,session,namespace='default'): return _plan(lab,'session_forget',session,namespace)


def audit_events(events):
    errors=[]; records={}
    for event in events:
        kind=event['kind']; data=event['data']; revision=event.get('revision')
        try:
            if kind in {'source_revoke','session_forget'} and 'plan_version' in data:
                subject_key='source_id' if kind=='source_revoke' else 'session'
                if set(data)!={'namespace',subject_key,'reason','affected','targets','plan_version'} or type(data['plan_version']) is not int or data['plan_version']!=1 or revision is not None: raise ValueError('invalid planned deny intent')
                identifier(data['namespace'],'deny namespace'); identifier(data[subject_key],'deny subject')
                if not isinstance(data['reason'],str) or not 1<=len(data['reason'])<=500 or not data['reason'].strip() or redact(data['reason'])!=data['reason']: raise ValueError('invalid deny reason')
                _,affected=_impact(list(records.values()),kind,data[subject_key],data['namespace'])
                if data['affected']!=sorted(affected): raise ValueError('deny intent omits or adds affected memories')
                supplied=data['targets']
                if not isinstance(supplied,list) or any(not isinstance(ref,dict) or set(ref)!={'id','rev','sha256','state'} or type(ref['rev']) is not int for ref in supplied): raise ValueError('invalid deny target schema')
                targets=sorted([{k:r[k] for k in ('id','rev','sha256','state')} for r in records.values() if r['id'] in affected],key=lambda r:r['id'])
                if targets!=data['targets']: raise ValueError('deny target revisions differ from captured impact')
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error:
            errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
        if isinstance(revision,dict) and isinstance(revision.get('id'),str): records[revision['id']]=revision
    return errors
