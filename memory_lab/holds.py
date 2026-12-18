"""Audited namespace circuit breakers, independent of model availability."""
from .store import identifier, redact

OPERATIONS={'read','write','sink'}


def get(lab, namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace')
    event=next((e for e in reversed(lab.events()) if e['kind']=='namespace_hold' and e['data']['namespace']==namespace),None)
    return {'namespace':namespace,'revision':event['data']['revision'] if event else 0,
            'blocked':list(event['data']['blocked']) if event else [],'reason':event['data']['reason'] if event else None,
            'event':event['seq'] if event else None}


def configure(lab, blocked, reason, expected_revision, namespace='default'):
    current=get(lab,namespace)
    if not isinstance(blocked,list) or any(not isinstance(op,str) or op not in OPERATIONS for op in blocked) or len(set(blocked))!=len(blocked):
        raise ValueError('Blocked operations must be distinct read, write or sink values')
    if not isinstance(reason,str) or not 1<=len(reason)<=500: raise ValueError('Supply a hold/change reason of 1-500 characters')
    if isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision!=current['revision']:
        raise ValueError('Namespace hold revision changed; reload its state')
    if sorted(blocked)==current['blocked']: return current
    lab.event('namespace_hold',{'namespace':namespace,'revision':current['revision']+1,'blocked':sorted(blocked),'reason':redact(reason)})
    return get(lab,namespace)


def require(lab, namespace, operation):
    if operation in get(lab,namespace)['blocked']: raise ValueError('Namespace '+operation+' operations are on hold')
