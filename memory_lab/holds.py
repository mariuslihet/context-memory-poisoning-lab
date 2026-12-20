"""Audited namespace circuit breakers, independent of model availability."""
from .store import identifier, redact, operator_reason

OPERATIONS={'read','write','sink'}


def get(lab, namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace')
    event=next((e for e in reversed(lab.events()) if e['kind']=='namespace_hold' and e['data']['namespace']==namespace),None)
    from .profiles import pending
    deployments=pending(lab,namespace)
    configured=list(event['data']['blocked']) if event else []
    return {'namespace':namespace,'revision':event['data']['revision'] if event else 0,
            'blocked':list(event['data']['blocked']) if event else [],'reason':event['data']['reason'] if event else None,
            'event':event['seq'] if event else None,'effective_blocked':sorted(OPERATIONS) if deployments else configured,'pending_deployments':deployments}


def configure(lab, blocked, reason, expected_revision, namespace='default'):
    current=get(lab,namespace)
    if not isinstance(blocked,list) or any(not isinstance(op,str) or op not in OPERATIONS for op in blocked) or len(set(blocked))!=len(blocked):
        raise ValueError('Blocked operations must be distinct read, write or sink values')
    reason=operator_reason(reason)
    if isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision!=current['revision']:
        raise ValueError('Namespace hold revision changed; reload its state')
    if sorted(blocked)==current['blocked']: return current
    lab.event('namespace_hold',{'namespace':namespace,'revision':current['revision']+1,'blocked':sorted(blocked),'reason':redact(reason)})
    return get(lab,namespace)


def require(lab, namespace, operation):
    if operation in get(lab,namespace)['effective_blocked']: raise ValueError('Namespace '+operation+' operations are on hold')
