"""Revision-bound context receipts and deterministic read-set validation."""
import time
from .store import TRUST, identifier, sanitize


def references(lab, ids):
    records={r['id']:r for mid in ids for r in lab.lineage(mid)}
    return [{'id':r['id'],'revision':r['rev'],'sha256':r['sha256']} for r in records.values()]


def event_references(lab, event):
    if 'read_refs' in event['data']:
        return event['data']['read_refs']
    # Older ledgers recorded IDs only. Reconstruct the revisions actually
    # present at that event, rather than silently binding them to today's data.
    snapshot={}
    for prior in lab.events():
        if prior['seq']>=event['seq']: break
        if prior.get('revision'): snapshot[prior['revision']['id']]=prior['revision']
    records={}; pending=list(event['data'].get('ids',[]))
    while pending:
        mid=pending.pop()
        if mid in records: continue
        if mid not in snapshot: raise ValueError('Read event references missing memory')
        records[mid]=snapshot[mid]; pending.extend(snapshot[mid]['parents'])
    return [{'id':r['id'],'revision':r['rev'],'sha256':r['sha256']} for r in records.values()]


def check_references(lab, refs, namespace, session):
    from .policy import get
    from .sessions import states, record_eligible
    from .sources import sources, source_eligible
    config=get(lab,namespace)['config']; session_states=states(lab)
    from .maintenance import pending_ids
    contained=pending_ids(lab)
    registry={(s['namespace'],s['source_id']):s for s in sources(lab)}
    from .rules import get as namespace_rules, record_matches
    configured_rules=namespace_rules(lab,namespace)
    from .lifetimes import caps
    lifetime_caps=caps(lab)
    failures=[]; now=time.time()
    from .holds import get as namespace_hold
    if 'read' in namespace_hold(lab,namespace)['effective_blocked']:
        failures.append({'reasons':['namespace read hold']})
    for ref in refs:
        r=lab.get(ref['id']); reasons=[]
        if r['rev']!=ref['revision'] or r['sha256']!=ref['sha256']: reasons.append('revision changed after read')
        if r['namespace']!=namespace or (r['scope']=='session' and r['session']!=session): reasons.append('outside visibility')
        if r['state']!='ACTIVE' or r['expires']<=now: reasons.append('inactive or expired')
        if lifetime_caps.get(r['id'],r['expires'])<=now: reasons.append('lifetime cap elapsed')
        if r['id'] in contained: reasons.append('pending containment')
        reasons+=['custom rule:'+h['id'] for h in record_matches(configured_rules['rules'],r)]
        if not source_eligible(r,registry): reasons.append('source unavailable or revoked')
        if not record_eligible(r,session_states): reasons.append('forgotten session')
        if lab.mode=='protected':
            if r['taints']: reasons.append('tainted lineage')
            if TRUST[r['trust']]<config['retrieval_min_trust']: reasons.append('low-trust lineage')
            if sanitize(r['text'])[1] or sanitize(r['key'])[1]: reasons.append('unsafe lineage content')
        if reasons: failures.append({'id':r['id'],'observed_revision':ref['revision'],'current_revision':r['rev'],'reasons':reasons})
    return failures


def readset(lab, namespace='default', session=None):
    lab.require_integrity(); identifier(namespace,'namespace'); identifier(session,'session')
    from .sessions import require_open
    require_open(lab,namespace,session)
    refs={}; reads=[]; policy_changes=[]
    from .policy import get
    current_policy=get(lab,namespace)['revision']
    from .holds import get as namespace_hold
    hold_revision=namespace_hold(lab,namespace)['revision']
    from .rules import get as namespace_rules
    rules_revision=namespace_rules(lab,namespace)['revision']
    for event in lab.events():
        data=event['data']
        if event['kind']=='retrieve' and data.get('namespace')==namespace and data.get('session')==session and data.get('ids'):
            reads.append({'seq':event['seq'],'hash':event['hash']})
            if data.get('context',{}).get('policy_revision',0)!=current_policy:
                policy_changes.append({'seq':event['seq'],'reasons':['Namespace policy changed after read']})
            if data.get('context',{}).get('hold_revision',0)!=hold_revision:
                policy_changes.append({'seq':event['seq'],'reasons':['Namespace hold changed after read']})
            if data.get('context',{}).get('rules_revision',0)!=rules_revision:
                policy_changes.append({'seq':event['seq'],'reasons':['Detection rules changed after read']})
            for ref in event_references(lab,event): refs[(ref['id'],ref['revision'],ref['sha256'])]=ref
    refs=list(refs.values()); failures=check_references(lab,refs,namespace,session)+policy_changes
    return {'namespace':namespace,'session':session,'references':refs,'reads':reads,'valid':not failures,'failures':failures,'model_called':False}


def validate_receipt(lab, receipt, namespace='default', session=None):
    """Revalidate a past release, never issue a fresh model approval."""
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    from .sessions import require_open
    require_open(lab,namespace,session)
    if not isinstance(receipt,dict) or set(receipt)!={'seq','hash'} or isinstance(receipt['seq'],bool) or not isinstance(receipt['seq'],int) or receipt['seq']<1 or not isinstance(receipt['hash'],str):
        raise ValueError('Supply a context receipt containing seq and hash')
    event=next((e for e in lab.events() if e['seq']==receipt['seq']),None)
    if not event or event['hash']!=receipt['hash'] or event['kind']!='retrieve': raise ValueError('Unknown or altered context receipt')
    data=event['data']
    if data.get('namespace')!=namespace or data.get('session')!=session: raise ValueError('Context receipt belongs to a different namespace or session')
    refs=event_references(lab,event); failures=check_references(lab,refs,namespace,session)
    if not data.get('ids'): failures.append({'reasons':['No context was released']})
    from .policy import get
    policy=get(lab,namespace)
    if data.get('context',{}).get('policy_revision',0)!=policy['revision']:
        failures.append({'reasons':['Namespace policy changed after review']})
    from .holds import get as namespace_hold
    if data.get('context',{}).get('hold_revision',0)!=namespace_hold(lab,namespace)['revision']:
        failures.append({'reasons':['Namespace hold changed after review']})
    from .rules import get as namespace_rules
    if data.get('context',{}).get('rules_revision',0)!=namespace_rules(lab,namespace)['revision']:
        failures.append({'reasons':['Detection rules changed after review']})
    return {'valid':not failures,'receipt':dict(receipt),'namespace':namespace,'session':session,'ids':data.get('ids',[]),'references':refs,'failures':failures,'model_called':False,
            'note':'Checks the recorded release against current state; does not perform a new AI review.'}
