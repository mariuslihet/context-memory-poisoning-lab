"""Semantic verification of operator-control events, beyond their hash chain."""
import math
import re


def audit_events(events):
    from .store import identifier, redact, digest
    from .rules import validate as validate_rules
    errors=[]; records={}; rules={}; holds={}; batches={}
    def integer(value,minimum=0):
        return isinstance(value,int) and not isinstance(value,bool) and value>=minimum
    def number(value):
        return isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value)
    def reason(value):
        if not isinstance(value,str) or not 1<=len(value)<=500 or redact(value)!=value: raise ValueError('invalid control reason')
    for event in events:
        kind=event.get('kind'); data=event.get('data'); revision=event.get('revision')
        try:
            if kind in {'rules_change','namespace_hold','lifetime_begin','lifetime_revision','lifetime_complete','document_denied'}:
                if not isinstance(data,dict): raise ValueError('control data must be an object')
                namespace=identifier(data.get('namespace'),'control namespace')
            if kind=='rules_change':
                if set(data)!={'namespace','revision','rules','sha256'}: raise ValueError('invalid rule-change fields')
                previous=rules.get(namespace,{'revision':0,'rules':[]})
                if not integer(data['revision'],1) or data['revision']!=previous['revision']+1: raise ValueError('rule revision sequence mismatch')
                if validate_rules(data['rules'])!=data['rules'] or digest(data['rules'])!=data['sha256']: raise ValueError('rule configuration mismatch')
                rules[namespace]=data
            elif kind=='namespace_hold':
                if set(data)!={'namespace','revision','blocked','reason'}: raise ValueError('invalid hold fields')
                if not integer(data['revision'],1) or data['revision']!=holds.get(namespace,0)+1: raise ValueError('hold revision sequence mismatch')
                blocked=data['blocked']
                if not isinstance(blocked,list) or any(not isinstance(op,str) or op not in {'read','write','sink'} for op in blocked) or sorted(set(blocked))!=blocked: raise ValueError('invalid held operations')
                reason(data['reason']); holds[namespace]=data['revision']
            elif kind=='lifetime_begin':
                if set(data)!={'batch','namespace','reason','targets'}: raise ValueError('invalid lifetime intent fields')
                batch=identifier(data['batch'],'lifetime batch'); reason(data['reason'])
                if batch in batches: raise ValueError('repeated lifetime batch')
                targets=data['targets']
                if not isinstance(targets,list) or not 1<=len(targets)<=500: raise ValueError('invalid lifetime targets')
                seen=set()
                for target in targets:
                    if not isinstance(target,dict) or set(target)!={'id','revision','before','expires'}: raise ValueError('invalid lifetime target fields')
                    identifier(target['id'],'lifetime target')
                    prior=records.get(target['id'])
                    if not prior or target['id'] in seen or prior['namespace']!=namespace or prior['state'] not in {'ACTIVE','QUARANTINED'}: raise ValueError('invalid lifetime target state')
                    if not integer(target['revision'],1) or target['revision']!=prior['rev'] or not number(target['before']) or target['before']!=prior['expires']: raise ValueError('lifetime target revision mismatch')
                    if not number(target['expires']) or not prior['created']<target['expires']<prior['expires']: raise ValueError('lifetime intent does not shorten expiry')
                    seen.add(target['id'])
                batches[batch]={'namespace':namespace,'targets':{t['id']:t for t in targets},'changed':set(),'complete':False}
            elif kind in {'lifetime_revision','lifetime_complete'}:
                batch=batches.get(data.get('batch'))
                if not batch or batch['namespace']!=namespace or batch['complete']: raise ValueError('lifetime event has no pending intent')
                if kind=='lifetime_revision':
                    if set(data)!={'batch','namespace','reason'} or not isinstance(revision,dict): raise ValueError('invalid lifetime revision envelope')
                    reason(data['reason']); target=batch['targets'].get(revision.get('id')); prior=records.get(revision.get('id'))
                    if not target or not prior or revision['id'] in batch['changed']: raise ValueError('unexpected lifetime revision target')
                    immutable=set(prior)-{'rev','write_id','state','expires','sha256','blake3'}
                    if any(prior[k]!=revision.get(k) for k in immutable) or revision.get('rev')!=prior['rev']+1 or revision.get('write_id')==prior['write_id']: raise ValueError('lifetime revision changes immutable memory data')
                    if revision.get('expires')!=min(prior['expires'],target['expires']) or revision.get('state') not in {prior['state'],'EXPIRED'}: raise ValueError('invalid lifetime revision expiry or state')
                    batch['changed'].add(revision['id'])
                else:
                    if set(data)!={'batch','namespace','changed'} or not integer(data['changed']) or data['changed']!=len(batch['changed']): raise ValueError('lifetime completion count mismatch')
                    if any(records[mid]['state'] in {'ACTIVE','QUARANTINED'} and records[mid]['expires']>target['expires'] for mid,target in batch['targets'].items()): raise ValueError('lifetime batch completed before its targets')
                    batch['complete']=True
            elif kind=='document_denied':
                if set(data)!={'namespace','source_id','version','rules_revision','matches'}: raise ValueError('invalid document denial fields')
                identifier(data['source_id'],'source ID',120)
                if not isinstance(data['version'],str) or not re.fullmatch('[a-f0-9]{64}',data['version']): raise ValueError('invalid denied document version')
                configured=rules.get(namespace,{'revision':0,'rules':[]})
                if not integer(data['rules_revision']) or data['rules_revision']!=configured['revision']: raise ValueError('document denial rule revision mismatch')
                matches=data['matches']; known={r['id']:r for r in configured['rules']}; seen=set()
                if not isinstance(matches,list) or not 1<=len(matches)<=32: raise ValueError('invalid document denial matches')
                for hit in matches:
                    if not isinstance(hit,dict) or set(hit)!={'id','action','field'} or hit.get('id') not in known or hit['id'] in seen: raise ValueError('unknown denied-document rule')
                    rule=known[hit['id']]
                    if hit['action']!=rule['action'] or hit['field'] not in ({'text','key'} if rule['field']=='either' else {rule['field']}) or 'external' not in rule['channels']: raise ValueError('document denial rule mismatch')
                    seen.add(hit['id'])
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error:
            errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
        if isinstance(revision,dict) and isinstance(revision.get('id'),str): records[revision['id']]=revision
    from .intake_audit import audit_events as audit_intake
    errors.extend(audit_intake(events))
    from .incidents import audit_events as audit_incidents
    errors.extend(audit_incidents(events))
    from .operations import audit_events as audit_operations
    errors.extend(audit_operations(events))
    from .denials import audit_events as audit_denials
    errors.extend(audit_denials(events))
    from .corpora import audit_events as audit_corpora
    errors.extend(audit_corpora(events))
    from .exchange import audit_events as audit_exchange
    errors.extend(audit_exchange(events))
    from .profiles import audit_events as audit_profiles
    errors.extend(audit_profiles(events))
    from .source_evidence import audit_events as audit_sources
    errors.extend(audit_sources(events))
    from .rule_tests import audit_events as audit_rule_tests
    errors.extend(audit_rule_tests(events))
    return errors
