"""Deterministic rule assertions against pinned actual stored revisions."""
from .store import identifier,digest
from .rules import validate as validate_rules,match
from .gpu import canonical


def validate(suite):
    if not isinstance(suite,dict) or set(suite)!={'rules','cases'}: raise ValueError('Rule suite requires rules and cases')
    rules=validate_rules(suite['rules']); known={rule['id'] for rule in rules}; cases=suite['cases']; seen=set(); checked=[]
    if not isinstance(cases,list) or not 1<=len(cases)<=16: raise ValueError('Select 1-16 actual stored rule cases')
    for case in cases:
        if not isinstance(case,dict) or set(case)!={'id','memory_id','revision','sha256','expected'}: raise ValueError('Rule case requires id, memory_id, revision, sha256 and expected rule IDs')
        cid=identifier(case['id'],'rule case ID',64); identifier(case['memory_id'],'case memory ID')
        if cid in seen or type(case['revision']) is not int or case['revision']<1: raise ValueError('Invalid or duplicate rule case')
        import re
        if not isinstance(case['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',case['sha256']): raise ValueError('Invalid case revision hash')
        expected=case['expected']
        if not isinstance(expected,list) or any(not isinstance(value,str) or value not in known for value in expected) or len(set(expected))!=len(expected): raise ValueError('Expected rule IDs must be distinct members of the proposal')
        seen.add(cid); checked.append({**case,'expected':sorted(expected)})
    return {'rules':rules,'cases':checked}


def _evaluate(suite,records,namespace,session):
    results=[]
    for case in suite['cases']:
        record=records.get(case['memory_id'])
        if not record or record['namespace']!=namespace or (record['scope']=='session' and record['session']!=session): raise ValueError('Rule case is outside visibility')
        if record['rev']!=case['revision'] or record['sha256']!=case['sha256']: raise ValueError('Stored rule case changed; refresh its revision reference')
        matched=match(suite['rules'],record['text'],record['key'],record['channel'])
        results.append({'id':case['id'],'memory_id':record['id'],'revision':record['rev'],'sha256':record['sha256'],'matched':matched,'expected':case['expected'],
                        'passed':sorted(hit['id'] for hit in matched)==case['expected']})
    return results


def run(lab,suite,namespace='default',session=None,persist=False):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if type(persist) is not bool: raise ValueError('persist must be boolean')
    suite=validate(suite); results=_evaluate(suite,{r['id']:r for r in lab.records()},namespace,session)
    head=lab.verify()['head']; passed=all(row['passed'] for row in results)
    result={'namespace':namespace,'session':session,'suite':suite,'sha256':digest(suite),'rules_sha256':digest(suite['rules']),'results':results,'passed':passed,'tested_head':head,
            'model_called':False,'persisted':persist,'note':'Operator expectations compared with actual deterministic matches on current stored text/key/channel. This is not a model verdict or proof of general rule quality.'}
    if persist:
        event=lab.event('rule_test',{key:result[key] for key in ('namespace','session','suite','sha256','rules_sha256','results','passed','tested_head')})
        result['receipt']={'seq':event['seq'],'hash':event['hash']}
    else: result['receipt']=None
    return result


def _receipt(event,receipt,records,namespace,session,rules):
    if not isinstance(receipt,dict) or set(receipt)!={'seq','hash'} or type(receipt['seq']) is not int or not event or event['seq']!=receipt['seq'] or event['hash']!=receipt['hash'] or event['kind']!='rule_test': raise ValueError('Unknown or altered rule-test receipt')
    data=event['data']
    if data['namespace']!=namespace or (data['session'] is not None and data['session']!=session) or data['rules_sha256']!=digest(validate_rules(rules)) or data['passed'] is not True: raise ValueError('Rule-test receipt does not approve this rule proposal or visibility')
    # Re-evaluate the exact pinned cases against current records. Stale input
    # cannot authorize a different deployment, even when the proposal is equal.
    results=_evaluate(data['suite'],records,namespace,data['session'])
    if canonical(results)!=canonical(data['results']) or not all(row['passed'] for row in results): raise ValueError('Rule-test input or matches changed')


def check_receipt(lab,receipt,rules,namespace='default',session=None):
    lab.require_integrity()
    if not isinstance(receipt,dict): raise ValueError('Supply a rule-test receipt')
    event=next((event for event in lab.events() if event['seq']==receipt.get('seq')),None)
    _receipt(event,receipt,{record['id']:record for record in lab.records()},namespace,session,rules)
    return {'ok':True,'receipt':dict(receipt),'rules_sha256':digest(validate_rules(rules)),'model_called':False}


def audit_events(events):
    errors=[]; records={}
    for event in events:
        data=event['data']; revision=event.get('revision')
        try:
            if event['kind']=='rule_test':
                required={'namespace','session','suite','sha256','rules_sha256','results','passed','tested_head'}
                if set(data)!=required or revision is not None: raise ValueError('invalid rule-test receipt fields')
                ns=identifier(data['namespace'],'test namespace')
                if data['session'] is not None: identifier(data['session'],'test session')
                suite=validate(data['suite']); results=_evaluate(suite,records,ns,data['session'])
                if suite!=data['suite'] or data['sha256']!=digest(suite) or data['rules_sha256']!=digest(suite['rules']) or data['tested_head']!=event['prev']: raise ValueError('rule-test manifest or head mismatch')
                if canonical(results)!=canonical(data['results']) or type(data['passed']) is not bool or data['passed']!=all(row['passed'] for row in results): raise ValueError('rule-test result differs from actual stored evidence')
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error: errors.append('event '+str(event.get('seq'))+' rule_test: '+str(error))
        if isinstance(revision,dict) and isinstance(revision.get('id'),str): records[revision['id']]=revision
    return errors
