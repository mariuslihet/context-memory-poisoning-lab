"""Selective provenance evidence, explicitly separate from approved model context."""
import hashlib
import hmac
import json
import os
import math
import re
import time
from pathlib import Path
from blake3 import blake3
from .gpu import canonical
from .store import identifier, valid, record_schema, TRUST, digest
from .seals import read_key

FORMAT='memory-lab-capsule-v1'
MAX_BYTES=8*1024*1024


def _digests(payload):
    raw=canonical(payload).encode()
    if len(raw)>MAX_BYTES: raise ValueError('Capsule exceeds 8 MB')
    return {'sha256':hashlib.sha256(raw).hexdigest(),'blake3':blake3(raw).hexdigest()}


def _controls(events, namespace, source_ids, session_ids, memory_ids):
    from .policy import DEFAULT
    registry={}; sessions={}; limits={}
    hold={'revision':0,'blocked':[]}; rules={'revision':0,'sha256':digest([])}
    policy={'namespace':namespace,'revision':0,'config':dict(DEFAULT),'event':None}
    for event in events:
        data=event['data']; kind=event['kind']
        if kind=='lifetime_begin':
            for target in data['targets']:
                if target['id'] in memory_ids: limits[target['id']]=min(limits.get(target['id'],float('inf')),target['expires'])
        if data.get('namespace')!=namespace: continue
        if kind in {'source_begin','source_complete','source_revoke'} and data.get('source_id') in source_ids:
            source=registry.setdefault(data['source_id'],{'source_id':data['source_id'],'namespace':namespace,'active_version':None,'revoked':False})
            if kind=='source_complete': source['active_version']=data['version']
            if kind=='source_revoke': source['revoked']=True
        if kind in {'session_open','session_close','session_forget'} and data.get('session') in session_ids:
            state=sessions.setdefault(data['session'],{'namespace':namespace,'session':data['session'],'status':'OPEN'})
            if kind=='session_close': state['status']='CLOSED'
            if kind=='session_forget': state['status']='FORGOTTEN'
        if kind=='namespace_hold': hold={'revision':data['revision'],'blocked':data['blocked']}
        if kind=='rules_change': rules={'revision':data['revision'],'sha256':digest(data['rules'])}
        if kind=='policy_change': policy={'namespace':namespace,'revision':data['revision'],'config':data['config'],'event':event['seq']}
    return {'sources':[registry[sid] for sid in sorted(registry)],'sessions':list(sessions.values()),'lifetime_caps':limits,'hold':hold,'rules':rules,'policy':policy}


def create(lab, ids, namespace='default', session=None):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if not isinstance(ids,list) or not 1<=len(ids)<=16 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids): raise ValueError('Select 1-16 distinct memory IDs')
    for mid in ids: identifier(mid,'memory ID')
    current={r['id']:r for r in lab.records()}; historical={(r['id'],r['rev']):r for r in lab.history()}
    selected=[]
    for mid in ids:
        r=lab.get(mid); selected.append([mid,r['rev']])
        if r['namespace']!=namespace or (r['scope']=='session' and r['session']!=session): raise ValueError('Selected memory is outside capsule visibility')
    revisions={}; witnesses={}; pending=[tuple(ref) for ref in selected]
    while pending:
        ref=pending.pop()
        if ref in revisions: continue
        r=historical[ref]
        if r['namespace']!=namespace or (r['scope']=='session' and r['session']!=session): raise ValueError('Ancestor is outside capsule visibility')
        revisions[ref]=r; witnesses[r['id']]=[r['id'],current[r['id']]['rev']]
        pending.extend(tuple(p) for p in r['parent_revisions']); pending.append(tuple(witnesses[r['id']]))
        if len(revisions)>1024: raise ValueError('Capsule exceeds 1024 revisions; select a smaller lineage')
    source_ids={r['source']['id'] for r in revisions.values() if r.get('source')}
    session_ids={r['session'] for r in revisions.values()}
    integrity=lab.verify()
    payload={'namespace':namespace,'session':session,'captured':time.time(),'sequence':integrity['events'],'ledger_head':integrity['head'],
             'selected':selected,'revisions':list(revisions.values()),'current':list(witnesses.values()),
             'controls':_controls(lab.events(),namespace,source_ids,session_ids,set(witnesses))}
    bundle={'format':FORMAT,'payload':payload,**_digests(payload)}
    if len(canonical(bundle).encode())>MAX_BYTES: raise ValueError('Capsule exceeds 8 MB')
    checked=verify(bundle)
    if not checked['ok']: raise ValueError('Capsule validation failed: '+'; '.join(checked['errors']))
    return bundle


def _authentication(bundle, key):
    return {'format':FORMAT,'sha256':bundle['sha256'],'blake3':bundle['blake3'],'key_id':hashlib.sha256(key).hexdigest()}


def attest(bundle, key):
    if not isinstance(key,bytes) or len(key)!=32: raise ValueError('Capsule authentication requires a 32-byte key')
    if not verify(bundle)['ok']: raise ValueError('Cannot authenticate an invalid capsule')
    fields=_authentication(bundle,key)
    return {**bundle,'attestation':{**fields,'hmac_sha256':hmac.new(key,canonical(fields).encode(),hashlib.sha256).hexdigest()}}


def verify(bundle, key=None):
    errors=[]; count=0; authenticated=None
    try:
        if not isinstance(bundle,dict) or not {'format','payload','sha256','blake3'}<=bundle.keys() or bundle.keys()-{'format','payload','sha256','blake3','attestation'} or bundle['format']!=FORMAT: raise ValueError('Invalid capsule format')
        payload=bundle['payload']
        fields={'namespace','session','captured','sequence','ledger_head','selected','revisions','current','controls'}
        if not isinstance(payload,dict) or set(payload)!=fields: raise ValueError('Invalid capsule payload')
        identifier(payload['namespace'],'capsule namespace')
        if payload['session'] is not None: identifier(payload['session'],'capsule session')
        if isinstance(payload['captured'],bool) or not isinstance(payload['captured'],(int,float)) or not math.isfinite(payload['captured']) or payload['captured']<=0: raise ValueError('Invalid capsule timestamp')
        if isinstance(payload['sequence'],bool) or not isinstance(payload['sequence'],int) or payload['sequence']<0 or not isinstance(payload['ledger_head'],str) or not re.fullmatch('[a-f0-9]{64}',payload['ledger_head']): raise ValueError('Invalid capsule ledger anchor')
        if any(bundle[k]!=v for k,v in _digests(payload).items()): raise ValueError('Capsule digest mismatch')
        if not isinstance(payload['revisions'],list) or not 1<=len(payload['revisions'])<=1024: raise ValueError('Invalid capsule revision count')
        records={}
        for r in payload['revisions']:
            if not record_schema(r) or not valid(r): raise ValueError('Invalid capsule record schema or digest')
            if r['namespace']!=payload['namespace'] or (r['scope']=='session' and r['session']!=payload['session']): raise ValueError('Capsule contains out-of-scope memory')
            ref=(r['id'],r['rev'])
            if ref in records: raise ValueError('Repeated capsule revision')
            records[ref]=r
        count=len(records)
        def refs(value):
            if not isinstance(value,list) or not value: raise ValueError('Invalid capsule references')
            result=[]
            for ref in value:
                if not isinstance(ref,list) or len(ref)!=2 or not isinstance(ref[0],str) or isinstance(ref[1],bool) or not isinstance(ref[1],int) or tuple(ref) not in records: raise ValueError('Missing capsule revision reference')
                result.append(tuple(ref))
            if len(set(result))!=len(result): raise ValueError('Repeated capsule reference')
            return result
        selected=refs(payload['selected']); current_refs=refs(payload['current'])
        if len(selected)>16: raise ValueError('Too many selected capsule memories')
        current={ref[0]:ref for ref in current_refs}
        if len(current)!=len(current_refs) or any(current.get(ref[0])!=ref for ref in selected): raise ValueError('Selected memory is not its captured current revision')
        if any(ref[1]!=max(p[1] for p in records if p[0]==ref[0]) for ref in current_refs): raise ValueError('Current witness is older than an included revision')
        visited=set(); pending=list(selected)
        while pending:
            ref=pending.pop()
            if ref in visited: continue
            visited.add(ref); r=records[ref]
            if r['id'] not in current: raise ValueError('Missing current state witness')
            pending.append(current[r['id']])
            for parent in r['parent_revisions']:
                pref=tuple(parent)
                if pref not in records: raise ValueError('Missing parent revision')
                a=records[pref]
                if TRUST[r['trust']]>TRUST[a['trust']] or r['expires']>a['expires']+.001 or not set(a['taints'])<=set(r['taints']) or (a['scope']=='session' and (r['scope']!='session' or a['session']!=r['session'])): raise ValueError('Invalid capsule parent inheritance')
                pending.append(pref)
        if visited!=set(records): raise ValueError('Capsule contains unrelated revisions')
        if any(ref[0] not in {p[0] for p in visited} for ref in current_refs): raise ValueError('Unrelated current state witness')
        complete=set()
        for root in records:
            stack=[(root,False)]; visiting=set()
            while stack:
                ref,leaving=stack.pop()
                if leaving:
                    visiting.remove(ref); complete.add(ref); continue
                if ref in visiting: raise ValueError('Capsule parent graph contains a cycle')
                if ref in complete: continue
                visiting.add(ref); stack.append((ref,True))
                stack.extend((tuple(parent),False) for parent in records[ref]['parent_revisions'])
        controls=payload['controls']
        if not isinstance(controls,dict) or set(controls)!={'sources','sessions','lifetime_caps','hold','rules','policy'}: raise ValueError('Invalid capsule controls')
        source_ids={r['source']['id'] for r in records.values() if r.get('source')}
        session_ids={r['session'] for r in records.values()}
        if not isinstance(controls['sources'],list) or not isinstance(controls['sessions'],list): raise ValueError('Invalid capsule registries')
        seen_sources=set(); seen_sessions=set()
        for source in controls['sources']:
            if not isinstance(source,dict) or set(source)!={'source_id','namespace','active_version','revoked'} or source['namespace']!=payload['namespace'] or source['source_id'] not in source_ids or source['source_id'] in seen_sources or not isinstance(source['revoked'],bool): raise ValueError('Invalid capsule source witness')
            if source['active_version'] is not None and (not isinstance(source['active_version'],str) or not re.fullmatch('[a-f0-9]{64}',source['active_version'])): raise ValueError('Invalid source version')
            seen_sources.add(source['source_id'])
        if seen_sources!=source_ids: raise ValueError('Missing source witness')
        for state in controls['sessions']:
            if not isinstance(state,dict) or set(state)!={'namespace','session','status'} or state['namespace']!=payload['namespace'] or state['session'] not in session_ids or state['session'] in seen_sessions or state['status'] not in {'OPEN','CLOSED','FORGOTTEN'}: raise ValueError('Invalid capsule session witness')
            seen_sessions.add(state['session'])
        limits=controls['lifetime_caps']
        if not isinstance(limits,dict) or any(mid not in current or isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<=0 for mid,value in limits.items()): raise ValueError('Invalid capsule lifetime caps')
        hold=controls['hold']; rules=controls['rules']; policy=controls['policy']
        if not isinstance(hold,dict) or set(hold)!={'revision','blocked'} or not isinstance(hold['blocked'],list) or any(op not in {'read','write','sink'} for op in hold['blocked']) or len(set(hold['blocked']))!=len(hold['blocked']): raise ValueError('Invalid capsule hold state')
        if not isinstance(rules,dict) or set(rules)!={'revision','sha256'} or not isinstance(rules['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',rules['sha256']): raise ValueError('Invalid capsule rule state')
        if not isinstance(policy,dict) or set(policy)!={'namespace','revision','config','event'} or policy['namespace']!=payload['namespace']: raise ValueError('Invalid capsule policy state')
        for state in (hold,rules,policy):
            if isinstance(state['revision'],bool) or not isinstance(state['revision'],int) or not 0<=state['revision']<=payload['sequence']: raise ValueError('Invalid control revision')
        if hold['revision']==0 and hold['blocked']: raise ValueError('Unversioned capsule hold')
        if rules['revision']==0 and rules['sha256']!=digest([]): raise ValueError('Unversioned capsule rules')
        from .policy import DEFAULT
        config=policy['config']
        if not isinstance(config,dict) or set(config)!=set(DEFAULT) or config['write_policy'] not in {'standard','strict'}: raise ValueError('Invalid capsule policy config')
        for setting,bounds in {'retrieval_min_trust':(1,3),'max_context_chars':(512,16000),'session_write_limit':(1,30),'step_write_limit':(1,5)}.items():
            value=config[setting]
            if isinstance(value,bool) or not isinstance(value,int) or not bounds[0]<=value<=bounds[1]: raise ValueError('Invalid capsule policy limit')
        if policy['revision']==0:
            if policy['event'] is not None or config!=DEFAULT: raise ValueError('Unversioned capsule policy')
        elif isinstance(policy['event'],bool) or not isinstance(policy['event'],int) or not 1<=policy['event']<=payload['sequence']: raise ValueError('Invalid capsule policy event')
        if 'attestation' in bundle:
            attestation=bundle['attestation']
            if not isinstance(attestation,dict) or set(attestation)!={'format','sha256','blake3','key_id','hmac_sha256'} or any(attestation[k]!=bundle[k] for k in ('format','sha256','blake3')) or any(not isinstance(attestation[k],str) or not re.fullmatch('[a-f0-9]{64}',attestation[k]) for k in ('key_id','hmac_sha256')): raise ValueError('Invalid capsule attestation')
        if key is not None:
            if not isinstance(key,bytes) or len(key)!=32: raise ValueError('Capsule authentication requires a 32-byte key')
            expected=_authentication(bundle,key); attestation=bundle.get('attestation')
            signature=hmac.new(key,canonical(expected).encode(),hashlib.sha256).hexdigest()
            if not isinstance(attestation,dict) or any(attestation[k]!=v for k,v in expected.items()): raise ValueError('Capsule authentication failed')
            if not hmac.compare_digest(attestation['hmac_sha256'],signature): raise ValueError('Capsule authentication failed')
            authenticated=True
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError) as error:
        errors.append(str(error)); authenticated=False if key is not None else None
    return {'ok':not errors,'errors':errors,'revisions':count,'authenticated':authenticated,'model_called':False,
            'note':'Selective record/lineage consistency, not a complete ledger-membership proof or approved model context. Authentication is unchecked unless a private key is supplied.'}


def write(lab, ids, output, namespace='default', session=None, key_file=None):
    bundle=create(lab,ids,namespace,session)
    if key_file is not None: bundle=attest(bundle,read_key(key_file))
    if len(canonical(bundle).encode())>MAX_BYTES: raise ValueError('Capsule exceeds 8 MB')
    path=Path(output)
    with path.open('x',encoding='utf-8') as stream:
        stream.write(canonical(bundle)+'\n'); stream.flush(); os.fsync(stream.fileno())
    return {'capsule':str(path.resolve()),'sha256':bundle['sha256'],'revisions':len(bundle['payload']['revisions']),'authenticated':key_file is not None,'model_called':False}


def verify_file(file, key_file=None):
    with Path(file).open('rb') as stream: raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Capsule exceeds 8 MB')
    return verify(json.loads(raw.decode('utf-8-sig')),read_key(key_file) if key_file is not None else None)


def check_local(lab, bundle):
    result=verify(bundle)
    if not result['ok']: return {**result,'membership_checked':False}
    lab.require_integrity(); payload=bundle['payload']; events=lab.events(); count=payload['sequence']
    if count>len(events) or (events[count-1]['hash'] if count else '0'*64)!=payload['ledger_head']:
        return {**result,'ok':False,'errors':['Capsule anchor does not match local ledger'],'membership_checked':True}
    actual={}; current={}
    for event in events[:count]:
        if event.get('revision'):
            r=event['revision']; actual[(r['id'],r['rev'])]=r; current[r['id']]=r['rev']
    errors=[]
    for r in payload['revisions']:
        if actual.get((r['id'],r['rev']))!=r: errors.append('Capsule record differs from anchored local history')
    if any(current.get(mid)!=rev for mid,rev in payload['current']): errors.append('Capsule state witness differs from anchored local history')
    source_ids={r['source']['id'] for r in payload['revisions'] if r.get('source')}
    session_ids={r['session'] for r in payload['revisions']}
    expected_controls=_controls(events[:count],payload['namespace'],source_ids,session_ids,{mid for mid,_ in payload['current']})
    if expected_controls!=payload['controls']: errors.append('Capsule controls differ from anchored local history')
    return {**result,'ok':not errors,'errors':errors,'membership_checked':True,'ledger_extended':count<len(events),'at_current_head':count==len(events),
            'note':'Checks membership and controls at the captured local ledger anchor. Current release eligibility is not asserted.'}
