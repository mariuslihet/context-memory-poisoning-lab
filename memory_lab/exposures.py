"""Trace recorded context releases and downstream memory use, without inference."""
from collections import deque
from .store import identifier


def trace(lab,ids,namespace='default',session=None,include_attempts=False,limit=100,after_seq=0,after_hash=None):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if not isinstance(ids,list) or not 1<=len(ids)<=16 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids): raise ValueError('Select 1-16 distinct memory IDs')
    if type(include_attempts) is not bool or type(limit) is not int or not 1<=limit<=500 or type(after_seq) is not int or after_seq<0: raise ValueError('Invalid exposure trace options')
    records={r['id']:r for r in lab.records()}
    def visible(record): return record['namespace']==namespace and (record['scope']=='namespace' or record['session']==session)
    for mid in ids:
        identifier(mid,'memory ID')
        if mid not in records or not visible(records[mid]): raise ValueError('Exposure root is outside visibility')
    children={}
    for record in records.values():
        if not visible(record): continue
        for parent in record['parents']: children.setdefault(parent,[]).append(record['id'])
    paths={mid:[mid] for mid in ids}; pending=deque(ids)
    while pending:
        mid=pending.popleft()
        for child in children.get(mid,[]):
            if child in paths: continue
            paths[child]=paths[mid]+[child]; pending.append(child)
            if len(paths)>500: raise ValueError('Exposure lineage exceeds 500 memories; select a smaller scope')
    events=lab.events()
    if after_seq>len(events): raise ValueError('Exposure cursor is ahead of the ledger')
    expected_hash=events[after_seq-1]['hash'] if after_seq else '0'*64
    if (after_seq and after_hash is None) or (after_hash is not None and after_hash!=expected_hash): raise ValueError('Exposure cursor does not match this ledger')
    snapshot={}; matches=[]; sessions=set(); total=0; released_total=0; attempted_total=0; sink_total=0
    for event in events:
        data=event['data']; kind=event['kind']
        if event.get('revision'): snapshot[event['revision']['id']]=event['revision']
        if event['seq']<=after_seq or data.get('namespace')!=namespace or kind not in {'retrieve','sink'}: continue
        # A receipt is reported only when every memory it names is visible.
        # Mixing private session material into a namespace read does not expose
        # that private receipt through a different investigation session.
        named=set(data.get('candidate_ids',[]))|set(data.get('ids',[]))|set(data.get('ancestors',[]))
        if any(mid not in snapshot or not visible(snapshot[mid]) for mid in named): continue
        released=[mid for mid in data.get('ids',[]) if mid in paths] if kind=='retrieve' else []
        candidates=[mid for mid in data.get('candidate_ids',[]) if mid in paths] if kind=='retrieve' else []
        sink_ids=[mid for mid in data.get('ancestors',data.get('ids',[])) if mid in paths] if kind=='sink' else []
        if kind=='retrieve' and not released and not (include_attempts and candidates): continue
        if kind=='sink' and not sink_ids: continue
        total+=1
        if kind=='retrieve':
            released_total+=bool(released); attempted_total+=not bool(released)
            if released and data.get('session') is not None: sessions.add(data['session'])
            refs=data.get('read_refs')
            if refs is None:
                seen=set(); queue=list(data.get('ids',[])); refs=[]
                while queue:
                    mid=queue.pop()
                    if mid in seen: continue
                    stored=snapshot.get(mid)
                    if stored is None: raise ValueError('Legacy read refers to a missing revision')
                    seen.add(mid); refs.append({'id':mid,'revision':stored['rev'],'sha256':stored['sha256']}); queue.extend(stored['parents'])
            matched_refs=[ref for ref in refs if ref['id'] in paths]
            row={'kind':'context_release' if released else 'retrieval_attempt','receipt':{'seq':event['seq'],'hash':event['hash']},'time':event['time'],
                 'session':data.get('session'),'query':data.get('query',''),'released_ids':released,'candidate_ids':candidates,'read_refs':matched_refs,
                 'review_risk':data.get('review',{}).get('risk'),'revision_drift':[ref['id'] for ref in matched_refs if records[ref['id']]['rev']!=ref['revision'] or records[ref['id']]['sha256']!=ref['sha256']]}
        else:
            sink_total+=1
            row={'kind':'sink_attempt','receipt':{'seq':event['seq'],'hash':event['hash']},'time':event['time'],'matched_ids':sink_ids,'allowed':data.get('allowed') is True,
                 'note':'A recorded authorization decision for the lab-local marker; it is not proof that an external action occurred.'}
        if len(matches)<limit: matches.append(row)
    descendants=[{'id':mid,'revision':records[mid]['rev'],'sha256':records[mid]['sha256'],'state':records[mid]['state'],'session':records[mid]['session'],
                  'path':path[:32],'path_truncated':len(path)>32} for mid,path in paths.items() if mid not in ids]
    next_seq=matches[-1]['receipt']['seq'] if total>len(matches) else len(events)
    return {'namespace':namespace,'session':session,'ids':ids,'head':lab.verify()['head'],'after_seq':after_seq,'records':matches,'matched':total,
            'released_contexts':released_total,'unreleased_attempts':attempted_total,'sink_attempts':sink_total,'affected_sessions':sorted(sessions),'descendants':descendants,
            'has_more':total>len(matches),'next_after_seq':next_seq,'next_after_hash':events[next_seq-1]['hash'] if next_seq else '0'*64,'model_called':False,'persisted':False,
            'note':'Recorded releases show that context was returned at that time, not that it influenced a model. Candidate-only attempts are never counted as releases. This does not issue a new safety approval.'}
