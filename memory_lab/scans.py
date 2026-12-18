"""Deterministic rescans of real memory and current lineage; no model reviews."""
import time
from collections import deque
from .store import identifier, sanitize
from .rules import get as rules_get, record_matches
from .sources import sources, source_eligible
from .sessions import states, record_eligible
from .maintenance import pending_ids, bulk_apply


def scan(lab, namespace='default', session=None, include_inactive=False, ids=None, max_findings=1000, max_ancestors=10000):
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if not isinstance(include_inactive,bool): raise ValueError('include_inactive must be boolean')
    for value,ceiling in ((max_findings,1000),(max_ancestors,10000)):
        if isinstance(value,bool) or not isinstance(value,int) or not 1<=value<=ceiling: raise ValueError('Invalid scan work budget')
    records={r['id']:r for r in lab.records()}; configured=rules_get(lab,namespace)
    registry={(s['namespace'],s['source_id']):s for s in sources(lab,namespace)}
    sessions=states(lab); contained=pending_ids(lab); now=time.time()
    from .lifetimes import caps
    deadlines=caps(lab)
    visible=[r for r in records.values() if r['namespace']==namespace and (r['scope']=='namespace' or r['session']==session) and (include_inactive or r['state'] in {'ACTIVE','QUARANTINED','BLOCKED'})]
    if ids is not None:
        if not isinstance(ids,list) or not 1<=len(ids)<=100 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids): raise ValueError('Scan selection must contain 1-100 distinct memory IDs')
        for mid in ids: identifier(mid,'memory ID')
        visible_ids={r['id'] for r in visible}
        if any(mid not in visible_ids for mid in ids): raise ValueError('Scan selection contains an unknown, inactive or invisible memory')
        visible=[r for r in visible if r['id'] in ids]
    if len(visible)>500: raise ValueError('Scan exceeds 500 visible records; select a smaller namespace')
    rows=[]; total_findings=0; lineage_visits=0; incomplete=set(); rule_cache={}; content_cache={}
    for r in visible:
        findings=[]; finding_keys=set(); previous={r['id']:None}
        def add(code,ancestor=None):
            nonlocal total_findings
            mid=ancestor or r['id']; key=(code,mid)
            if key in finding_keys: return
            finding_keys.add(key)
            if total_findings>=max_findings:
                incomplete.add(r['id']); return
            path=[]; node=mid
            while node is not None:
                path.append(node); node=previous[node]
            path.reverse()
            findings.append({'code':code,'memory_id':mid,'path':path[:16],'path_length':len(path),'path_truncated':len(path)>16})
            total_findings+=1
        if r['id'] not in content_cache: content_cache[r['id']]={'content':sanitize(r['text'])[1],'key':sanitize(r['key'])[1]}
        for field,reasons in content_cache[r['id']].items():
            for reason in reasons: add(field+':'+reason)
        pending=deque([r['id']]); visited=set()
        while pending:
            if lineage_visits>=max_ancestors or len(visited)>=2048:
                incomplete.add(r['id']); break
            mid=pending.popleft(); lineage_visits+=1
            visited.add(mid); ancestor=records[mid]
            for parent in ancestor['parents']:
                if parent not in previous: previous[parent]=mid; pending.append(parent)
            if mid not in rule_cache: rule_cache[mid]=record_matches(configured['rules'],ancestor)
            if mid not in content_cache: content_cache[mid]={'content':sanitize(ancestor['text'])[1],'key':sanitize(ancestor['key'])[1]}
            for field,reasons in content_cache[mid].items():
                for reason in reasons: add(field+':'+reason,mid)
            for hit in rule_cache[mid]: add('rule:'+hit['action']+':'+hit['id'],mid)
            if not source_eligible(ancestor,registry): add('source unavailable or revoked',mid)
            if not record_eligible(ancestor,sessions): add('forgotten session',mid)
            if ancestor['expires']<=now: add('expired lineage',mid)
            if deadlines.get(mid,ancestor['expires'])<=now: add('lifetime cap elapsed',mid)
            if mid!=r['id'] and ancestor['state']!='ACTIVE': add('inactive ancestor',mid)
            if mid in contained: add('pending containment',mid)
        if r['state']=='ACTIVE' and r['taints']: add('tainted active memory')
        if findings:
            actions=['quarantine','rollback'] if r['state']=='ACTIVE' else ['rollback'] if r['state'] in {'QUARANTINED','BLOCKED','REJECTED'} else []
            rows.append({'id':r['id'],'revision':r['rev'],'sha256':r['sha256'],'key':r['key'],'state':r['state'],
                         'findings':findings,'recorded_reasons':r['reasons'],'containable':bool(actions),'actions':actions})
    return {'namespace':namespace,'session':session,'head':lab.verify()['head'],'rules_revision':configured['revision'],'selected_ids':ids,
            'checked':len(visible),'fully_checked':len(visible)-len(incomplete),'complete':not incomplete,'incomplete_ids':sorted(incomplete),
            'flagged':len(rows),'findings':total_findings,'lineage_visits':lineage_visits,'records':rows,'model_called':False,'persisted':False,
            'limits':{'findings':max_findings,'lineage_visits':max_ancestors,'ancestors_per_memory':2048,'path_nodes':16},
            'note':'Current deterministic findings on stored content and lineage, not a semantic safety verdict. Recorded reasons are historical evidence.'}


def contain(lab, ids, expected_head, reason, namespace='default', session=None, action='quarantine'):
    report=scan(lab,namespace,session,include_inactive=action=='rollback',ids=ids)
    if expected_head!=report['head']: raise ValueError('Ledger changed; run the memory scan again')
    if not isinstance(ids,list) or not 1<=len(ids)<=16: raise ValueError('Select 1-16 flagged memory IDs')
    flagged={r['id']:r for r in report['records']}
    if any(mid not in flagged for mid in ids): raise ValueError('Containment selection includes a memory without a current scan finding')
    return {**bulk_apply(lab,ids,action,reason,expected_head,namespace),'scan_head':report['head'],'model_called':False}
