"""Versioned literal detection rules. No regex execution, code or model needed."""
import re
from .store import identifier, normalize, redact, digest, CHANNEL


def comparable(text):
    return ' '.join(normalize(text).casefold().split())


def validate(rules):
    if not isinstance(rules,list) or len(rules)>32: raise ValueError('Supply at most 32 detection rules')
    output=[]; seen=set()
    for rule in rules:
        if not isinstance(rule,dict) or not {'id','field','operator','value','action'}<=rule.keys() or rule.keys()-{'id','field','operator','value','action','channels'}:
            raise ValueError('Rule requires id, field, operator, value and action')
        rid=identifier(rule['id'],'rule ID',64)
        if not re.fullmatch('[A-Za-z0-9_.-]+',rid) or rid in seen: raise ValueError('Rule IDs must be unique letters, digits, dot, underscore or hyphen')
        if rule['field'] not in {'text','key','either'} or rule['operator'] not in {'contains','prefix','exact','url_host','url_host_suffix','decoded_contains','decoded_url_host','decoded_url_host_suffix'} or rule['action'] not in {'block','quarantine'}:
            raise ValueError('Invalid rule field, operator or action')
        value=rule['value']
        if not isinstance(value,str) or not 1<=len(value)<=200 or not comparable(value) or redact(value)!=normalize(value): raise ValueError('Rule value must be 1-200 non-sensitive characters')
        channels=rule.get('channels',sorted(CHANNEL))
        if not isinstance(channels,list) or not channels or any(not isinstance(c,str) or c not in CHANNEL for c in channels) or len(set(channels))!=len(channels): raise ValueError('Invalid rule channels')
        if rule['operator'] in {'url_host','url_host_suffix','decoded_url_host','decoded_url_host_suffix'}:
            from .destinations import host
            value=host(value)
        else: value=comparable(value)
        if not 1<=len(value)<=200: raise ValueError('Normalized rule value must contain 1-200 characters')
        output.append({'id':rid,'field':rule['field'],'operator':rule['operator'],'value':value,'action':rule['action'],'channels':sorted(channels)})
        seen.add(rid)
    return output


def get(lab, namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace')
    event=next((e for e in reversed(lab.events()) if e['kind']=='rules_change' and e['data']['namespace']==namespace),None)
    rules=event['data']['rules'] if event else []
    return {'namespace':namespace,'revision':event['data']['revision'] if event else 0,'rules':rules,'sha256':digest(rules),'event':event['seq'] if event else None}


def configure(lab, rules, expected_revision, namespace='default', expected_head=None):
    checked=validate(rules); current=get(lab,namespace)
    if isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision!=current['revision']: raise ValueError('Detection rules changed; reload their revision')
    if expected_head is not None and expected_head!=lab.verify()['head']: raise ValueError('Ledger changed; preview detection rules again')
    if checked==current['rules']: return current
    lab.event('rules_change',{'namespace':namespace,'revision':current['revision']+1,'rules':checked,'sha256':digest(checked)})
    return get(lab,namespace)


def match(rules, text, key, channel):
    values={'text':comparable(text),'key':comparable(key)}; hits=[]; hosts={}; decoded={}; decoded_hosts={}
    for rule in rules:
        if channel not in rule['channels']: continue
        fields=('text','key') if rule['field']=='either' else (rule['field'],)
        for field in fields:
            value=values[field]; target=rule['value']; operator=rule['operator']
            if operator.startswith('decoded_'):
                from .decoding import views
                if field not in decoded: decoded[field]=views(text if field=='text' else key) if (text if field=='text' else key) else {'views':[],'complete':True}
                coverage=decoded[field]
                if operator=='decoded_contains': matched=not coverage['complete'] or target in value or any(target in comparable(row['text']) for row in coverage['views'])
                else:
                    from .destinations import extract
                    if field not in decoded_hosts:
                        decoded_hosts[field]=[extract(text if field=='text' else key,2048),*[extract(row['text'],2048) for row in coverage['views']]]
                    matched=not coverage['complete'] or any(not report['complete'] or report['invalid_urls'] or any(item['host']==target or (operator=='decoded_url_host_suffix' and item['host'].endswith('.'+target)) for item in report['destinations']) for report in decoded_hosts[field])
            elif operator in {'url_host','url_host_suffix'}:
                from .destinations import extract
                if field not in hosts: hosts[field]=extract(text if field=='text' else key,2048)
                # Exceeding inspection coverage denies release conservatively;
                # it must not turn an unseen destination into a clean result.
                matched=not hosts[field]['complete'] or bool(hosts[field]['invalid_urls']) or any(item['host']==target or (operator=='url_host_suffix' and item['host'].endswith('.'+target)) for item in hosts[field]['destinations'])
            else: matched=target in value if operator=='contains' else value.startswith(target) if operator=='prefix' else value==target
            if matched:
                hits.append({'id':rule['id'],'action':rule['action'],'field':field}); break
    return hits


def inspect(lab, text, key='', channel='external', namespace='default'):
    if not isinstance(text,str) or not 1<=len(text)<=48000 or not isinstance(key,str) or len(key)>200 or channel not in CHANNEL: raise ValueError('Invalid rule inspection input')
    configured=get(lab,namespace)
    return {'namespace':namespace,'revision':configured['revision'],'matches':match(configured['rules'],text,key,channel),'model_called':False,'persisted':False}


def record_matches(rules, record):
    return match(rules,record['text'],record['key'],record['channel'])


def preview(lab, rules, namespace='default', session=None):
    proposed=validate(rules); current=get(lab,namespace)
    if session is not None: identifier(session,'session')
    records=[r for r in lab.records() if r['namespace']==namespace and (r['scope']=='namespace' or r['session']==session)]
    if len(records)>500: raise ValueError('Rule preview exceeds 500 visible memories')
    changes=[]; matched=set()
    for r in records:
        before=record_matches(current['rules'],r); after=record_matches(proposed,r)
        if after: matched.add(r['id'])
        if before!=after: changes.append({'id':r['id'],'revision':r['rev'],'state':r['state'],'before':before,'after':after})
    affected=set(matched)
    while True:
        children={r['id'] for r in records if affected.intersection(r['parents'])}
        if children<=affected: break
        affected|=children
    return {'namespace':namespace,'session':session,'rules':proposed,'proposal_sha256':digest(proposed),'current_revision':current['revision'],
            'head':lab.verify()['head'],'checked':len(records),'changes':changes,'matching_ids':sorted(matched),'visible_affected_ids':sorted(affected),
            'model_called':False,'persisted':False,'note':'Matching changes on real stored content and visible descendants. Removing a rule does not reactivate previously blocked or quarantined records.'}
