"""Literal HTTP(S) destination inspection. No DNS, sockets or URL fetching."""
import ipaddress
import re
from urllib.parse import urlsplit

URL=re.compile(r'\bhttps?://[^\s<>"\x27`]{1,2048}',re.I)


def host(value):
    if not isinstance(value,str) or not value or value!=value.strip() or len(value)>253 or any(c in value for c in '/@?#\\%'): raise ValueError('Supply a hostname or IP address without a URL, wildcard or credentials')
    value=value.removesuffix('.')
    if value.startswith('[') and value.endswith(']'): value=value[1:-1]
    try: return str(ipaddress.ip_address(value))
    except ValueError: pass
    try: ascii_host=value.encode('idna').decode('ascii').lower()
    except UnicodeError as exc: raise ValueError('Invalid destination hostname') from exc
    if len(ascii_host)>253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in ascii_host.split('.')): raise ValueError('Invalid destination hostname')
    return ascii_host


def extract(text,limit=128):
    if type(limit) is not int or not 1<=limit<=2048: raise ValueError('Invalid URL inspection limit')
    from .store import normalize
    rows=[]; invalid=0; truncated=False; normalized=normalize(text)
    for index,match in enumerate(URL.finditer(normalized)):
        if index>=limit: truncated=True; break
        if match.end()<len(normalized) and normalized[match.end()] not in ' \t\r\n<>"\x27`':
            truncated=True; invalid+=1; continue
        raw=match.group().rstrip('.,;!?)')
        try:
            parsed=urlsplit(raw)
            if not parsed.hostname: raise ValueError('Missing hostname')
            target=host(parsed.hostname)
            port=parsed.port
            if port is not None and not 1<=port<=65535: raise ValueError('Invalid port')
            rows.append({'host':target,'scheme':parsed.scheme.lower(),'port':port,'userinfo':parsed.username is not None})
        except ValueError: invalid+=1
    return {'destinations':rows,'invalid_urls':invalid,'complete':not truncated,'checked':len(rows)+invalid,
            'note':'Inspects literal HTTP(S) URLs only. Encoded or constructed URLs are not resolved, and no destination is contacted.'}


def inspect(text):
    if not isinstance(text,str) or not 1<=len(text)<=48000: raise ValueError('Supply 1-48000 characters')
    return {**extract(text),'model_called':False,'persisted':False}


def scan(lab,namespace='default',session=None,ids=None,max_urls=2048):
    from .store import identifier
    lab.require_integrity(); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if type(max_urls) is not int or not 1<=max_urls<=10000: raise ValueError('URL scan budget must be 1-10000')
    if ids is not None and (not isinstance(ids,list) or not 1<=len(ids)<=16 or any(not isinstance(mid,str) for mid in ids) or len(set(ids))!=len(ids)): raise ValueError('Select 1-16 distinct memory IDs')
    visible=[r for r in lab.records() if r['namespace']==namespace and (r['scope']=='namespace' or r['session']==session)]
    if ids is not None:
        known={r['id'] for r in visible}
        if any(mid not in known for mid in ids): raise ValueError('Destination selection is outside visibility')
        visible=[r for r in visible if r['id'] in ids]
    if len(visible)>500: raise ValueError('Destination scan exceeds 500 memories; select specific IDs')
    rows=[]; counts={}; checked=0; incomplete=[]; invalid=0
    for record in visible:
        if checked>=max_urls:
            incomplete.append(record['id']); continue
        result=extract(record['key']+'\n'+record['text'],min(2048,max_urls-checked))
        checked+=result['checked']; invalid+=result['invalid_urls']
        if not result['complete']: incomplete.append(record['id'])
        if result['destinations'] or result['invalid_urls'] or not result['complete']:
            rows.append({'id':record['id'],'revision':record['rev'],'sha256':record['sha256'],'state':record['state'],'destinations':result['destinations'],'invalid_urls':result['invalid_urls'],'complete':result['complete']})
            for entry in result['destinations']: counts[entry['host']]=counts.get(entry['host'],0)+1
    return {'namespace':namespace,'session':session,'head':lab.verify()['head'],'records':rows,'hosts':counts,'checked_urls':checked,'invalid_urls':invalid,
            'complete':not incomplete,'incomplete_ids':incomplete,'model_called':False,'persisted':False,
            'note':'Current stored literal HTTP(S) destinations, including inactive records. Counts do not establish that a connection happened or that a host is safe.'}
