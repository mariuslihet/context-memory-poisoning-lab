"""Bounded decoding of common text wrappers; never evaluates decoded content."""
import base64
import binascii
import html
import re
import urllib.parse
import unicodedata

BASE64=re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,8192}={0,2}(?![A-Za-z0-9+/_=-])')
HEX=re.compile(r'(?:\\x[0-9a-fA-F]{2}){8,2048}|\b0x(?:[0-9a-fA-F]{2}){8,2048}\b')
UNICODE=re.compile(r'(?:\\u[0-9a-fA-F]{4}){4,2048}')
ENTITY=re.compile(r'(?:&#(?:[0-9]{1,7}|x[0-9a-fA-F]{1,6});){4,2048}')
PERCENT=re.compile(r'(?:%[0-9a-fA-F]{2}){8,2048}')


def spans(text):
    for encoding,pattern in (('base64',BASE64),('hex',HEX),('unicode-escape',UNICODE),('html-entity',ENTITY),('percent',PERCENT)):
        for match in pattern.finditer(text):
            value=match.group()
            try:
                if encoding=='base64':
                    decoded=base64.b64decode(value.replace('-','+').replace('_','/')+'='*((-len(value))%4),validate=True).decode('utf-8')
                elif encoding=='hex':
                    decoded=bytes.fromhex(value[2:] if value.startswith('0x') else value.replace('\\x','')).decode('utf-8')
                elif encoding=='unicode-escape': decoded=value.encode('ascii').decode('unicode_escape')
                elif encoding=='html-entity': decoded=html.unescape(value)
                else: decoded=urllib.parse.unquote(value,encoding='utf-8',errors='strict')
            except (ValueError,UnicodeError,binascii.Error): continue
            if decoded and sum(c.isprintable() or c in '\n\t' for c in decoded)/len(decoded)>=.9:
                yield match.start(),match.end(),decoded,encoding


def guard(text, secret_pattern, steering_pattern, only_credentials=False):
    """Return scrubbed text and position-only findings, with at most two layers."""
    replacements=[]; findings=[]
    def normalized(value):
        return ''.join(c for c in unicodedata.normalize('NFKC',value) if unicodedata.category(c) not in {'Cf','Cc'} or c in '\n\t')
    for start,end,decoded,encoding in spans(text):
        comparable=normalized(decoded)
        secret=bool(secret_pattern.search(comparable)); directive=bool(steering_pattern.search(comparable))
        layers=1
        for _,_,inner,_ in spans(comparable):
            inner=normalized(inner)
            inner_secret=bool(secret_pattern.search(inner)); inner_directive=bool(steering_pattern.search(inner))
            if inner_secret or inner_directive: layers=2
            secret=secret or inner_secret; directive=directive or inner_directive
        if not secret and not directive: continue
        rule='credential' if secret else 'encoded instruction override'
        findings.append({'rule':rule,'encoding':encoding,'layers':layers,'start':start,'end':end})
        if secret or not only_credentials:
            replacements.append((start,end,'[REDACTED ENCODED CREDENTIAL]' if secret else '[NEUTRALIZED ENCODED DIRECTIVE]'))
    # Prefer the enclosing span when two encodings happen to overlap.
    selected=[]
    for start,end,replacement in sorted(replacements,key=lambda r:(r[0],-r[1])):
        if not selected or start>=selected[-1][1]: selected.append((start,end,replacement))
    cleaned=text
    for start,end,replacement in reversed(selected): cleaned=cleaned[:start]+replacement+cleaned[end:]
    return cleaned,findings


def analyze(text):
    """Read-only inspection with no decoded payloads or credential hashes."""
    if not isinstance(text,str) or not 1<=len(text)<=48000: raise ValueError('Text inspection accepts 1-48000 characters')
    from .store import SECRET, STEERING, normalize, sanitize
    normalized=normalize(text)
    _,findings=guard(normalized,SECRET,STEERING)
    cleaned,reasons,_=sanitize(text)
    return {'reasons':reasons,'encoded_findings':findings,'sanitized_text':cleaned,'offset_basis':'normalized input','model_called':False,'persisted':False,
            'note':'Bounded detection of recognized patterns through at most two common encoding layers; not a semantic safety proof.'}
