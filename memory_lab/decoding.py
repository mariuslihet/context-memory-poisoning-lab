"""Bounded common text-encoding views; never execute or fetch decoded content."""
from collections import deque
import re
import html
import base64
import binascii
from urllib.parse import unquote
from .textguard import spans

BASE64_TEXT=re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,192000}={0,2}(?![A-Za-z0-9+/_=-])')
HEX_TEXT=re.compile(r'(?:\\x[0-9a-fA-F]{2}){8,48000}|\b0x(?:[0-9a-fA-F]{2}){8,96000}\b')


def _candidates(value):
    yield from spans(value)
    # Keep whole bounded tokens too: splitting an encoded document at a
    # detector's token ceiling must not hide a phrase across that boundary.
    for pattern,encoding in ((BASE64_TEXT,'base64'),(HEX_TEXT,'hex')):
        for token in pattern.finditer(value):
            raw=token.group()
            try:
                if encoding=='base64': decoded=base64.b64decode(raw.replace('-','+').replace('_','/')+'='*((-len(raw))%4),validate=True).decode('utf-8')
                else: decoded=bytes.fromhex(raw[2:] if raw.startswith('0x') else raw.replace('\\x','')).decode('utf-8')
            except (ValueError,UnicodeError,binascii.Error): continue
            yield token.start(),token.end(),decoded,encoding
    if len(re.findall(r'\\u[0-9a-fA-F]{4}',value))>=4:
        decoded=re.sub(r'\\u([0-9a-fA-F]{4})',lambda match:chr(int(match.group(1),16)),value)
        if decoded!=value: yield 0,len(value),decoded,'unicode-escape'
    # URL quoting commonly leaves ASCII letters literal between % escapes.
    # Whole bounded views preserve those mixed sequences for policy matching.
    if len(re.findall(r'%[0-9a-fA-F]{2}',value))>=2:
        try:
            decoded=unquote(value,encoding='utf-8',errors='strict')
            if decoded!=value: yield 0,len(value),decoded,'percent'
        except UnicodeError: yield 0,len(value),None,'percent'
    if len(re.findall(r'&#(?:[0-9]{1,7}|x[0-9a-fA-F]{1,6});',value))>=2:
        decoded=html.unescape(value)
        if decoded!=value: yield 0,len(value),decoded,'html-entity'


def views(text,max_spans=256,max_decoded=65536):
    from .store import normalize
    if not isinstance(text,str) or not 1<=len(text)<=48000: raise ValueError('Supply 1-48000 characters')
    if type(max_spans) is not int or not 1<=max_spans<=256 or type(max_decoded) is not int or not 1<=max_decoded<=65536: raise ValueError('Invalid decoding work budget')
    normalized=normalize(text); pending=deque([(normalized,[],None)]); result=[]; characters=0; complete=len(normalized)<=192000
    incomplete_reason=None if complete else 'normalized_input_limit'
    if not complete: pending.clear()
    while pending and complete:
        value,path,root=pending.popleft()
        seen=set()
        for start,end,decoded,encoding in _candidates(value):
            signature=(start,end,decoded,encoding)
            if signature in seen: continue
            seen.add(signature)
            if decoded is None:
                complete=False; incomplete_reason='invalid_utf8_percent_encoding'; break
            # JSON/Unicode wrappers can represent one supplementary character
            # with a UTF-16 surrogate pair; compare it as that actual character.
            decoded=decoded.encode('utf-16','surrogatepass').decode('utf-16','surrogatepass')
            decoded=normalize(decoded)
            if len(result)>=max_spans or characters+len(decoded)>max_decoded:
                complete=False; incomplete_reason='decoded_work_budget'; break
            start,end=root if root is not None else (start,end)
            chain=[*path,encoding]; characters+=len(decoded)
            result.append({'text':decoded,'encodings':chain,'start':start,'end':end,'layer':len(chain)})
            if len(chain)<2: pending.append((decoded,chain,(start,end)))
    return {'views':result,'decoded_characters':characters,'complete':complete,'incomplete_reason':incomplete_reason,'limits':{'spans':max_spans,'decoded_characters':max_decoded,'layers':2}}


def inspect(text,max_spans=256,max_decoded=65536):
    result=views(text,max_spans,max_decoded)
    return {'spans':[{k:v for k,v in row.items() if k!='text'} for row in result['views']],'decoded_characters':result['decoded_characters'],
            'complete':result['complete'],'incomplete_reason':result['incomplete_reason'],'limits':result['limits'],'offset_basis':'normalized input','model_called':False,'persisted':False,
            'note':'Position-only inspection through at most two common encoding layers. No decoded payload, credential fingerprint, model verdict or network request is produced.'}
