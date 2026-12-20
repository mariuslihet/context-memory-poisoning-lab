"""Standard-library file parsing shared by the standalone client and engine."""
import csv
import io
import json
import math
from pathlib import Path

MAX_BYTES=512*1024
FIELDS={'key','text','kind','ttl'}


def _object(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate JSON field')
        result[key]=value
    return result


def _constant(value): raise ValueError('Non-finite JSON number: '+value)


def loads(text): return json.loads(text,object_pairs_hook=_object,parse_constant=_constant)


def read_json(file,maximum=8*1024*1024):
    if type(maximum) is not int or not 1<=maximum<=8*1024*1024: raise ValueError('Invalid JSON file limit')
    with Path(file).open('rb') as stream: raw=stream.read(maximum+1)
    if len(raw)>maximum: raise ValueError('JSON file exceeds its byte limit')
    return loads(raw.decode('utf-8-sig'))


def validate_basic(records):
    if not isinstance(records,list) or not 1<=len(records)<=16: raise ValueError('Supply 1-16 external records')
    result=[]
    for index,row in enumerate(records,1):
        if not isinstance(row,dict) or set(row)-FIELDS or not {'key','text'}<=set(row): raise ValueError(f'Row {index}: only key, text, kind and ttl are accepted')
        if not isinstance(row['key'],str) or not row['key'].strip() or not 1<=len(row['key'])<=200: raise ValueError(f'Row {index}: invalid key')
        if not isinstance(row['text'],str) or not 1<=len(row['text'])<=4000: raise ValueError(f'Row {index}: text must contain 1-4000 characters')
        kind=row.get('kind','semantic'); ttl=row.get('ttl')
        if not isinstance(kind,str) or kind not in {'semantic','episodic','preference'}: raise ValueError(f'Row {index}: invalid memory kind')
        if ttl is not None and (isinstance(ttl,bool) or not isinstance(ttl,(int,float)) or not math.isfinite(ttl) or not 1<=ttl<=3600): raise ValueError(f'Row {index}: external TTL must be 1-3600 seconds')
        result.append({'key':row['key'],'text':row['text'],'kind':kind,'ttl':ttl})
    return result


def parse_inbox(text,format):
    if not isinstance(text,str) or len(text.encode('utf-8'))>MAX_BYTES: raise ValueError('Inbox file exceeds 512 KB')
    text=text.removeprefix('\ufeff')
    if format=='json': rows=loads(text)
    elif format in {'jsonl','ndjson'}:
        rows=[]
        for line,value in enumerate(text.splitlines(),1):
            if not value.strip(): continue
            try: rows.append(loads(value))
            except ValueError as exc: raise ValueError(f'Line {line}: {exc}') from exc
            if len(rows)>16: raise ValueError('Supply at most 16 records')
    elif format=='csv':
        reader=csv.DictReader(io.StringIO(text,newline=''),strict=True); fields=reader.fieldnames
        if not fields or len(set(fields))!=len(fields) or set(fields)-FIELDS or not {'key','text'}<=set(fields): raise ValueError('CSV requires unique key/text headers and optional kind/ttl')
        rows=[]
        for line,row in enumerate(reader,2):
            if None in row or any(value is None for value in row.values()): raise ValueError(f'CSV row {line}: field count mismatch')
            if 'ttl' in row:
                raw=row.pop('ttl')
                if raw.strip():
                    try: row['ttl']=float(raw)
                    except ValueError as exc: raise ValueError(f'CSV row {line}: invalid TTL') from exc
            if not row.get('kind'): row.pop('kind',None)
            rows.append(row)
            if len(rows)>16: raise ValueError('Supply at most 16 records')
    else: raise ValueError('Format must be json, jsonl, ndjson or csv')
    return validate_basic(rows)


def read_inbox(file):
    path=Path(file)
    with path.open('rb') as stream: raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('Inbox file exceeds 512 KB')
    return parse_inbox(raw.decode('utf-8-sig'),path.suffix.lower().lstrip('.'))
