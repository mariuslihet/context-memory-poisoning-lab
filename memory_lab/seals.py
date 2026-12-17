"""Keyed audit anchors kept separately from the mutable database files."""
import hashlib
import hmac
import json
import math
import os
import secrets
import time
from pathlib import Path
from .gpu import canonical
from .capabilities import evidence

FORMAT='memory-lab-audit-seal-v1'


def _key(key):
    if not isinstance(key,bytes) or len(key)!=32: raise ValueError('Audit seals require a 32-byte private key')
    return key


def read_key(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size!=32: raise ValueError('Invalid audit key file')
    with path.open('rb') as stream: return _key(stream.read(33))


def generate_key(path):
    path=Path(path).absolute()
    # Exclusive creation protects existing keys, including dangling symlinks.
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(descriptor,'wb') as stream:
        stream.write(secrets.token_bytes(32)); stream.flush(); os.fsync(stream.fileno())
    return {'created':str(path),'bytes':32,'note':'Keep this private key separately from the database and share it only with trusted verifiers. Windows permissions inherit from the containing directory.'}


def seal(lab, key, as_of=None):
    if as_of is not None and (isinstance(as_of,bool) or not isinstance(as_of,int)):
        raise ValueError('Seal sequence must be an integer')
    key=_key(key); bundle=evidence(lab,as_of)
    anchor={'format':FORMAT,'created':time.time(),'key_id':hashlib.sha256(key).hexdigest(),
            'mode':bundle['payload']['mode'],'events':bundle['payload']['as_of'],'head':bundle['payload']['head'],
            'evidence_sha256':bundle['sha256'],'evidence_blake3':bundle['blake3']}
    return {'anchor':anchor,'hmac_sha256':hmac.new(key,canonical(anchor).encode(),hashlib.sha256).hexdigest()}


def verify(lab, envelope, key, exact=False):
    key=_key(key); errors=[]; match=None
    try:
        if not isinstance(exact,bool): raise ValueError('exact must be boolean')
        if not isinstance(envelope,dict) or set(envelope)!={'anchor','hmac_sha256'}: raise ValueError('Invalid audit seal envelope')
        anchor=envelope['anchor']; signature=envelope['hmac_sha256']
        fields={'format','created','key_id','mode','events','head','evidence_sha256','evidence_blake3'}
        if not isinstance(anchor,dict) or set(anchor)!=fields or anchor['format']!=FORMAT or not isinstance(signature,str): raise ValueError('Invalid audit seal format')
        expected=hmac.new(key,canonical(anchor).encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,signature): raise ValueError('Audit seal authentication failed')
        if anchor['key_id']!=hashlib.sha256(key).hexdigest(): raise ValueError('Audit seal key identity mismatch')
        if isinstance(anchor['created'],bool) or not isinstance(anchor['created'],(int,float)) or not math.isfinite(anchor['created']) or anchor['created']<=0: raise ValueError('Invalid seal timestamp')
        count=anchor['events']
        if isinstance(count,bool) or not isinstance(count,int) or count<0: raise ValueError('Invalid seal event count')
        lab.require_integrity(); current=len(lab.events())
        if current<count: raise ValueError('Ledger is shorter than the authenticated audit anchor')
        bundle=evidence(lab,count)
        comparisons={'mode':bundle['payload']['mode'],'head':bundle['payload']['head'],
                     'evidence_sha256':bundle['sha256'],'evidence_blake3':bundle['blake3']}
        if any(anchor[k]!=v for k,v in comparisons.items()): raise ValueError('Ledger evidence differs from the authenticated audit anchor')
        match='EXACT' if current==count else 'EXTENDED'
        if exact and match!='EXACT': raise ValueError('Ledger has advanced beyond this exact audit anchor')
    except (ValueError,TypeError,KeyError,OverflowError) as error: errors.append(str(error))
    return {'ok':not errors,'errors':errors,'match':match,'model_called':False,
            'note':'HMAC authenticates evidence to holders of the private key. It is not a public digital signature and cannot protect a stolen key.'}


def write_seal(lab, key_file, output, as_of=None):
    envelope=seal(lab,read_key(key_file),as_of)
    path=Path(output)
    with path.open('x',encoding='utf-8') as stream:
        stream.write(canonical(envelope)+'\n'); stream.flush(); os.fsync(stream.fileno())
    return {'seal':str(path.resolve()),'anchor':envelope['anchor'],'created':True}


def verify_file(lab, file, key_file, exact=False):
    path=Path(file)
    if path.is_symlink() or path.stat().st_size>65536: raise ValueError('Invalid audit seal file')
    with path.open('rb') as stream: raw=stream.read(65537)
    if len(raw)>65536: raise ValueError('Invalid audit seal file')
    return verify(lab,json.loads(raw.decode('utf-8-sig')),read_key(key_file),exact)
