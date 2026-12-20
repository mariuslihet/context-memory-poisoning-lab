"""Durable job receipts using the same verified ledger as memory operations.

Inputs are deliberately not stored. Recovery requires the caller to supply the
original input again; its fingerprint must match before anything is queued.
"""
import copy
import math
import re
from pathlib import Path
from .store import Lab, digest, redact


ACTIVE = {"QUEUED", "RUNNING"}
TERMINAL = {"DONE", "PARTIAL", "FAILED", "CANCELLED", "INTERRUPTED"}
KINDS={'scenario','ingest','inbox','corpus','exchange','batch','demo','evaluate','preflight','write','retrieve','reinspect','gpu-check','manifest-check'}


def validate_receipt(job, prior=None):
    required={'id','kind','status','created','started','ended','done','total','message','cancel_requested','attempt','input_fingerprint'}
    if not isinstance(job,dict) or not required<=job.keys() or job.keys()-required-{'result','error'}:
        raise ValueError('Invalid job receipt fields')
    if not isinstance(job['id'],str) or not re.fullmatch('[a-f0-9]{32}',job['id']): raise ValueError('Invalid job ID')
    if not isinstance(job['kind'],str) or not isinstance(job['status'],str) or job['kind'] not in KINDS or job['status'] not in ACTIVE|TERMINAL: raise ValueError('Invalid job kind or status')
    if not isinstance(job['input_fingerprint'],str) or not re.fullmatch('[a-f0-9]{64}',job['input_fingerprint']): raise ValueError('Invalid job input fingerprint')
    for key in ('created','started','ended'):
        value=job[key]
        if value is None and key!='created': continue
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<=0: raise ValueError('Invalid job timestamp')
    for key in ('done','total','attempt'):
        if isinstance(job[key],bool) or not isinstance(job[key],int) or job[key]<(0 if key=='done' else 1): raise ValueError('Invalid job progress or attempt')
    if job['done']>job['total']: raise ValueError('Job progress exceeds total')
    if not isinstance(job['message'],str) or not isinstance(job['cancel_requested'],bool): raise ValueError('Invalid job message or cancellation flag')
    if 'error' in job and not isinstance(job['error'],str): raise ValueError('Invalid job error')
    if job['status'] in ACTIVE and job['ended'] is not None: raise ValueError('Active job has an end timestamp')
    if job['status'] in TERMINAL and job['ended'] is None: raise ValueError('Terminal job has no end timestamp')
    if job['status']=='RUNNING' and job['started'] is None: raise ValueError('Running job has no start timestamp')
    if job['status'] in {'DONE','PARTIAL'} and not isinstance(job.get('result'),dict): raise ValueError('Completed job is missing its result')
    if job['status'] in {'DONE','PARTIAL'} and job['started'] is None: raise ValueError('Completed job has no start timestamp')
    if job['status']=='QUEUED' and job['started'] is not None: raise ValueError('Queued job already has a start timestamp')
    if job['status']=='DONE' and job['done']!=job['total']: raise ValueError('Completed job has unfinished progress')
    if job['status']=='FAILED' and 'error' not in job: raise ValueError('Failed job has no recorded error')
    if prior:
        if any(job[k]!=prior[k] for k in ('id','kind','created','input_fingerprint')): raise ValueError('Immutable job identity changed')
        if job['attempt']!=prior['attempt']:
            if not (job['attempt']==prior['attempt']+1 and job['status']=='QUEUED' and prior['status'] in {'PARTIAL','FAILED','INTERRUPTED','CANCELLED'} and job['kind'] in {'ingest','batch','inbox','corpus','exchange'}):
                raise ValueError('Invalid job resume attempt')
    elif job['attempt']!=1 or job['status']!='QUEUED': raise ValueError('Job history must start with its first queued receipt')


class JobJournal:
    def __init__(self, path):
        self.path = Path(path).with_suffix(".jobs.sqlite")

    def load(self):
        lab = Lab(self.path)
        try:
            lab.require_integrity()
            return self._receipts(lab.events())
        finally:
            lab.close()

    @staticmethod
    def _receipts(events):
        items={}
        for event in events:
            if event['kind']=='audit_recovery': continue
            if event['kind']!='job_receipt': raise ValueError('Unexpected job journal event')
            job=event['data']
            validate_receipt(job,items.get(job.get('id')) if isinstance(job,dict) else None)
            items[job['id']]=copy.deepcopy(job)
        return items

    def save(self, job):
        lab = Lab(self.path)
        try:
            lab.require_integrity()
            prior=next((e['data'] for e in reversed(lab.events()) if e['kind']=='job_receipt' and e['data'].get('id')==job.get('id')),None)
            validate_receipt(job,prior)
            lab.event("job_receipt", copy.deepcopy(job))
        finally:
            lab.close()

    def verify(self):
        lab = Lab(self.path)
        try:
            result=lab.verify()
            if result['ok']:
                try: self._receipts(lab.events())
                except (ValueError,TypeError,KeyError) as error:
                    result={**result,'ok':False,'errors':[str(error)]}
        finally:
            lab.close()
        return {**result,'receipt_schema_checked':result['ok']}


def fingerprint(kind, payload):
    def safe(value):
        if isinstance(value,str): return redact(value)
        if isinstance(value,list): return [safe(v) for v in value]
        if isinstance(value,dict): return {k:safe(v) for k,v in value.items()}
        return value
    return digest({"kind": kind, "payload": safe(payload)})
