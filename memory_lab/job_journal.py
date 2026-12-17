"""Durable job receipts using the same verified ledger as memory operations.

Inputs are deliberately not stored. Recovery requires the caller to supply the
original input again; its fingerprint must match before anything is queued.
"""
import copy
from pathlib import Path
from .store import Lab, digest, redact


ACTIVE = {"QUEUED", "RUNNING"}
TERMINAL = {"DONE", "PARTIAL", "FAILED", "CANCELLED", "INTERRUPTED"}


class JobJournal:
    def __init__(self, path):
        self.path = Path(path).with_suffix(".jobs.sqlite")

    def load(self):
        lab = Lab(self.path)
        try:
            lab.require_integrity()
            items = {}
            for event in lab.events():
                if event['kind']=='audit_recovery': continue
                if event["kind"] != "job_receipt":
                    raise ValueError("Unexpected job journal event")
                job = event["data"]
                if not isinstance(job, dict) or job.get("status") not in ACTIVE | TERMINAL:
                    raise ValueError("Invalid job receipt")
                items[job["id"]] = copy.deepcopy(job)
            return items
        finally:
            lab.close()

    def save(self, job):
        lab = Lab(self.path)
        try:
            lab.require_integrity()
            lab.event("job_receipt", copy.deepcopy(job))
        finally:
            lab.close()

    def verify(self):
        lab = Lab(self.path)
        try:
            return lab.verify()
        finally:
            lab.close()


def fingerprint(kind, payload):
    def safe(value):
        if isinstance(value,str): return redact(value)
        if isinstance(value,list): return [safe(v) for v in value]
        if isinstance(value,dict): return {k:safe(v) for k,v in value.items()}
        return value
    return digest({"kind": kind, "payload": safe(payload)})
