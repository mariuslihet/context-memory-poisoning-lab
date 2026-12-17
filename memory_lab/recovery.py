"""Conservative, explicit repair of a missing JSONL commit tail.

SQLite must independently verify. JSONL must be an exact prefix of that history;
no changed event or extra event is accepted, and original bytes are preserved.
"""
import hashlib
import os
import uuid
from .gpu import canonical

MAX_LOG=64*1024*1024


def _inspect(lab):
    integrity=lab.verify(check_log=False)
    if not integrity['ok']: raise ValueError('SQLite ledger failed verification: '+'; '.join(integrity['errors']))
    if any(row[0]!='ok' for row in lab.db.execute('PRAGMA quick_check')): raise ValueError('SQLite quick_check failed')
    if lab.log.is_symlink(): raise ValueError('Audit recovery refuses symlink logs')
    expected=''.join(canonical(event)+'\n' for event in lab.events())
    if len(expected)>MAX_LOG: raise ValueError('Audit recovery limit is 64 MB')
    original=b''
    if lab.log.exists():
        if lab.log.stat().st_size>MAX_LOG: raise ValueError('Audit recovery limit is 64 MB')
        with lab.log.open('rb') as stream: original=stream.read(MAX_LOG+1)
    if len(original)>MAX_LOG: raise ValueError('Audit recovery limit is 64 MB')
    current=original.decode('utf-8').replace('\r\n','\n')
    if not expected.startswith(current): raise ValueError('JSONL is not an exact prefix of the verified SQLite ledger; automatic reconciliation is refused')
    return integrity,expected,current,original


def audit_plan(lab):
    integrity,expected,current,original=_inspect(lab)
    return {'repairable':True,'required':current!=expected,'head':integrity['head'],'events':integrity['events'],
            'complete_jsonl_events':current.count('\n'),'missing_characters':len(expected)-len(current),
            'original_sha256':hashlib.sha256(original).hexdigest(),'persisted':False,
            'note':'Only missing tail data can be restored. SQLite is the local authority; this is not external authentication.'}


def audit_reconcile(lab, expected_head, expected_log_sha256):
    integrity,expected,current,original=_inspect(lab)
    if expected_head!=integrity['head'] or expected_log_sha256!=hashlib.sha256(original).hexdigest():
        raise ValueError('Ledger or JSONL changed; inspect the recovery plan again')
    if current==expected:
        return {'repaired':False,'integrity':lab.verify(),'backup':None}
    backup=lab.log.with_name(lab.log.name+'.before-recovery-'+uuid.uuid4().hex)
    with backup.open('xb') as stream:
        stream.write(original); stream.flush(); os.fsync(stream.fileno())
    # Append only the missing suffix. An existing partial final line is kept.
    with lab.log.open('a',encoding='utf-8',newline='') as stream:
        stream.write(expected[len(current):]); stream.flush(); os.fsync(stream.fileno())
    verified=lab.verify()
    if not verified['ok']: raise ValueError('Reconciled ledger did not verify; original log is preserved at '+str(backup))
    event=lab.event('audit_recovery',{'previous_log_sha256':expected_log_sha256,'recovered_head':expected_head,
                                   'restored_characters':len(expected)-len(current),'backup':backup.name})
    return {'repaired':True,'backup':str(backup),'integrity':lab.verify(),'recovery_event':event['hash']}
