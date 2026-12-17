"""Create an isolated working ledger from a verified historical prefix."""
import os
import shutil
import tempfile
import uuid
from pathlib import Path
from .store import Lab, identifier
from .capabilities import evidence
from .gpu import canonical


def fork(lab, directory, label='experiment', as_of=None):
    identifier(label,'fork label',100)
    if as_of is not None and (isinstance(as_of,bool) or not isinstance(as_of,int)): raise ValueError('Fork sequence must be an integer')
    bundle=evidence(lab,as_of); payload=bundle['payload']
    if len(canonical(bundle))>64*1024*1024: raise ValueError('Fork evidence exceeds 64 MB')
    parent=Path(directory).resolve(); parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.fork-',dir=parent)); destination=parent/('fork-'+uuid.uuid4().hex[:16])
    try:
        copied=Lab(stage/'memory.sqlite',mode=lab.mode)
        try:
            for event in payload['events']:
                copied.db.execute('INSERT INTO events VALUES(?,?)',(event['seq'],canonical(event)))
                if event.get('revision'):
                    r=event['revision']; copied.db.execute('INSERT INTO revisions VALUES(?,?,?)',(r['id'],r['rev'],canonical(r)))
            copied.db.commit()
            with copied.log.open('w',encoding='utf-8') as stream:
                for event in payload['events']: stream.write(canonical(event)+'\n')
                stream.flush(); os.fsync(stream.fileno())
            if payload['markers']:
                with copied.path.with_suffix('.markers.jsonl').open('x',encoding='utf-8') as stream:
                    for marker in payload['markers']: stream.write(canonical(marker)+'\n')
                    stream.flush(); os.fsync(stream.fileno())
            copied.require_integrity(); evidence(copied)
            origin=copied.event('fork_origin',{'label':label,'parent_head':payload['head'],'parent_events':payload['as_of'],
                                              'evidence_sha256':bundle['sha256'],'evidence_blake3':bundle['blake3']})
            result={'fork':str(destination/'memory.sqlite'),'mode':lab.mode,'label':label,'parent_head':payload['head'],
                    'parent_events':payload['as_of'],'head':origin['hash'],'records':len(copied.records()),'verified':True,'model_called':False,
                    'note':'Copies verified history and existing reviews. No review is rerun and no trust label is raised. The new fork can be changed independently.'}
        finally: copied.close()
        stage.rename(destination)
        return result
    finally:
        if stage.exists(): shutil.rmtree(stage)
