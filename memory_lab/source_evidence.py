"""Verify actual document intake completeness and materialize stored evidence."""
import re
from .store import identifier,event_schema,record_schema


def _inspect(events):
    versions={}; records={}; errors=[]; revoked=set()
    def integer(value,minimum=1): return type(value) is int and value>=minimum
    def hash_value(value): return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)
    for event in events:
        kind=event['kind']; data=event['data']; revision=event.get('revision')
        try:
            if kind=='source_revoke': revoked.add((data['namespace'],data['source_id']))
            if kind=='source_begin':
                required={'namespace','source_id','title','version','chunk_size','characters','redacted','chunk_manifest','chunks'}
                if not required<=data.keys() or data.keys()-required-{'intake_mode'}: raise ValueError('invalid source manifest fields')
                for name,maximum in [('namespace',200),('source_id',120),('title',120)]: identifier(data[name],name,maximum)
                key=(data['namespace'],data['source_id'],data['version'])
                if not hash_value(data['version']) or key in versions or key[:2] in revoked: raise ValueError('invalid, duplicate or revoked source version')
                if not integer(data['chunks']) or data['chunks']>30 or not integer(data['chunk_size']) or not 300<=data['chunk_size']<=3000 or not integer(data['characters']) or data['characters']>48000 or type(data['redacted']) is not bool or data.get('intake_mode','reviewed') not in {'reviewed','quarantine'}: raise ValueError('invalid source manifest limits')
                manifest=data['chunk_manifest']
                if not isinstance(manifest,list) or len(manifest)!=data['chunks']: raise ValueError('source manifest chunk count mismatch')
                previous=0
                for index,chunk in enumerate(manifest,1):
                    if not isinstance(chunk,dict) or set(chunk)!={'index','start','end','sha256'} or not integer(chunk['index']) or chunk['index']!=index or not integer(chunk['start'],0) or not integer(chunk['end']) or not previous<=chunk['start']<chunk['end']<=data['characters'] or chunk['end']-chunk['start']>data['chunk_size'] or not hash_value(chunk['sha256']): raise ValueError('invalid source chunk manifest')
                    previous=chunk['end']
                versions[key]={'manifest':data,'receipts':{},'complete':False,'began':event['seq']}
            elif kind in {'source_chunk','source_complete'}:
                key=(data['namespace'],data['source_id'],data['version']); version=versions.get(key)
                if version is None or version['complete'] or key[:2] in revoked: raise ValueError('source receipt references an unknown, completed or revoked version')
                if revision is not None: raise ValueError('source receipt cannot carry a memory revision')
                if kind=='source_chunk':
                    if set(data)!={'source_id','namespace','version','index','id','state','reasons'} or not integer(data['index']) or not 1<=data['index']<=version['manifest']['chunks'] or data['index'] in version['receipts']: raise ValueError('invalid or duplicate source chunk receipt')
                    record=records.get(data['id']); ref=record.get('source') if record else None
                    if not record or record['namespace']!=key[0] or not ref or (ref['id'],ref['version'],ref['chunk'])!=(key[1],key[2],data['index']) or record['state']!=data['state'] or record['reasons']!=data['reasons']: raise ValueError('source chunk receipt lacks its actual current memory')
                    version['receipts'][data['index']]={'seq':event['seq'],'id':record['id'],'revision':record['rev'],'sha256':record['sha256']}
                else:
                    if set(data)!={'source_id','namespace','version','chunks'} or not integer(data['chunks']) or data['chunks']!=version['manifest']['chunks'] or set(version['receipts'])!=set(range(1,data['chunks']+1)): raise ValueError('source completed before all chunk receipts')
                    version['complete']=True; version['completed']=event['seq']
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error: errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
        if isinstance(revision,dict) and isinstance(revision.get('id'),str): records[revision['id']]=revision
    return {'errors':errors,'versions':versions,'records':records,'revoked':revoked}


def audit_events(events): return _inspect(events)['errors']


def audit(lab,namespace='default',source_id=None,session=None):
    identifier(namespace,'namespace')
    if source_id is not None: identifier(source_id,'source ID',120)
    if session is not None: identifier(session,'session')
    integrity=lab.verify(); inspected=_inspect([e for e in lab.events() if event_schema(e)]); rows=[]
    historical=lab.history()
    if any(not record_schema(record) for record in historical):
        return {'ok':False,'namespace':namespace,'source_id':source_id,'versions':[],'errors':integrity['errors'] or ['Invalid historical record schema'],
                'head':integrity['head'],'model_called':False,'persisted':False,'note':'Source visibility cannot be established from malformed record headers; evidence materialization is refused.'}
    hidden={(r['namespace'],r['source']['id'],r['source']['version']) for r in historical if isinstance(r.get('source'),dict) and r['scope']=='session' and r['session']!=session}
    for (ns,sid,version),item in inspected['versions'].items():
        if ns!=namespace or (source_id is not None and sid!=source_id): continue
        if (ns,sid,version) in hidden: continue
        count=item['manifest']['chunks']; received=item['receipts']
        rows.append({'source_id':sid,'version':version,'title':item['manifest']['title'],'expected_chunks':count,'receipted_chunks':len(received),
                     'missing_chunks':[index for index in range(1,count+1) if index not in received],'complete':item['complete'],'revoked':(ns,sid) in inspected['revoked'],
                     'begin_seq':item['began'],'complete_seq':item.get('completed'),'receipts':[{'index':index,**ref} for index,ref in sorted(received.items())]})
    return {'ok':integrity['ok'] and not inspected['errors'],'namespace':namespace,'source_id':source_id,'versions':rows,'errors':list(dict.fromkeys([*integrity['errors'],*inspected['errors']])),
            'head':integrity['head'],'model_called':False,'persisted':False,'note':'Checks manifests and actual committed chunk receipts. Completion is not approval; versions describe redacted inputs, not reconstructed original files.'}


def materialize(lab,source_id,version=None,namespace='default',allow_partial=False,session=None):
    lab.require_integrity(); identifier(source_id,'source ID',120); identifier(namespace,'namespace')
    if session is not None: identifier(session,'session')
    if type(allow_partial) is not bool: raise ValueError('allow_partial must be boolean')
    from .sources import sources
    source=next((x for x in sources(lab,namespace) if x['source_id']==source_id),None)
    if source is None: raise ValueError('Unknown source')
    version=source['active_version'] if version is None else version
    if version is None or version not in source['versions']: raise ValueError('Select a known source version')
    details=source['versions'][version]
    if details['state']!='COMPLETE' and not allow_partial: raise ValueError('Source version is incomplete; opt into partial stored evidence explicitly')
    by_chunk={}; receipts={receipt['index']:receipt['id'] for receipt in details['receipts']}
    # First revisions preserve what intake actually stored before containment.
    for record in lab.history():
        ref=record.get('source',{})
        if record['namespace']==namespace and ref.get('id')==source_id and ref.get('version')==version:
            if record['scope']=='session' and record['session']!=session: raise ValueError('Source evidence is outside session visibility')
            index=ref['chunk']; chosen=by_chunk.get(index)
            if chosen is None or (chosen['id']!=receipts.get(index) and record['id']==receipts.get(index)): by_chunk[index]=record
    output=[]; mapping=[]; position=0
    for index,record in sorted(by_chunk.items()):
        text=record['text']; current=lab.get(record['id']); start=position; output.append(text); position+=len(text)
        if current['scope']=='session' and current['session']!=session: raise ValueError('Source evidence is outside current session visibility')
        mapping.append({'index':index,'id':record['id'],'revision':record['rev'],'sha256':record['sha256'],'current_revision':current['rev'],'current_state':current['state'],
                        'receipt_committed':receipts.get(index)==record['id'],
                        'input_start':record['source']['start'],'input_end':record['source']['end'],'output_start':start,'output_end':position})
    text=''.join(output)
    import hashlib
    return {'namespace':namespace,'source_id':source_id,'version':version,'title':details['title'],'complete':details['state']=='COMPLETE','revoked':source['revoked'],
            'text':text,'chunks':mapping,'missing_chunks':[index for index in range(1,details['chunks']+1) if index not in by_chunk],
            'missing_receipts':[index for index in range(1,details['chunks']+1) if index not in receipts],
            'matches_redacted_input_hash':hashlib.sha256(text.encode()).hexdigest()==version,'model_called':False,'persisted':False,
            'note':'Concatenated actual initially stored chunks, with current-state witnesses. Sanitization and omitted whitespace can differ from the original redacted input. Investigation evidence, not approved answer context.'}


def write(lab,source_id,output,version=None,namespace='default',allow_partial=False,session=None):
    from pathlib import Path
    import os
    from .gpu import canonical
    result=materialize(lab,source_id,version,namespace,allow_partial,session); path=Path(output)
    with path.open('x',encoding='utf-8') as stream:
        stream.write(canonical(result)+'\n'); stream.flush(); os.fsync(stream.fileno())
    return {'file':str(path.resolve()),'source_id':source_id,'version':result['version'],'complete':result['complete'],'model_called':False}
