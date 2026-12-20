"""Grouped, resumable quarantine intake of explicitly supplied real documents."""
from pathlib import PurePosixPath
import re
from .store import identifier,digest
from .sources import document_plan,sources,ingest
from .textfiles import read_documents as read_files


def validate(documents,corpus_id,namespace='default',chunk_size=1800):
    identifier(corpus_id,'corpus ID',64); identifier(namespace,'namespace')
    if not isinstance(documents,list) or not 1<=len(documents)<=8: raise ValueError('Supply 1-8 real documents')
    checked=[]; seen=set()
    for item in documents:
        if not isinstance(item,dict) or set(item)!={'name','title','text'}: raise ValueError('Each corpus document requires name, title and text')
        name=identifier(item['name'],'document name',120); identifier(item['title'],'document title',120)
        if '\\' in name or ':' in name or PurePosixPath(name).is_absolute() or any(part in {'..','.'} for part in name.split('/')) or name in seen: raise ValueError('Document names must be distinct relative labels without traversal')
        seen.add(name)
        source_id=corpus_id+'-'+digest(name)[:24]
        candidate=document_plan(item['text'],item['title'],source_id,namespace,chunk_size)
        checked.append({'input':dict(item),'manifest':{'index':len(checked)+1,'name':name,'title':item['title'],'source_id':source_id,'version':candidate['version'],'chunk_size':chunk_size,'chunks':len(candidate['chunks'])}})
    return checked


def plan(lab,documents,corpus_id,namespace='default',chunk_size=1800):
    lab.require_integrity(); checked=validate(documents,corpus_id,namespace,chunk_size)
    registry={source['source_id']:source for source in sources(lab,namespace)}
    from .rules import get as namespace_rules,match
    configured=namespace_rules(lab,namespace); manifest=[]; blocked=[]
    for row in checked:
        entry=row['manifest']; source=registry.get(entry['source_id']); version=source['versions'].get(entry['version']) if source else None
        reasons=[]
        if source and source['revoked']: reasons.append('source revoked')
        if version and (version['title']!=entry['title'] or version['chunk_size']!=chunk_size or version.get('intake_mode','reviewed')!='quarantine'): reasons.append('existing source version has different intake parameters')
        hits=match(configured['rules'],row['input']['text'],entry['title'],'external')
        if hits and not (version and version['state']=='COMPLETE'): reasons.append('document matches current detection rules')
        if reasons: blocked.append({'name':entry['name'],'source_id':entry['source_id'],'reasons':reasons,'rule_matches':hits})
        manifest.append({**entry,'expected_version':source['active_version'] if source else None})
    input_manifest=[row['manifest'] for row in checked]
    return {'namespace':namespace,'corpus_id':corpus_id,'documents':manifest,'sha256':digest(input_manifest),'total':len(manifest),'chunks':sum(item['chunks'] for item in manifest),
            'blocked':blocked,'head':lab.verify()['head'],'rules_revision':configured['revision'],'model_called':False,'persisted':False,
            'note':'Grouped external quarantine intake only. File paths and raw document text are not persisted in the group manifest.'}


def history(lab,namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace'); result={}
    for event in lab.events():
        data=event['data']; key=data.get('corpus_id')
        if data.get('namespace')!=namespace: continue
        if event['kind']=='corpus_begin': result[key]={**data,'started':event['time'],'receipts':[],'complete':False}
        elif key in result and event['kind']=='corpus_document': result[key]['receipts'].append(data)
        elif key in result and event['kind']=='corpus_complete': result[key]['complete']=True
    return list(result.values())


def status(lab,corpus_id,namespace='default'):
    identifier(corpus_id,'corpus ID',64)
    item=next((x for x in history(lab,namespace) if x['corpus_id']==corpus_id),None)
    if item is None: raise ValueError('Unknown corpus intake')
    registry={source['source_id']:source for source in sources(lab,namespace)}
    receipts=[]
    for receipt in item['receipts']:
        source=registry[receipt['source_id']]
        receipts.append({**receipt,'current_active_version':source['active_version'],'source_revoked':source['revoked']})
    return {**item,'receipts':receipts,'processed':len(receipts),'total':len(item['documents']),'model_called':False,
            'note':'Complete means all document intake receipts committed. It does not approve any memory or assert that an older source version is still current.'}


def apply(lab,documents,corpus_id,namespace='default',chunk_size=1800,expected_head=None,cancel=None,progress=None,document_budget=None,expected_manifest=None):
    if document_budget is not None and (type(document_budget) is not int or not 1<=document_budget<=8): raise ValueError('Document work budget must be 1-8')
    # Snapshot caller-owned containers before invoking progress/cancel hooks.
    documents=[dict(row['input']) for row in validate(documents,corpus_id,namespace,chunk_size)]
    preview=plan(lab,documents,corpus_id,namespace,chunk_size)
    if expected_manifest is not None and expected_manifest!=preview['sha256']: raise ValueError('Input manifest changed; review the corpus plan again')
    from .holds import require as require_hold
    require_hold(lab,namespace,'write')
    prior=next((x for x in history(lab,namespace) if x['corpus_id']==corpus_id),None)
    if prior and prior['sha256']!=preview['sha256']: raise ValueError('Corpus resume requires its original normalized documents and parameters')
    if prior and prior['complete']: return {**status(lab,corpus_id,namespace),'reused':True,'processed_this_call':0}
    if expected_head is not None and not prior and expected_head!=preview['head']: raise ValueError('Ledger changed; refresh the corpus plan')
    if preview['blocked']: raise ValueError('Corpus contains denied documents: '+', '.join(item['name'] for item in preview['blocked']))
    if not prior:
        lab.event('corpus_begin',{'namespace':namespace,'corpus_id':corpus_id,'sha256':preview['sha256'],'documents':preview['documents']})
    manifest=prior['documents'] if prior else preview['documents']; done={r['index'] for r in prior['receipts']} if prior else set()
    processed_now=0
    for index,item in enumerate(documents,1):
        if index in done: continue
        if document_budget is not None and processed_now>=document_budget: break
        if cancel and cancel(): break
        entry=manifest[index-1]
        if progress: progress(len(done),len(manifest),'Quarantining document '+str(index))
        result=ingest(lab,item['text'],item['title'],entry['source_id'],namespace,chunk_size,cancel=cancel,expected_version=entry['expected_version'],intake_mode='quarantine')
        if not result['complete']: break
        if result['version']!=entry['version'] or result['processed']!=entry['chunks']: raise ValueError('Completed source differs from the corpus manifest')
        lab.event('corpus_document',{'namespace':namespace,'corpus_id':corpus_id,'index':index,'source_id':entry['source_id'],'version':result['version'],'chunks':result['processed']})
        done.add(index)
        processed_now+=1
    if len(done)==len(manifest): lab.event('corpus_complete',{'namespace':namespace,'corpus_id':corpus_id,'total':len(manifest)})
    result=status(lab,corpus_id,namespace)
    message='Corpus complete' if result['complete'] else 'Document work budget reached' if document_budget is not None and processed_now>=document_budget else 'Corpus paused'
    if progress: progress(result['processed'],result['total'],message)
    return {**result,'reused':False,'processed_this_call':processed_now}


def audit_events(events):
    errors=[]; groups={}; completed_sources={}; source_versions={}; active={}
    for event in events:
        data=event['data']; kind=event['kind']
        try:
            if kind=='source_begin': source_versions[(data['namespace'],data['source_id'],data['version'])]=data
            if kind=='source_complete':
                completed_sources[(data['namespace'],data['source_id'],data['version'])]=data['chunks']
                active[(data['namespace'],data['source_id'])]=data['version']
            if kind not in {'corpus_begin','corpus_document','corpus_complete'}: continue
            ns=identifier(data.get('namespace'),'corpus namespace'); cid=identifier(data.get('corpus_id'),'corpus ID',64); key=(ns,cid)
            if event.get('revision') is not None: raise ValueError('corpus metadata cannot revise memories')
            if kind=='corpus_begin':
                if set(data)!={'namespace','corpus_id','sha256','documents'} or key in groups: raise ValueError('invalid corpus intent')
                documents=data['documents']
                if not isinstance(documents,list) or not 1<=len(documents)<=8: raise ValueError('invalid corpus document count')
                seen=set(); manifest=[]
                for index,item in enumerate(documents,1):
                    if not isinstance(item,dict) or set(item)!={'index','name','title','source_id','version','chunk_size','chunks','expected_version'} or type(item['index']) is not int or item['index']!=index: raise ValueError('invalid corpus document manifest')
                    name=identifier(item['name'],'corpus document name',120); identifier(item['title'],'corpus title',120)
                    if '\\' in name or ':' in name or PurePosixPath(name).is_absolute() or any(part in {'..','.'} for part in name.split('/')): raise ValueError('invalid corpus relative label')
                    if name in seen or item['source_id']!=cid+'-'+digest(name)[:24] or type(item['chunks']) is not int or not 1<=item['chunks']<=30 or type(item['chunk_size']) is not int or not 300<=item['chunk_size']<=3000: raise ValueError('invalid corpus source binding')
                    for version in (item['version'],item['expected_version']):
                        if version is not None and (not isinstance(version,str) or not re.fullmatch('[a-f0-9]{64}',version)): raise ValueError('invalid corpus source version')
                    if item['version'] is None: raise ValueError('missing corpus candidate version')
                    if active.get((ns,item['source_id']))!=item['expected_version']: raise ValueError('corpus source condition differs from captured state')
                    seen.add(name); manifest.append({k:v for k,v in item.items() if k!='expected_version'})
                if digest(manifest)!=data['sha256']: raise ValueError('corpus manifest fingerprint mismatch')
                groups[key]={'documents':documents,'seen':set(),'complete':False}
            else:
                group=groups.get(key)
                if group is None or group['complete']: raise ValueError('unknown or completed corpus')
                if kind=='corpus_document':
                    if set(data)!={'namespace','corpus_id','index','source_id','version','chunks'} or type(data['index']) is not int or type(data['chunks']) is not int or not 1<=data['index']<=len(group['documents']) or data['index'] in group['seen']: raise ValueError('invalid corpus document receipt')
                    planned=group['documents'][data['index']-1]
                    if any(data[k]!=planned[k] for k in ('source_id','version','chunks')) or completed_sources.get((ns,data['source_id'],data['version']))!=data['chunks']: raise ValueError('corpus receipt lacks completed source intake')
                    source=source_versions.get((ns,data['source_id'],data['version']))
                    if not source or source.get('intake_mode','reviewed')!='quarantine' or any(source[k]!=planned[k] for k in ('title','chunk_size','chunks')): raise ValueError('corpus source was not the planned quarantine intake')
                    group['seen'].add(data['index'])
                else:
                    if set(data)!={'namespace','corpus_id','total'} or type(data['total']) is not int or data['total']!=len(group['documents']) or len(group['seen'])!=data['total']: raise ValueError('corpus completed before all documents')
                    group['complete']=True
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error: errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
    return errors
