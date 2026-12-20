"""Validate durable offline intake receipts without trusting their labels."""
import re


def audit_events(events):
    from .store import identifier, digest
    errors=[]; imports={}; writes={}
    def integer(value): return type(value) is int and value>=1
    def hash_value(value): return isinstance(value,str) and re.fullmatch('[a-f0-9]{64}',value)
    for event in events:
        kind=event.get('kind'); data=event.get('data',{}); record=event.get('revision')
        try:
            if kind=='write' and data.get('intake_mode')=='quarantine':
                if not isinstance(record,dict) or record['channel'] not in {'external','tool'} or record['parents']: raise ValueError('invalid offline origin')
                if record['state'] not in {'QUARANTINED','BLOCKED'} or 'offline quarantine intake' not in record['reasons']: raise ValueError('offline intake cannot approve memory')
                if data.get('state')!=record['state'] or data.get('rule_reasons')!=record['reasons']: raise ValueError('offline write receipt differs from its stored revision')
                review=data.get('review',{})
                if review.get('risk')!='NOT_RUN' or review.get('model_called') is not False or data.get('model_called') is not False: raise ValueError('offline model receipt mismatch')
                if data.get('input_hash_mode')!=('source-manifest' if record.get('source') else 'redacted'): raise ValueError('offline input hash mode mismatch')
                if not hash_value(data.get('intake_fingerprint')): raise ValueError('missing offline input fingerprint')
                if data.get('request_id'): writes[(record['namespace'],record['session'],data['request_id'])]=(record,data['intake_fingerprint'])
            if kind not in {'inbox_begin','inbox_item','inbox_complete'}: continue
            namespace=identifier(data.get('namespace'),'inbox namespace'); import_id=identifier(data.get('import_id'),'import ID',120)
            key=(namespace,import_id)
            if record is not None: raise ValueError('inbox receipts cannot carry revisions')
            if kind=='inbox_begin':
                required={'namespace','import_id','session','sha256','manifest','total'}
                if not required<=data.keys() or data.keys()-required-{'scope'} or key in imports or data.get('scope','namespace') not in {'namespace','session'}: raise ValueError('duplicate or invalid inbox intent')
                identifier(data['session'],'inbox session'); manifest=data['manifest']
                if not isinstance(manifest,list) or not integer(data['total']) or not 1<=data['total']<=16 or len(manifest)!=data['total']: raise ValueError('invalid inbox total')
                for index,item in enumerate(manifest,1):
                    if not isinstance(item,dict) or set(item)!={'index','sha256','characters'} or type(item['index']) is not int or item['index']!=index or not hash_value(item['sha256']) or not integer(item['characters']) or item['characters']>16000: raise ValueError('invalid inbox row manifest')
                if digest(manifest)!=data['sha256']: raise ValueError('inbox manifest fingerprint mismatch')
                imports[key]={'data':data,'seen':set(),'complete':False}
            else:
                batch=imports.get(key)
                if not batch or batch['complete']: raise ValueError('unknown or completed inbox import')
                if kind=='inbox_item':
                    if set(data)!={'namespace','import_id','index','id','rev','sha256','state'} or not integer(data['index']) or not integer(data['rev']) or not 1<=data['index']<=batch['data']['total'] or data['index'] in batch['seen']: raise ValueError('invalid inbox row receipt')
                    request_id='inbox-'+digest({'namespace':namespace,'import_id':import_id,'index':data['index']})
                    committed=writes.get((namespace,batch['data']['session'],request_id))
                    if not committed: raise ValueError('inbox receipt lacks its committed quarantine write')
                    written,fingerprint=committed
                    if written['scope']!=batch['data'].get('scope','namespace'): raise ValueError('inbox scope differs from its manifest')
                    if any(data[field]!=written[field] for field in ('id','rev','sha256','state')) or fingerprint!=batch['data']['manifest'][data['index']-1]['sha256']: raise ValueError('inbox row differs from its manifest or committed write')
                    batch['seen'].add(data['index'])
                else:
                    if set(data)!={'namespace','import_id','total'} or type(data['total']) is not int or data['total']!=batch['data']['total'] or len(batch['seen'])!=data['total']: raise ValueError('inbox completed before all rows committed')
                    batch['complete']=True
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error:
            errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
    return errors
