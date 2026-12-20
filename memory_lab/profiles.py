"""Recoverable namespace control deployment, with durable fail-closed gates."""
import copy
from .store import identifier,digest,operator_reason
from .policy import DEFAULT,validate as validate_policy,get as get_policy,configure as set_policy
from .rules import validate as validate_rules,get as get_rules,configure as set_rules,preview as preview_rules

FORMAT='memory-lab-controls-v1'
ALL=['read','sink','write']


def validate(profile):
    if not isinstance(profile,dict) or set(profile)!={'format','policy','rules','blocked'} or profile['format']!=FORMAT: raise ValueError('Invalid control profile format')
    if not isinstance(profile['policy'],dict) or set(profile['policy'])!=set(DEFAULT): raise ValueError('Control profile requires a complete namespace policy')
    blocked=profile['blocked']
    if not isinstance(blocked,list) or any(not isinstance(op,str) or op not in ALL for op in blocked) or len(set(blocked))!=len(blocked): raise ValueError('Invalid control profile holds')
    return {'format':FORMAT,'policy':validate_policy(profile['policy']),'rules':validate_rules(profile['rules']),'blocked':sorted(blocked)}


def pending(lab,namespace):
    result=set()
    for event in lab.events():
        data=event['data']
        if data.get('namespace')!=namespace: continue
        if event['kind']=='controls_begin': result.add(data['deployment_id'])
        elif event['kind'] in {'controls_complete','controls_abandon'}: result.discard(data['deployment_id'])
    return sorted(result)


def _snapshot(lab,namespace):
    from .holds import get as get_hold
    hold=get_hold(lab,namespace); policy=get_policy(lab,namespace); rules=get_rules(lab,namespace)
    return {'hold':{'revision':hold['revision'],'blocked':hold['blocked']},'policy':{'revision':policy['revision'],'config':policy['config']},'rules':{'revision':rules['revision'],'rules':rules['rules']}}


def _initial(): return {'hold':{'revision':0,'blocked':[]},'policy':{'revision':0,'config':dict(DEFAULT)},'rules':{'revision':0,'rules':[]}}


def _validate_snapshot(value):
    if not isinstance(value,dict) or set(value)!={'hold','policy','rules'}: raise ValueError('invalid control snapshot')
    for component,field in [('hold','blocked'),('policy','config'),('rules','rules')]:
        item=value[component]
        if not isinstance(item,dict) or set(item)!={'revision',field} or type(item['revision']) is not int or item['revision']<0: raise ValueError('invalid control snapshot revision')
    canonical=validate({'format':FORMAT,'policy':value['policy']['config'],'rules':value['rules']['rules'],'blocked':value['hold']['blocked']})
    if canonical['policy']!=value['policy']['config'] or canonical['rules']!=value['rules']['rules'] or canonical['blocked']!=value['hold']['blocked']: raise ValueError('noncanonical control snapshot')
    return value


def _steps(before,profile):
    current=copy.deepcopy(before); result=[]
    for name,component,field,value in [('freeze','hold','blocked',ALL),('policy','policy','config',profile['policy']),('rules','rules','rules',profile['rules']),('release','hold','blocked',profile['blocked'])]:
        old=copy.deepcopy(current); differs=current[component][field]!=value
        current[component]={'revision':current[component]['revision']+int(differs),field:copy.deepcopy(value)}
        result.append({'name':name,'component':component,'field':field,'before':old,'after':copy.deepcopy(current)})
    return result


def export(lab,namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace'); current=_snapshot(lab,namespace)
    _validate_snapshot(current)
    profile=validate({'format':FORMAT,'policy':current['policy']['config'],'rules':current['rules']['rules'],'blocked':current['hold']['blocked']})
    return {'namespace':namespace,'profile':profile,'sha256':digest(profile),'current':current,'head':lab.verify()['head'],'pending':pending(lab,namespace),'model_called':False,'persisted':False}


def write(lab,output,namespace='default'):
    from pathlib import Path
    import os
    from .gpu import canonical
    result=export(lab,namespace); path=Path(output)
    if result['pending']: raise ValueError('Finish or abandon the pending deployment before exporting a portable profile')
    with path.open('x',encoding='utf-8') as stream:
        stream.write(canonical(result['profile'])+'\n'); stream.flush(); os.fsync(stream.fileno())
    return {'file':str(path.resolve()),'sha256':result['sha256'],'model_called':False}


def plan(lab,profile,namespace='default',session=None):
    profile=validate(profile); current=export(lab,namespace)
    impact=preview_rules(lab,profile['rules'],namespace,session)
    changes=[field for field in ('policy','rules','blocked') if current['profile'][field]!=profile[field]]
    manifest=digest({'namespace':namespace,'profile':profile,'before':current['current']})
    return {'namespace':namespace,'profile':profile,'sha256':manifest,'profile_sha256':digest(profile),'head':current['head'],'current':current['current'],'changes':changes,'pending':current['pending'],
            'visible_rule_impact':impact,'model_called':False,'persisted':False,
            'note':'Deployment freezes content operations until all control steps commit. It never activates records, grants input trust or replaces CUDA reviews.'}


def history(lab,namespace='default'):
    lab.require_integrity(); identifier(namespace,'namespace'); result={}
    for event in lab.events():
        data=event['data']; key=data.get('deployment_id')
        if data.get('namespace')!=namespace: continue
        if event['kind']=='controls_begin': result[key]={**data,'status':'PENDING','steps':[],'started':event['time']}
        elif key in result:
            if event['kind']=='controls_step': result[key]['steps'].append(data)
            elif event['kind']=='controls_complete': result[key].update(status='COMPLETE',ended=event['time'])
            elif event['kind']=='controls_abandon': result[key].update(status='ABANDONED',ended=event['time'],abandon_reason=data['reason'])
    return list(result.values())


def deploy(lab,profile,deployment_id,expected_head,expected_manifest,reason,namespace='default',session=None,test_receipt=None):
    lab.require_integrity(); identifier(deployment_id,'deployment ID',120); reason=operator_reason(reason)
    preview=plan(lab,profile,namespace,session)
    if expected_manifest!=preview['sha256'] or expected_head!=preview['head']: raise ValueError('Control plan changed; refresh its manifest and ledger head')
    if any(item['deployment_id']==deployment_id for item in history(lab,namespace)): raise ValueError('Deployment ID already exists; inspect or resume it')
    if preview['pending']: raise ValueError('Finish or abandon the pending control deployment first')
    if test_receipt is not None:
        from .rule_tests import check_receipt
        check_receipt(lab,test_receipt,preview['profile']['rules'],namespace,session)
    if not preview['changes']: return {'deployment_id':None,'complete':True,'reused':True,'model_called':False}
    intent={'namespace':namespace,'deployment_id':deployment_id,'profile':preview['profile'],'sha256':preview['sha256'],'before':preview['current'],'reason':reason}
    if test_receipt is not None: intent.update(test_receipt=dict(test_receipt),test_session=session)
    lab.event('controls_begin',intent)
    return resume(lab,deployment_id,lab.verify()['head'],namespace)


def resume(lab,deployment_id,expected_head,namespace='default'):
    lab.require_integrity(); identifier(deployment_id,'deployment ID',120)
    if expected_head!=lab.verify()['head']: raise ValueError('Ledger changed; refresh control deployment recovery')
    item=next((x for x in history(lab,namespace) if x['deployment_id']==deployment_id),None)
    if item is None: raise ValueError('Unknown control deployment')
    if item['status']=='ABANDONED': raise ValueError('Abandoned deployment cannot resume')
    if item['status']=='COMPLETE': return {**item,'complete':True,'reused':True,'model_called':False}
    if 'test_receipt' in item:
        from .rule_tests import check_receipt
        check_receipt(lab,item['test_receipt'],item['profile']['rules'],namespace,item['test_session'])
    from .holds import configure as set_hold
    stages=_steps(item['before'],item['profile'])
    for index in range(len(item['steps']),len(stages)):
        stage=stages[index]; current=_snapshot(lab,namespace)
        _validate_snapshot(current)
        if current not in (stage['before'],stage['after']): raise ValueError('Namespace controls changed outside this deployment; abandon safely or investigate')
        if current==stage['before'] and stage['after']!=stage['before']:
            component=stage['component']; before=stage['before'][component]; after=stage['after'][component]
            if component=='hold': set_hold(lab,after['blocked'],item['reason'],before['revision'],namespace)
            elif component=='policy': set_policy(lab,after['config'],namespace,before['revision'])
            else: set_rules(lab,after['rules'],before['revision'],namespace)
        if _snapshot(lab,namespace)!=stage['after']: raise ValueError('Control deployment step did not match its planned state')
        lab.event('controls_step',{'namespace':namespace,'deployment_id':deployment_id,'index':index+1,'name':stage['name'],'state_sha256':digest(stage['after'])})
    if _snapshot(lab,namespace)!=stages[-1]['after']: raise ValueError('Controls changed after the final step; investigate or abandon safely')
    lab.event('controls_complete',{'namespace':namespace,'deployment_id':deployment_id,'sha256':item['sha256']})
    result=next(x for x in history(lab,namespace) if x['deployment_id']==deployment_id)
    return {**result,'complete':True,'reused':False,'model_called':False}


def abandon(lab,deployment_id,expected_head,reason,namespace='default'):
    lab.require_integrity(); identifier(deployment_id,'deployment ID',120); reason=operator_reason(reason)
    if expected_head!=lab.verify()['head']: raise ValueError('Ledger changed; refresh control deployment recovery')
    item=next((x for x in history(lab,namespace) if x['deployment_id']==deployment_id),None)
    if item is None or item['status']!='PENDING': raise ValueError('Select a pending control deployment')
    from .holds import configure as set_hold,get as get_hold
    current=get_hold(lab,namespace); set_hold(lab,ALL,reason,current['revision'],namespace)
    event=lab.event('controls_abandon',{'namespace':namespace,'deployment_id':deployment_id,'reason':reason})
    return {'deployment_id':deployment_id,'status':'ABANDONED','blocked':list(ALL),'head':event['hash'],'model_called':False,
            'note':'Existing controls are retained and all content operations remain held. Release the namespace hold explicitly after investigation.'}


def audit_events(events):
    errors=[]; states={}; deployments={}; active={}; tests={}; records={}
    for event in events:
        kind=event['kind']; data=event['data']; ns=data.get('namespace')
        try:
            if isinstance(event.get('revision'),dict): records[event['revision']['id']]=event['revision']
            if kind=='rule_test': tests[event['seq']]=event
            if kind in {'namespace_hold','policy_change','rules_change'}:
                current=states.setdefault(ns,_initial())
                if kind=='namespace_hold': current['hold']={'revision':data['revision'],'blocked':data['blocked']}
                elif kind=='policy_change':
                    identifier(ns,'policy namespace')
                    if set(data)!={'namespace','revision','config','config_sha256'} or event.get('revision') is not None or type(data['revision']) is not int or data['revision']!=current['policy']['revision']+1: raise ValueError('invalid policy change revision or fields')
                    if not isinstance(data['config'],dict) or set(data['config'])!=set(DEFAULT) or validate_policy(data['config'])!=data['config'] or digest(data['config'])!=data['config_sha256']: raise ValueError('invalid policy configuration')
                    current['policy']={'revision':data['revision'],'config':data['config']}
                else: current['rules']={'revision':data['revision'],'rules':data['rules']}
            if kind not in {'controls_begin','controls_step','controls_complete','controls_abandon'}: continue
            identifier(ns,'controls namespace'); did=identifier(data.get('deployment_id'),'deployment ID',120); key=(ns,did)
            if event.get('revision') is not None: raise ValueError('control deployment metadata cannot revise memory')
            current=states.setdefault(ns,_initial())
            if kind=='controls_begin':
                required={'namespace','deployment_id','profile','sha256','before','reason'}
                if not required<=data.keys() or data.keys()-required-{'test_receipt','test_session'} or ('test_receipt' in data)!=('test_session' in data) or key in deployments or ns in active: raise ValueError('duplicate or concurrent control deployment')
                profile=validate(data['profile'])
                _validate_snapshot(data['before'])
                if profile!=data['profile'] or digest({'namespace':ns,'profile':profile,'before':current})!=data['sha256'] or data['before']!=current: raise ValueError('control deployment intent differs from captured configuration')
                if operator_reason(data['reason'])!=data['reason']: raise ValueError('invalid deployment reason')
                if 'test_receipt' in data:
                    from .rule_tests import _receipt
                    if data['test_session'] is not None: identifier(data['test_session'],'test session')
                    receipt=data['test_receipt']
                    _receipt(tests.get(receipt.get('seq')) if isinstance(receipt,dict) else None,receipt,records,ns,data['test_session'],profile['rules'])
                deployments[key]={'steps':_steps(current,profile),'done':0,'status':'PENDING','sha256':data['sha256'],'intent':data}; active[ns]=did
            else:
                item=deployments.get(key)
                if not item or item['status']!='PENDING': raise ValueError('unknown or completed control deployment')
                if kind=='controls_step':
                    if set(data)!={'namespace','deployment_id','index','name','state_sha256'} or type(data['index']) is not int or data['index']!=item['done']+1 or not 1<=data['index']<=4: raise ValueError('invalid deployment step sequence')
                    stage=item['steps'][item['done']]
                    if data['name']!=stage['name'] or current!=stage['after'] or digest(current)!=data['state_sha256']: raise ValueError('deployment step lacks its actual configuration')
                    item['done']+=1
                elif kind=='controls_complete':
                    if set(data)!={'namespace','deployment_id','sha256'} or item['done']!=4 or current!=item['steps'][-1]['after'] or data['sha256']!=item['sha256']: raise ValueError('control deployment completed before its settings')
                    if 'test_receipt' in item['intent']:
                        from .rule_tests import _receipt
                        intent=item['intent']; receipt=intent['test_receipt']
                        _receipt(tests.get(receipt['seq']),receipt,records,ns,intent['test_session'],intent['profile']['rules'])
                    item['status']='COMPLETE'; active.pop(ns,None)
                else:
                    if set(data)!={'namespace','deployment_id','reason'} or operator_reason(data['reason'])!=data['reason'] or current['hold']['blocked']!=ALL: raise ValueError('abandonment must retain a full namespace hold')
                    item['status']='ABANDONED'; active.pop(ns,None)
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as error: errors.append('event '+str(event.get('seq'))+' '+str(kind)+': '+str(error))
    return errors
