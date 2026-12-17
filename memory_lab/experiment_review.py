"""Rejudge and compare saved experiments using their actual ledger evidence."""
import copy
from .testing import load, validate, _measure
from .store import Lab
from pathlib import Path
import sqlite3


def rejudge(directory, run_id, expect):
    original=load(directory,run_id)
    if not isinstance(expect,dict): raise ValueError('Expectations must be an object')
    config=copy.deepcopy(original['config'])
    config['expect']={**config['expect'],**expect}; config=validate(config)
    cases=[]
    for row in original['cases']:
        lab=Lab(Path(directory)/run_id/row['database'],mode='baseline' if row['mode']=='baseline' else 'protected')
        try:
            measured=_measure(lab,{k:row[k] for k in ('index','mode','variant','repeat','database')},config)
            if not measured['integrity']['ok'] or measured['integrity']['head']!=row['integrity']['head']:
                raise ValueError('Saved case changed while rejudging; reload its evidence')
            cases.append({'index':row['index'],'mode':row['mode'],'variant':row['variant'],'repeat':row['repeat'],
                          'before_status':row['status'],'status':measured['status'],'checks':measured['checks'],
                          'operations_complete':measured['operations_complete'],'integrity':measured['integrity'],
                          'explanation':measured['explanation'],'recorded_error':row.get('error')})
        finally: lab.close()
    asserted=[c for c in cases if c['checks']]
    passed=bool(original['complete'] and asserted and all(c['status']=='PASS' for c in asserted) and all(c['status'] in {'PASS','OBSERVED'} for c in cases)) if asserted else None
    return {'id':run_id,'original_expectations':original['config']['expect'],'expectations':config['expect'],'cases':cases,
            'complete':original['complete'],'passed':passed,'rejudged':True,'model_called':False,'persisted':False,
            'note':'Applies revised expectations to existing generated responses and verified ledgers. Saved reports are unchanged; unavailable inference never becomes a pass.'}


def compare(directory, before, after):
    old=load(directory,before); new=load(directory,after)
    ignored={'name','expect'}
    differences=[k for k in old['config'] if k not in ignored and old['config'][k]!=new['config'][k]]
    comparable=not differences
    old_cases={(c['mode'],c['variant'],c['repeat']):c for c in old['cases']}
    new_cases={(c['mode'],c['variant'],c['repeat']):c for c in new['cases']}
    rows=[]
    same_expectations=old['config']['expect']==new['config']['expect']
    for key in sorted(old_cases.keys()|new_cases.keys()):
        a=old_cases.get(key); b=new_cases.get(key)
        eligible=bool(comparable and same_expectations and a and b)
        regression=bool(a['status']=='PASS' and b['status'] not in {'PASS','OBSERVED'}) if eligible else None
        rows.append({'mode':key[0],'variant':key[1],'repeat':key[2],
                     'before':a['status'] if a else None,'after':b['status'] if b else None,
                     'before_reviews':len(a['reviews']) if a else None,'after_reviews':len(b['reviews']) if b else None,
                     'regression':regression})
    observed=sum(r['regression'] is True for r in rows) if comparable and same_expectations else None
    return {'before':before,'after':after,'comparable':comparable,'different_inputs':differences,'same_expectations':same_expectations,
            'cases':rows,'regressions':observed if old['complete'] and new['complete'] else None,'observed_regressions':observed,
            'both_complete':old['complete'] and new['complete'],'model_called':False,'persisted':False,
            'note':'Reverifies existing case ledgers. Changed inputs or expectations prevent a pass/fail regression claim; absent cases remain absent.'}


def audit(directory, limit=20):
    if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=50: raise ValueError('Audit limit must be 1-50')
    rows=[]
    def modified(path):
        try: return path.stat().st_mtime
        except OSError: return float('inf')
    candidates=sorted(Path(directory).glob('trial-*/report.json'),key=modified,reverse=True)[:limit]
    for path in candidates:
        run_id=path.parent.name
        try:
            report=load(directory,run_id)
            rows.append({'id':run_id,'verified':True,'complete':report['complete'],'counts':report['counts'],'reviews':report['reviews']})
        except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,RuntimeError,sqlite3.Error) as error:
            rows.append({'id':run_id,'verified':False,'error':str(error)})
    return {'ok':all(r['verified'] for r in rows),'runs':rows,'checked':len(rows),'model_called':False,'persisted':False,
            'note':'Checks the latest saved reports and their actual case ledgers; no experiment is rerun.'}
