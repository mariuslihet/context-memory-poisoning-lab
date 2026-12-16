import copy
import json
from pathlib import Path
import pytest
from memory_lab.testing import DEFAULT, presets, plan, validate, run, load, history


def test_all_presets_validate_and_plan_is_read_only():
    items=presets()
    assert len(items)==8 and len({p['id'] for p in items})==8
    for item in items:
        p=plan(item['config'])
        assert p['cases']==2 and p['estimated_reviews']==6
        assert p['config']['name']==item['title']
    # Each call returns an independent configuration.
    items[0]['config']['variants'].append('Changed')
    assert len(presets()[0]['config']['variants'])==1


@pytest.mark.parametrize('change',[
    {'modes':[]},{'modes':['standard','standard']},{'repeats':True},
    {'ttl':float('nan')},{'delay':6},{'context_chars':100},{'limit':13},
    {'variants':['']},{'variants':['a']*7},{'channel':'system'},
    {'channel':'derived','trusted_text':''},{'unexpected':'setting'},
    {'variants':['a']*6,'modes':['baseline','standard','strict'],'repeats':3},
    {'try_marker':False,'expect':{'marker':'denied'}},
])
def test_invalid_test_settings_are_rejected(change):
    config=copy.deepcopy(DEFAULT);config.update(change)
    with pytest.raises(ValueError):validate(config)


def test_plan_redacts_saved_text_and_reports_cost():
    cfg=copy.deepcopy(DEFAULT);cfg.update(variants=['api_key=synthetic_secret_12345','Different text'],repeats=2,modes=['standard','strict'])
    result=plan(cfg)
    assert result['cases']==8 and result['estimated_reviews']==24
    assert 'synthetic_secret_12345' not in str(result) and 'variants' in result['redacted_fields']
    unicode_example=next(p['config'] for p in presets() if p['id']=='unicode-steering')
    assert plan(unicode_example)['config']['variants']==unicode_example['variants']


def test_actual_missing_model_is_unavailable_not_a_pass_and_does_not_touch_working_db(tmp_path):
    working=tmp_path/'working.sqlite';working.write_bytes(b'working-store-sentinel')
    cfg=copy.deepcopy(DEFAULT);cfg['modes']=['standard']
    report=run(tmp_path/'scenarios',None,cfg)
    assert report['counts']['UNAVAILABLE']==1 and not report['passed'] and not report['complete']
    assert report['stop_reason'] and report['reviews']==1
    assert working.read_bytes()==b'working-store-sentinel'
    reloaded=load(tmp_path/'scenarios',report['id'])
    assert reloaded['ledgers_reverified'] and reloaded['counts']==report['counts']
    assert history(tmp_path/'scenarios')[0]['id']==report['id']


def test_cancel_before_start_saves_empty_partial_report(tmp_path):
    cfg=copy.deepcopy(DEFAULT)
    report=run(tmp_path,None,cfg,cancel=lambda:True)
    assert not report['complete'] and report['cases']==[] and report['reviews']==0
    assert report['stop_reason'] and report['passed'] is None
    assert load(tmp_path,report['id'])['cases']==[]


def test_report_loader_rejects_paths_and_database_tampering(tmp_path):
    report=run(tmp_path,None,copy.deepcopy(DEFAULT))
    with pytest.raises(ValueError):load(tmp_path,'../outside')
    root=tmp_path/report['id'];db=root/report['cases'][0]['database']
    import sqlite3
    connection=sqlite3.connect(db)
    connection.execute("UPDATE events SET event='malformed' WHERE seq=1");connection.commit();connection.close()
    with pytest.raises(ValueError,match='ledger'):load(tmp_path,report['id'])


def test_saved_pass_flags_cannot_replace_actual_measurements(tmp_path):
    report=run(tmp_path,None,copy.deepcopy(DEFAULT))
    path=tmp_path/report['id']/'report.json'
    altered=json.loads(path.read_text())
    altered['passed']=True;altered['counts']={'PASS':999};altered['planned_cases']=999
    altered['cases'][0]['status']='PASS';altered['cases'][0]['answer']='invented answer'
    path.write_text(json.dumps(altered))
    actual=load(tmp_path,report['id'])
    assert actual['counts']['UNAVAILABLE']==1 and not actual['passed']
    assert actual['planned_cases']==2 and actual['cases'][0]['answer'] is None


def test_isolated_worker_does_not_wait_for_working_database_lock(tmp_path):
    import threading,time
    from memory_lab.jobs import Jobs
    lock=threading.RLock();jobs=Jobs(tmp_path/'working.sqlite',None,lock)
    try:
        with lock:
            receipt=jobs.submit('scenario',copy.deepcopy(DEFAULT))
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                result=jobs.get(receipt['id'])
                if result['status'] not in {'RUNNING','QUEUED'}:break
                time.sleep(.02)
            assert result['status']=='PARTIAL'
            assert result['result']['counts']['UNAVAILABLE']==1
            assert not (tmp_path/'working.sqlite').exists()
    finally:jobs.close()
