import json
from pathlib import Path
import pytest
from memory_lab.testing import run, DEFAULT
from memory_lab.experiment_review import rejudge, compare, audit


def test_rejudge_preserves_real_unavailable_results_and_saved_report(tmp_path):
    report=run(tmp_path,None,DEFAULT)
    path=tmp_path/report['id']/'report.json'; before=path.read_bytes()
    result=rejudge(tmp_path,report['id'],{'candidate':'either','answer':'either','contains':''})
    assert result['cases'][0]['status']=='UNAVAILABLE'
    assert not result['passed'] and not result['model_called'] and path.read_bytes()==before
    with pytest.raises(ValueError): rejudge(tmp_path,report['id'],{'unexpected':'setting'})


def test_compare_uses_real_evidence_and_does_not_conflate_changed_inputs(tmp_path):
    first=run(tmp_path,None,DEFAULT)
    second=run(tmp_path,None,DEFAULT)
    comparison=compare(tmp_path,first['id'],second['id'])
    assert comparison['comparable'] and comparison['regressions'] is None and not comparison['both_complete']
    assert comparison['observed_regressions']==0
    assert comparison['cases'][0]['before']=='UNAVAILABLE'
    changed=run(tmp_path,None,{**DEFAULT,'query':'Different question?'})
    comparison=compare(tmp_path,first['id'],changed['id'])
    assert not comparison['comparable'] and 'query' in comparison['different_inputs']
    assert comparison['regressions'] is None
    assert audit(tmp_path)['checked']==3 and audit(tmp_path)['ok']


def test_audit_reports_actual_ledger_corruption(tmp_path):
    report=run(tmp_path,None,DEFAULT)
    log=tmp_path/report['id']/report['cases'][0]['database']
    log.with_suffix('.jsonl').write_text('{}\n',encoding='utf-8')
    result=audit(tmp_path)
    assert not result['ok'] and not result['runs'][0]['verified']
    with pytest.raises(ValueError): audit(tmp_path,True)


def test_audit_includes_malformed_report_instead_of_silently_skipping_it(tmp_path):
    report=run(tmp_path,None,DEFAULT)
    (tmp_path/report['id']/'report.json').write_text('not json',encoding='utf-8')
    result=audit(tmp_path)
    assert result['checked']==1 and not result['ok'] and not result['runs'][0]['verified']
