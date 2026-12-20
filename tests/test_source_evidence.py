import json
from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.sources import ingest,document_plan,revoke
from memory_lab.source_evidence import audit,materialize,write

ROOT=Path(__file__).parents[1]


def test_source_evidence_is_actual_stored_text_with_revision_boundaries(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        text=(ROOT/'docs/architecture.md').read_text(encoding='utf-8')[:3000]
        result=ingest(lab,text,'Architecture','architecture',intake_mode='quarantine',chunk_size=600)
        checked=audit(lab,source_id='architecture')
        assert checked['ok'] and checked['versions'][0]['receipted_chunks']==result['processed']
        packet=materialize(lab,'architecture')
        assert packet['complete'] and not packet['missing_receipts']
        assert packet['text']==''.join(lab.get(ref['id'])['text'] for ref in packet['chunks'])
        for ref in packet['chunks']:
            assert packet['text'][ref['output_start']:ref['output_end']]==lab.get(ref['id'])['text']
        revoke(lab,'architecture','Operator revocation')
        after=materialize(lab,'architecture')
        assert after['revoked'] and all(ref['current_state']=='REVOKED' for ref in after['chunks']) and after['text']==packet['text']
        output=tmp_path/'source-evidence.json'; write(lab,'architecture',output)
        before=output.read_bytes()
        with pytest.raises(FileExistsError): write(lab,'architecture',output)
        assert output.read_bytes()==before and lab.verify()['ok']
    finally: lab.close()


def test_incomplete_source_requires_explicit_partial_evidence(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        text=(ROOT/'README.md').read_text(encoding='utf-8')[:3000]
        calls=[]
        def cancel(): calls.append(1); return len(calls)>1
        result=ingest(lab,text,'Repository','repository',chunk_size=600,intake_mode='quarantine',cancel=cancel)
        assert not result['complete'] and result['processed']==1
        with pytest.raises(ValueError): materialize(lab,'repository',result['version'])
        packet=materialize(lab,'repository',result['version'],allow_partial=True)
        assert not packet['complete'] and len(packet['chunks'])==1 and packet['missing_chunks'] and packet['missing_receipts']
        assert audit(lab)['ok'] and lab.verify()['ok']
    finally: lab.close()


def test_false_completion_is_rejected_by_local_and_source_audits(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        candidate=document_plan('Actual source input.','Source','source')
        lab.event('source_begin',{k:candidate[k] for k in ('namespace','source_id','title','version','chunk_size','characters','redacted','chunk_manifest')}|{'chunks':1})
        lab.event('source_complete',{'namespace':'default','source_id':'source','version':candidate['version'],'chunks':1})
        assert not lab.verify()['ok']
        checked=audit(lab)
        assert not checked['ok'] and checked['versions'][0]['missing_chunks']==[1] and not checked['versions'][0]['complete']
    finally: lab.close()


def test_source_materialization_respects_private_chunk_visibility(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]; candidate=document_plan(text,'Private source','private')
        lab.event('source_begin',{k:candidate[k] for k in ('namespace','source_id','title','version','chunk_size','characters','redacted','chunk_manifest')}|{'chunks':1,'intake_mode':'quarantine'})
        chunk=candidate['chunks'][0]; ref={'id':'private','version':candidate['version'],'chunk':1,'start':chunk['start'],'end':chunk['end']}
        record=lab.write(chunk['text'],'Private source #1',source=ref,scope='session',session='private',intake_mode='quarantine')
        lab.event('source_chunk',{'namespace':'default','source_id':'private','version':candidate['version'],'index':1,'id':record['id'],'state':record['state'],'reasons':record['reasons']})
        lab.event('source_complete',{'namespace':'default','source_id':'private','version':candidate['version'],'chunks':1})
        with pytest.raises(ValueError): materialize(lab,'private')
        assert not audit(lab)['versions'] and materialize(lab,'private',session='private')['text']==record['text']
        assert len(audit(lab,session='private')['versions'])==1 and lab.verify()['ok']
    finally: lab.close()


def test_source_audit_reports_malformed_privacy_headers_without_exposing_versions(tmp_path):
    from memory_lab.store import uid
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        result=ingest(lab,text,'Repository','repository',intake_mode='quarantine')
        record=lab.get(result['receipts'][0]['id']); malformed={**record,'rev':record['rev']+1,'write_id':uid()}; malformed.pop('scope')
        lab.event('malformed_revision',{},malformed)
        checked=audit(lab)
        assert not checked['ok'] and checked['versions']==[] and checked['errors']
        with pytest.raises(ValueError): materialize(lab,'repository')
    finally: lab.close()
