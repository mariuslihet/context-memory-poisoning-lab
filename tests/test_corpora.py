from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.corpora import read_files,plan,apply,status
from memory_lab.sources import revoke

ROOT=Path(__file__).parents[1]


def documents():
    overview=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
    architecture=(ROOT/'docs/architecture.md').read_text(encoding='utf-8').splitlines()[0]
    return [{'name':'overview.md','title':'Repository overview','text':overview},{'name':'architecture.md','title':'Repository architecture','text':architecture}]


def test_real_document_group_binds_sources_and_never_approves_chunks(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        docs=documents(); preview=plan(lab,docs,'repository')
        assert preview['total']==2 and not lab.events()
        with pytest.raises(ValueError): apply(lab,docs,'repository',expected_head='f'*64)
        result=apply(lab,docs,'repository',expected_head=preview['head'])
        assert result['complete'] and result['processed']==2 and all(r['state']=='QUARANTINED' for r in lab.records())
        assert apply(lab,docs,'repository')['reused']
        revoke(lab,result['receipts'][0]['source_id'],'Operator revocation')
        assert status(lab,'repository')['receipts'][0]['source_revoked']
        assert apply(lab,docs,'repository')['reused'] and lab.verify()['ok'] and lab.metrics()['gpu_reviews']==0
    finally: lab.close()


def test_group_recovers_completed_source_without_duplicate_chunk_writes(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite'); original=lab.event
    def interrupt(kind,data,record=None):
        if kind=='corpus_document': raise OSError('Interrupted between source completion and group receipt')
        return original(kind,data,record)
    try:
        lab.event=interrupt
        with pytest.raises(OSError): apply(lab,documents(),'interrupted')
        lab.event=original
        assert len(lab.records())==1 and status(lab,'interrupted')['processed']==0 and lab.verify()['ok']
        result=apply(lab,documents(),'interrupted')
        assert result['complete'] and len(lab.records())==2 and lab.verify()['ok']
        changed=documents(); changed[0]['text']+=' Changed input.'
        with pytest.raises(ValueError): apply(lab,changed,'interrupted')
    finally: lab.event=original; lab.close()


@pytest.mark.parametrize('name',['../outside.md','/absolute.md','C:/private.md','a/../outside.md'])
def test_group_rejects_path_metadata_before_persistence(tmp_path,name):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        docs=documents(); docs[0]['name']=name
        with pytest.raises(ValueError): apply(lab,docs,'invalid')
        assert not lab.events()
    finally: lab.close()


def test_group_rule_denial_and_explicit_files_are_real_and_bounded(tmp_path):
    from memory_lab.rules import configure
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        docs=read_files([str(ROOT/'README.md')])
        assert docs[0]['name']=='README.md' and str(ROOT) not in str(plan(lab,docs,'files'))
        configure(lab,[{'id':'case','field':'key','operator':'exact','value':'Repository overview','action':'block'}],expected_revision=0)
        before=len(lab.events()); preview=plan(lab,documents(),'denied')
        assert preview['blocked']
        with pytest.raises(ValueError): apply(lab,documents(),'denied')
        assert len(lab.events())==before and not lab.records()
    finally: lab.close()


def test_group_snapshots_caller_documents_before_progress_callbacks(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite'); docs=documents(); original=docs[0]['text']
    def progress(done,total,message): docs[0]['text']='Changed by caller after planning.'
    try:
        result=apply(lab,docs,'stable-input',progress=progress)
        assert result['complete'] and any(r['text']==original for r in lab.records())
        assert not any(r['text']==docs[0]['text'] for r in lab.records()) and lab.verify()['ok']
    finally: lab.close()


def test_document_budget_yields_real_committed_work_and_resumes(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        first=apply(lab,documents(),'bounded-group',document_budget=1)
        assert not first['complete'] and first['processed']==1 and first['processed_this_call']==1
        second=apply(lab,documents(),'bounded-group',document_budget=1)
        assert second['complete'] and second['processed_this_call']==1 and len(lab.records())==2 and lab.verify()['ok']
    finally: lab.close()
