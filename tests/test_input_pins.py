from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.inbox import plan,apply
from memory_lab.corpora import plan as corpus_plan,apply as corpus_apply

ROOT=Path(__file__).parents[1]


def test_inbox_pin_rejects_changed_real_input_before_intent_and_survives_retry(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    rows=[{'key':'repository','text':(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]}]
    try:
        reviewed=plan(rows)
        with pytest.raises(ValueError): apply(lab,[{'key':'repository','text':rows[0]['text']+'\nUpdated file.'}],'pinned',expected_manifest=reviewed['sha256'])
        assert not lab.events()
        assert apply(lab,rows,'pinned',expected_manifest=reviewed['sha256'])['complete']
        assert apply(lab,rows,'pinned',expected_manifest=reviewed['sha256'])['reused']
        assert lab.verify()['ok']
    finally: lab.close()


def test_corpus_pin_is_independent_of_ledger_head_and_partial_own_commits(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    docs=[{'name':name,'title':name,'text':(ROOT/name).read_text(encoding='utf-8').splitlines()[0]} for name in ['README.md','docs/architecture.md']]
    try:
        reviewed=corpus_plan(lab,docs,'pinned')
        changed=[{**docs[0],'text':'Changed real file selection.'},docs[1]]
        with pytest.raises(ValueError): corpus_apply(lab,changed,'pinned',expected_head=reviewed['head'],expected_manifest=reviewed['sha256'])
        assert not lab.events()
        assert not corpus_apply(lab,docs,'pinned',document_budget=1,expected_manifest=reviewed['sha256'])['complete']
        assert corpus_apply(lab,docs,'pinned',document_budget=1,expected_manifest=reviewed['sha256'])['complete']
        assert lab.verify()['ok']
    finally: lab.close()
