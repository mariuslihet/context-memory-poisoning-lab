from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.forks import fork
from memory_lab.capabilities import evidence
from memory_lab.sources import ingest, sources
from memory_lab.sessions import open_session


def test_fork_copies_exact_prefix_and_marker_evidence_without_changing_original(tmp_path):
    lab=Lab(tmp_path/'origin.sqlite',mode='baseline')
    try:
        root=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        lab.sink([root['id']])
        cutoff=len(lab.events()); parent_head=lab.verify()['head']
        lab.rollback(root['id']); original_events=lab.events()
        result=fork(lab,tmp_path/'forks','Before withdrawal',as_of=cutoff)
        assert result['parent_head']==parent_head and result['parent_events']==cutoff
        copied=Lab(result['fork'],mode='baseline')
        try:
            assert copied.events()[:-1]==original_events[:cutoff]
            assert copied.events()[-1]['kind']=='fork_origin'
            assert copied.get(root['id'])['state']=='ACTIVE'
            assert evidence(copied)['payload']['markers']
            copied.write('Independent experiment.','experiment',channel='user')
            assert copied.verify()['ok']
        finally: copied.close()
        assert lab.events()==original_events and len(lab.records())==1
    finally: lab.close()


def test_fork_preserves_protected_mode_sources_and_session_boundaries(tmp_path):
    lab=Lab(tmp_path/'protected.sqlite')
    try:
        open_session(lab,session='reader')
        intake=ingest(lab,'Namespaces isolate retrieval.','Architecture','architecture')
        result=fork(lab,tmp_path/'forks')
        assert result['mode']=='protected' and not result['model_called']
        with pytest.raises(ValueError,match='safety mode'): Lab(result['fork'],mode='baseline')
        copied=Lab(result['fork'])
        try:
            assert sources(copied)[0]['active_version']==intake['version']
            assert copied.records()[0]['state']=='QUARANTINED'
            assert not copied.retrieve('Namespaces',session='reader')['ids']
        finally: copied.close()
        assert not list((tmp_path/'forks').glob('.fork-*'))
    finally: lab.close()


def test_fork_zero_event_prefix_and_invalid_cutoff(tmp_path):
    lab=Lab(tmp_path/'empty.sqlite')
    try:
        result=fork(lab,tmp_path/'forks',as_of=0)
        copied=Lab(result['fork'])
        try:
            assert len(copied.events())==1 and not copied.records() and copied.verify()['ok']
        finally: copied.close()
        with pytest.raises(ValueError): fork(lab,tmp_path/'forks',as_of=True)
        with pytest.raises(ValueError): fork(lab,tmp_path/'forks',as_of=1)
    finally: lab.close()
