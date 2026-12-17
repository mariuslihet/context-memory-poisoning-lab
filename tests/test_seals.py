import copy
import secrets
import pytest
from memory_lab.store import Lab
from memory_lab.seals import seal, verify, generate_key, read_key, write_seal, verify_file


def test_authenticated_anchor_detects_changes_and_allows_verified_extension(tmp_path):
    key=secrets.token_bytes(32)
    lab=Lab(tmp_path/'sealed.sqlite',mode='baseline')
    try:
        record=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        with pytest.raises(ValueError): seal(lab,key,as_of=True)
        anchor=seal(lab,key)
        assert verify(lab,anchor,key,exact=True)['match']=='EXACT'
        lab.write('JSONL mirrors audit history.','audit',channel='user')
        assert verify(lab,anchor,key)['match']=='EXTENDED'
        assert not verify(lab,anchor,key,exact=True)['ok']
        changed=copy.deepcopy(anchor); changed['anchor']['events']=2
        assert not verify(lab,changed,key)['ok']
        assert not verify(lab,anchor,secrets.token_bytes(32))['ok']
        other=Lab(tmp_path/'other.sqlite',mode='baseline')
        try:
            other.write('Different history.','storage',channel='user')
            assert not verify(other,anchor,key)['ok']
        finally: other.close()
        empty=Lab(tmp_path/'empty.sqlite',mode='baseline')
        try: assert 'shorter' in str(verify(empty,anchor,key)['errors'])
        finally: empty.close()
    finally: lab.close()


def test_seals_authenticate_actual_marker_evidence(tmp_path):
    key=secrets.token_bytes(32)
    lab=Lab(tmp_path/'marker.sqlite',mode='baseline')
    try:
        record=lab.write('Lab-local marker evidence.','marker',channel='user')
        assert lab.sink([record['id']])['allowed']
        envelope=seal(lab,key)
        assert verify(lab,envelope,key)['ok']
        lab.path.with_suffix('.markers.jsonl').write_text('',encoding='utf-8')
        assert not verify(lab,envelope,key)['ok']
    finally: lab.close()


def test_key_and_seal_files_are_exclusive_and_never_return_key_material(tmp_path):
    key_file=tmp_path/'private.key'
    generated=generate_key(key_file); key=read_key(key_file)
    assert len(key)==32 and key.hex() not in str(generated)
    with pytest.raises(FileExistsError): generate_key(key_file)
    lab=Lab(tmp_path/'files.sqlite')
    try:
        output=tmp_path/'seal.json'
        result=write_seal(lab,key_file,output)
        assert 'hmac_sha256' not in result and key.hex() not in str(result)
        assert verify_file(lab,output,key_file)['ok']
        with pytest.raises(FileExistsError): write_seal(lab,key_file,output)
    finally: lab.close()
