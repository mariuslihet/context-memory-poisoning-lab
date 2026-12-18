import pytest
from memory_lab.store import Lab,digest


@pytest.mark.parametrize('kind,data',[
    ('namespace_hold',{'namespace':'default','revision':2,'blocked':['read'],'reason':'Skipped revision'}),
    ('namespace_hold',{'namespace':'default','revision':1,'blocked':['allow'],'reason':'Invalid operation'}),
    ('rules_change',{'namespace':'default','revision':1,'rules':[],'sha256':'0'*64}),
    ('lifetime_complete',{'batch':'missing','namespace':'default','changed':0}),
    ('document_denied',{'namespace':'default','source_id':'source','version':'0'*64,'rules_revision':0,'matches':[{'id':'missing','action':'block','field':'text'}]}),
])
def test_hash_valid_control_events_must_also_be_semantically_valid(tmp_path,kind,data):
    lab=Lab(tmp_path/'control.sqlite')
    try:
        lab.event(kind,data)
        result=lab.verify()
        assert not result['ok'] and kind in str(result['errors'])
    finally: lab.close()


def test_lifetime_intent_cannot_extend_a_real_record_even_with_valid_hashes(tmp_path):
    lab=Lab(tmp_path/'extend.sqlite',mode='baseline')
    try:
        record=lab.write('SQLite stores immutable revisions.','storage',channel='user')
        lab.event('lifetime_begin',{'batch':'bad-cap','namespace':'default','reason':'Invalid extension','targets':[{'id':record['id'],'revision':record['rev'],'before':record['expires'],'expires':record['expires']+1}]})
        assert not lab.verify()['ok']
    finally: lab.close()
