import time
import pytest
from memory_lab.store import Lab
from memory_lab.holds import configure as hold
from memory_lab.rules import configure as rules
from memory_lab.lifetimes import apply as shorten,plan as lifetime_plan
from memory_lab.maintenance import bulk_apply,bulk_plan
from memory_lab.sources import ingest,revoke
from memory_lab.sessions import forget_session


@pytest.mark.parametrize('reason',['\x00','   ','\ufdfa'*100])
def test_normalized_reason_limits_fail_before_durable_control_intents(tmp_path,reason):
    lab=Lab(tmp_path/'memory.sqlite',mode='baseline')
    try:
        source=ingest(lab,'SQLite stores source revisions.','Source','source')
        root=lab.write('SQLite stores session revisions.','session',channel='user',session='intake')
        deadline=time.time()+300
        lifetime=lifetime_plan(lab,[root['id']],deadline)
        bulk=bulk_plan(lab,[root['id']],'quarantine')
        before=len(lab.events())
        actions=[lambda:hold(lab,['read'],reason,0),lambda:revoke(lab,'source',reason),lambda:forget_session(lab,'intake',reason),
                 lambda:shorten(lab,[root['id']],deadline,reason,lifetime['head']),lambda:bulk_apply(lab,[root['id']],'quarantine',reason,bulk['head'])]
        for action in actions:
            with pytest.raises(ValueError): action()
            assert len(lab.events())==before and lab.verify()['ok']
    finally: lab.close()


def test_normalized_rule_expansion_is_rejected_before_rule_change(tmp_path):
    lab=Lab(tmp_path/'memory.sqlite')
    try:
        with pytest.raises(ValueError): rules(lab,[{'id':'expanded','field':'text','operator':'contains','value':'\ufdfa'*100,'action':'quarantine'}],0)
        assert not lab.events() and lab.verify()['ok']
    finally: lab.close()
