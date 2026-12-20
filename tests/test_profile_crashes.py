import subprocess,sys
from pathlib import Path
import pytest
from memory_lab.store import Lab
from memory_lab.holds import get
from memory_lab.profiles import history
from memory_lab.operations import inventory,resume

ROOT=Path(__file__).parents[1]


@pytest.mark.parametrize('boundary',['controls_begin','policy_change','release'])
def test_actual_process_exit_keeps_pending_controls_held_until_recovery(tmp_path,boundary):
    path=tmp_path/'crash.sqlite'
    script='''
import sys,os
sys.path[:0]=['.','vendor']
from memory_lab.store import Lab
from memory_lab.profiles import export,plan,deploy
class InterruptedLab(Lab):
    def event(self,kind,data,record=None):
        result=super().event(kind,data,record)
        if kind==sys.argv[2] or (sys.argv[2]=='release' and kind=='controls_step' and data['name']=='release'): os._exit(0)
        return result
lab=InterruptedLab(sys.argv[1]); profile=export(lab)['profile']; profile['policy']['write_policy']='strict'
reviewed=plan(lab,profile)
deploy(lab,profile,'actual-process-exit',reviewed['head'],reviewed['sha256'],'Recover actual process interruption')
'''
    subprocess.run([sys.executable,'-c',script,str(path),boundary],cwd=ROOT,capture_output=True,text=True,check=True,timeout=15)
    lab=Lab(path)
    try:
        assert get(lab)['effective_blocked']==['read','sink','write'] and lab.verify()['ok']
        with pytest.raises(ValueError): lab.retrieve('actual context')
        pending=inventory(lab); assert pending['pending']==1 and pending['operations'][0]['kind']=='controls'
        assert resume(lab,pending['operations'][0]['operation'],pending['head'])['complete']
        assert not get(lab)['effective_blocked'] and history(lab)[0]['status']=='COMPLETE' and lab.verify()['ok']
    finally: lab.close()
