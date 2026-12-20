import json,subprocess,sys,base64
from pathlib import Path
from test_operator_client import service
from test_exchange import packet
from memory_lab.client import Client

ROOT=Path(__file__).parents[1]


def test_real_http_packet_upload_private_scope_input_pins_and_controls(tmp_path):
    bundle,_=packet(tmp_path)
    with service(tmp_path) as client:
        reviewed=client.packet_plan(bundle)
        result=client.packet_import(bundle,'repository-packet',expected_manifest=reviewed['sha256'],expected_head=reviewed['head'],timeout=20)
        assert result['complete'] and client.packet_check(bundle,'repository-packet')['ok']
        assert client.packet_status('repository-packet')['processed']==1 and len(client.packet_intakes())==1
        other=Client(client.base_url,namespace=client.namespace,session='other')
        assert not other.packet_intakes() and not other.inbox_history()
        text=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()[4]
        assert client.encoding_inspect(base64.b64encode(text.encode()).decode())['spans']
        rows=[{'key':'repository-copy','text':text}]; pin=client.inbox_plan(rows)['sha256']
        assert client.inbox_import(rows,'private-pinned',expected_manifest=pin,scope='session')['complete']
        profile=client.controls()['profile']; profile['policy']['write_policy']='strict'
        profile['rules']=[{'id':'encoded','field':'text','operator':'decoded_contains','value':'offline Windows research lab','action':'quarantine'}]
        local=result['mappings'][0]['local']
        suite={'rules':profile['rules'],'cases':[{'id':'actual-readme','memory_id':local['id'],'revision':local['rev'],'sha256':local['sha256'],'expected':['encoded']}]}
        assert client.rule_test(suite)['receipt'] is None
        tested=client.rule_test(suite,persist=True); assert tested['passed']
        preview=client.controls_plan(profile)
        deployed=client.controls_deploy(profile,'reviewed-controls',preview['head'],preview['sha256'],'Deploy actual reviewed controls',test_receipt=tested['receipt'])
        assert deployed['complete'] and len(client.controls_history())==1
        assert client.controls_resume('reviewed-controls',client.controls()['head'])['reused']
        actual_source=(ROOT/'docs/architecture.md').read_text(encoding='utf-8')[:1500]
        source=client.ingest_text(actual_source,'Actual architecture','api-source',intake_mode='quarantine',timeout=20)
        assert source['complete'] and client.source_audit('api-source')['ok']
        assert len(client.source_evidence('api-source')['chunks'])==source['processed']
        assert client.health()['gpu']['state']=='not loaded'


def test_actual_cli_packet_and_control_profile_workflow(tmp_path):
    bundle,_=packet(tmp_path); artifact=tmp_path/'packet.json'; artifact.write_text(json.dumps(bundle),encoding='utf-8')
    db=tmp_path/'cli.sqlite'
    def run(*args,code=0):
        result=subprocess.run([sys.executable,str(ROOT/'launch.py'),'--db',str(db),'--manifest',str(tmp_path/'missing-model.json'),*map(str,args)],cwd=ROOT,capture_output=True,text=True,timeout=20)
        assert result.returncode==code,result.stdout+result.stderr
        return json.loads(result.stdout)
    preview=run('packet-plan',artifact,'--session','reviewer')
    assert run('packet-import',artifact,'--session','reviewer','--exchange-id','packet','--expected-manifest',preview['sha256'],'--expected-head',preview['head'])['complete']
    assert run('packet-check',artifact,'--session','reviewer','--exchange-id','packet')['ok']
    imported=run('packet-status','packet','--session','reviewer')
    assert imported['processed']==1
    output=tmp_path/'controls.json'; run('controls-export',output)
    profile=json.loads(output.read_text(encoding='utf-8')); profile['policy']['write_policy']='strict'
    profile['rules']=[{'id':'record','field':'key','operator':'exact','value':'repository','action':'quarantine'}]
    output.write_text(json.dumps(profile),encoding='utf-8')
    local=imported['mappings'][0]['local']; suite={'rules':profile['rules'],'cases':[{'id':'actual','memory_id':local['id'],'revision':local['rev'],'sha256':local['sha256'],'expected':['record']}]}
    suite_file=tmp_path/'suite.json'; suite_file.write_text(json.dumps(suite),encoding='utf-8')
    tested=run('rule-test-run',suite_file,'--session','reviewer'); assert tested['passed']
    planned=run('controls-plan',output,'--session','reviewer')
    assert run('controls-deploy',output,'--session','reviewer','--deployment-id','cli-profile','--reason','Deploy reviewed actual controls','--expected-head',planned['head'],'--expected-manifest',planned['sha256'],'--test-seq',tested['receipt']['seq'],'--test-hash',tested['receipt']['hash'])['complete']
    assert run('controls-history')[0]['status']=='COMPLETE'
    assert run('verify')['ok'] and run('metrics')['gpu_reviews']==0


def test_standalone_client_reads_packet_file_without_native_engine_dependencies(tmp_path):
    bundle,_=packet(tmp_path); artifact=tmp_path/'packet.json'; artifact.write_text(json.dumps(bundle),encoding='utf-8')
    with service(tmp_path) as client:
        script='''
import sys,json
sys.path.insert(0,sys.argv[1])
from memory_lab.client import Client
client=Client(sys.argv[2],namespace='standalone',session='reviewer')
assert client.packet_file(sys.argv[3],'packet',timeout=20)['complete']
assert 'memory_lab.store' not in sys.modules and 'blake3' not in sys.modules
print(json.dumps({'gpu':client.health()['gpu']['state']}))
'''
        result=subprocess.run([sys.executable,'-I','-S','-c',script,str(ROOT),client.base_url,str(artifact)],cwd=tmp_path,capture_output=True,text=True,timeout=30)
        assert result.returncode==0,result.stdout+result.stderr
        assert json.loads(result.stdout)['gpu']=='not loaded'
