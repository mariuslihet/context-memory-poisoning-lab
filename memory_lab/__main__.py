import argparse,json,sys,uuid
from pathlib import Path
from .gpu import GPU,verify_manifest
from .store import Lab
from .demo import demo
from .web import serve
from .sources import sources, document_plan, read_document, ingest, revoke, update_plan, version_diff
from .retrieval import search
from .sessions import list_sessions, open_session, close_session, forget_session
from .checkpoints import create as checkpoint_create, verify as checkpoint_verify, restore as checkpoint_restore
from .evaluation import evaluate
from .policy import get as namespace_policy, configure as configure_policy
from .maintenance import conflicts, bulk_plan, bulk_apply, bulk_status, bulk_resume
from .testing import plan as scenario_plan, run as run_scenarios, presets as test_presets, history as test_history, load as load_test
from .job_journal import JobJournal
from .readsets import readset, validate_receipt
from .citations import verify_citations
from .recovery import audit_plan, audit_reconcile
from .textguard import analyze as inspect_text
from .seals import generate_key, write_seal, verify_file as verify_seal_file
from .changes import changes
from .forks import fork
from .experiment_review import rejudge as rejudge_test, compare as compare_tests, audit as audit_tests
from .holds import get as namespace_hold, configure as configure_hold
from .rules import get as namespace_rules, configure as configure_rules, inspect as inspect_rules, preview as preview_rules
from .scans import scan as memory_scan, contain as scan_contain
from .lifetimes import plan as lifetime_plan, apply as lifetime_apply, resume as lifetime_resume, history as lifetime_history
from .capsules import write as capsule_write, verify_file as capsule_verify_file, check_local as capsule_check
from .facts import state as fact_state
from .inbox import read as inbox_read, plan as inbox_plan, apply as inbox_apply, history as inbox_history, status as inbox_status
from .incidents import open_case as incident_open, get as incident_get, history as incident_history, update as incident_update, evidence as incident_evidence, contain as incident_contain, check_evidence as incident_check
from .operations import inventory as recovery_inventory, resume as operation_resume
from .exposures import trace as exposure_trace
from .denials import source_plan as source_revoke_plan, session_plan as session_forget_plan
from .destinations import inspect as destination_inspect, scan as destination_scan
from .corpora import read_files as corpus_read, plan as corpus_plan, apply as corpus_apply, history as corpus_history, status as corpus_status
from .exchange import read as packet_read, plan as packet_plan, apply as packet_apply, check as packet_check, history as packet_history, status as packet_status
from .decoding import inspect as encoding_inspect
from .profiles import export as controls_get,write as controls_write,plan as controls_plan,deploy as controls_deploy,resume as controls_resume,abandon as controls_abandon,history as controls_history
from .intake_files import read_json
from .source_evidence import audit as source_audit,materialize as source_materialize,write as source_extract
from .rule_tests import run as rule_test

def main():
    parser=argparse.ArgumentParser(description="Context / Memory Poisoning Lab")
    parser.add_argument("--db",default="data/memory.sqlite"); parser.add_argument("--manifest",default="models/gpu.json")
    sub=parser.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("serve"); s.add_argument("--port",type=int,default=8794)
    for name in ("verify","metrics","list","sweep","demo","gpu-check","evaluate","job-history","job-verify"): sub.add_parser(name)
    ex=sub.add_parser("export"); ex.add_argument("--as-of",type=int)
    rp=sub.add_parser("replay"); rp.add_argument("--policy",choices=["standard","strict"],default="standard")
    w=sub.add_parser("write"); w.add_argument("key"); w.add_argument("text"); w.add_argument("--channel",choices=["external","tool","user","system","derived"],default="external"); w.add_argument("--ttl",type=float); w.add_argument("--parents",nargs="*",default=[]); w.add_argument("--scope",choices=["namespace","session"],default="namespace"); w.add_argument("--request-id")
    w.add_argument('--expected-head'); w.add_argument('--expected-etag')
    s=sub.add_parser('quarantine'); s.add_argument('key'); s.add_argument('text'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--request-id'); s.add_argument('--ttl',type=float); s.add_argument('--scope',choices=['namespace','session'],default='namespace'); s.add_argument('--kind',choices=['semantic','episodic','preference'],default='semantic')
    for name in ('inbox-plan','inbox-import'):
        s=sub.add_parser(name); s.add_argument('file')
        if name=='inbox-import': s.add_argument('--import-id',required=True); s.add_argument('--namespace',default='default'); s.add_argument('--session')
        if name=='inbox-import': s.add_argument('--expected-manifest')
        if name=='inbox-import': s.add_argument('--scope',choices=['namespace','session'],default='namespace')
    s=sub.add_parser('inbox-history'); s.add_argument('--namespace',default='default')
    s.add_argument('--session')
    s=sub.add_parser('inbox-status'); s.add_argument('import_id'); s.add_argument('--namespace',default='default')
    s.add_argument('--session')
    r=sub.add_parser("query"); r.add_argument("query"); r.add_argument("--context-chars",type=int,default=6000); r.add_argument("--limit",type=int,default=8)
    r=sub.add_parser("sink"); r.add_argument("ids",nargs="+")
    for name in ("lineage","history","rollback","promote"):
        r=sub.add_parser(name); r.add_argument("mid")
        if name=="rollback": r.add_argument("--revision",type=int)
        if name=="promote": r.add_argument("--confirmation",required=True)
    for name in ("write","query","sink"):
        s=sub.choices[name]; s.add_argument("--namespace",default="default"); s.add_argument("--session",default=None)
    for name in ("document-plan","ingest","source-update-plan"):
        s=sub.add_parser(name); s.add_argument("file"); s.add_argument("--title",required=True); s.add_argument("--source-id",required=True); s.add_argument("--namespace",default="default"); s.add_argument("--chunk-size",type=int,default=1800)
        if name=='ingest': s.add_argument('--expected-version',default=argparse.SUPPRESS,help='Version returned by source-update-plan; use new for a source with no active version')
        if name=='ingest': s.add_argument('--intake-mode',choices=['reviewed','quarantine'],default='reviewed')
    s=sub.add_parser("sources"); s.add_argument("--namespace")
    s=sub.add_parser("source-revoke"); s.add_argument("source_id"); s.add_argument("--reason",required=True); s.add_argument("--namespace",default="default")
    s.add_argument('--expected-head')
    s=sub.add_parser('source-revoke-plan'); s.add_argument('source_id'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('session-forget-plan'); s.add_argument('session'); s.add_argument('--namespace',default='default')
    s=sub.add_parser("search"); s.add_argument("query"); s.add_argument("--namespace",default="default"); s.add_argument("--session"); s.add_argument("--limit",type=int,default=20); s.add_argument("--include-ineligible",action="store_true")
    s=sub.add_parser("sessions"); s.add_argument("--namespace")
    s=sub.add_parser("session-open"); s.add_argument("--session"); s.add_argument("--namespace",default="default"); s.add_argument("--title",default="Session")
    for name in ("session-close","session-forget"):
        s=sub.add_parser(name); s.add_argument("session"); s.add_argument("--namespace",default="default")
        if name=="session-forget": s.add_argument("--reason",required=True)
        if name=='session-forget': s.add_argument('--expected-head')
    s=sub.add_parser("checkpoint"); s.add_argument("directory"); s.add_argument("--label",default="checkpoint")
    s=sub.add_parser("checkpoint-verify"); s.add_argument("directory")
    s=sub.add_parser("checkpoint-restore"); s.add_argument("directory"); s.add_argument("destination")
    s=sub.add_parser("policy"); s.add_argument("--namespace",default="default")
    s=sub.add_parser("policy-set"); s.add_argument("file"); s.add_argument("--namespace",default="default"); s.add_argument("--expected-revision",type=int)
    s=sub.add_parser("conflicts"); s.add_argument("--namespace",default="default"); s.add_argument("--session")
    for name in ("bulk-preview","bulk-apply"):
        s=sub.add_parser(name); s.add_argument("ids",nargs="+"); s.add_argument("--action",choices=["quarantine","rollback"],required=True); s.add_argument("--namespace",default="default")
        if name=="bulk-apply": s.add_argument("--reason",required=True); s.add_argument("--expected-head",required=True)
    for name in ("test-plan","test-run"):
        s=sub.add_parser(name); s.add_argument("file")
    for name in ("test-presets","test-history"): sub.add_parser(name)
    s=sub.add_parser("test-result"); s.add_argument("run_id")
    s=sub.add_parser("read-set"); s.add_argument("--namespace",default="default"); s.add_argument("--session",required=True)
    s=sub.add_parser("context-validate"); s.add_argument("seq",type=int); s.add_argument("hash"); s.add_argument("--namespace",default="default"); s.add_argument("--session")
    s=sub.add_parser("containment"); s.add_argument("--namespace",default="default")
    s=sub.add_parser("bulk-resume"); s.add_argument("batch"); s.add_argument("--namespace",default="default")
    s=sub.add_parser("citations-verify"); s.add_argument("file"); s.add_argument("--namespace",default="default"); s.add_argument("--session")
    sub.add_parser("audit-recovery-plan")
    s=sub.add_parser("audit-reconcile"); s.add_argument("--expected-head",required=True); s.add_argument("--expected-log-sha256",required=True)
    s=sub.add_parser('source-diff'); s.add_argument('source_id'); s.add_argument('before'); s.add_argument('after'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('inspect-text'); s.add_argument('file')
    s=sub.add_parser('seal-keygen'); s.add_argument('file')
    s=sub.add_parser('audit-seal'); s.add_argument('--key-file',required=True); s.add_argument('--output',required=True); s.add_argument('--as-of',type=int)
    s=sub.add_parser('audit-seal-verify'); s.add_argument('file'); s.add_argument('--key-file',required=True); s.add_argument('--exact',action='store_true')
    s=sub.add_parser('changes'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--limit',type=int,default=100); s.add_argument('--after-seq',type=int); s.add_argument('--after-hash'); s.add_argument('--include-content',action='store_true')
    s=sub.add_parser('fork'); s.add_argument('directory'); s.add_argument('--label',default='experiment'); s.add_argument('--as-of',type=int)
    s=sub.add_parser('test-rejudge'); s.add_argument('run_id'); s.add_argument('file')
    s=sub.add_parser('test-compare'); s.add_argument('before'); s.add_argument('after')
    s=sub.add_parser('test-audit'); s.add_argument('--limit',type=int,default=20)
    s=sub.add_parser('namespace-hold'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('namespace-hold-set'); s.add_argument('--blocked',nargs='*',choices=['read','write','sink'],required=True); s.add_argument('--reason',required=True); s.add_argument('--expected-revision',type=int,required=True); s.add_argument('--namespace',default='default')
    s=sub.add_parser('rules'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('rules-set'); s.add_argument('file'); s.add_argument('--expected-revision',type=int,required=True); s.add_argument('--namespace',default='default'); s.add_argument('--expected-head')
    s=sub.add_parser('rules-preview'); s.add_argument('file'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
    s=sub.add_parser('rules-inspect'); s.add_argument('text'); s.add_argument('--key',default=''); s.add_argument('--channel',choices=['external','tool','derived','user','system'],default='external'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('memory-scan'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--include-inactive',action='store_true'); s.add_argument('--ids',nargs='+')
    s.add_argument('--max-findings',type=int,default=1000); s.add_argument('--max-ancestors',type=int,default=10000)
    s=sub.add_parser('scan-contain'); s.add_argument('ids',nargs='+'); s.add_argument('--expected-head',required=True); s.add_argument('--reason',required=True); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--action',choices=['quarantine','rollback'],default='quarantine')
    for name in ('lifetime-plan','lifetime-apply'):
        s=sub.add_parser(name); s.add_argument('ids',nargs='+'); s.add_argument('--expires-at',type=float,required=True); s.add_argument('--namespace',default='default')
        if name=='lifetime-apply': s.add_argument('--reason',required=True); s.add_argument('--expected-head',required=True)
    s=sub.add_parser('lifetime-resume'); s.add_argument('batch'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('lifetimes'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('capsule-export'); s.add_argument('ids',nargs='+'); s.add_argument('--output',required=True); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--key-file')
    s=sub.add_parser('capsule-verify'); s.add_argument('file'); s.add_argument('--key-file')
    s=sub.add_parser('capsule-check'); s.add_argument('file')
    s=sub.add_parser('fact-state'); s.add_argument('key'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--scope',choices=['namespace','session'],default='namespace')
    s=sub.add_parser('incident-open'); s.add_argument('ids',nargs='+'); s.add_argument('--title',required=True); s.add_argument('--note',required=True); s.add_argument('--case-id'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
    s=sub.add_parser('incidents'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--status',choices=['OPEN','RESOLVED','DISMISSED'])
    for name in ('incident','incident-update','incident-evidence','incident-contain'):
        s=sub.add_parser(name); s.add_argument('case_id'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
        if name in {'incident-update','incident-contain'}: s.add_argument('--expected-revision',type=int,required=True)
        if name=='incident-update': s.add_argument('--note',required=True); s.add_argument('--status',choices=['OPEN','RESOLVED','DISMISSED']); s.add_argument('--add-ids',nargs='+')
        if name=='incident-contain': s.add_argument('--expected-head',required=True); s.add_argument('--reason',required=True); s.add_argument('--action',choices=['quarantine','rollback'],default='quarantine')
    s=sub.add_parser('recovery-inventory'); s.add_argument('--namespace',default='default'); s.add_argument('--include-complete',action='store_true'); s.add_argument('--limit',type=int,default=100); s.add_argument('--offset',type=int,default=0)
    s=sub.add_parser('operation-resume'); s.add_argument('operation'); s.add_argument('--expected-head',required=True); s.add_argument('--namespace',default='default')
    s=sub.add_parser('exposure-trace'); s.add_argument('ids',nargs='+'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--include-attempts',action='store_true'); s.add_argument('--limit',type=int,default=100); s.add_argument('--after-seq',type=int,default=0); s.add_argument('--after-hash')
    s=sub.add_parser('incident-check'); s.add_argument('file')
    s=sub.add_parser('destination-inspect'); s.add_argument('file')
    s=sub.add_parser('destination-scan'); s.add_argument('--namespace',default='default'); s.add_argument('--session'); s.add_argument('--ids',nargs='+'); s.add_argument('--max-urls',type=int,default=2048)
    for name in ('corpus-plan','corpus-import'):
        s=sub.add_parser(name); s.add_argument('files',nargs='+'); s.add_argument('--corpus-id',required=True); s.add_argument('--namespace',default='default'); s.add_argument('--chunk-size',type=int,default=1800)
        if name=='corpus-import': s.add_argument('--expected-head')
        if name=='corpus-import': s.add_argument('--expected-manifest')
    s=sub.add_parser('corpora'); s.add_argument('--namespace',default='default')
    s=sub.add_parser('corpus-status'); s.add_argument('corpus_id'); s.add_argument('--namespace',default='default')
    for name in ('packet-plan','packet-import','packet-check'):
        s=sub.add_parser(name); s.add_argument('file'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
        if name!='packet-plan': s.add_argument('--exchange-id',required=True)
        if name!='packet-check': s.add_argument('--scope',choices=['namespace','session'],default='session')
        if name=='packet-import': s.add_argument('--expected-manifest'); s.add_argument('--expected-head')
    for name in ('packet-intakes','packet-status'):
        s=sub.add_parser(name); s.add_argument('--namespace',default='default'); s.add_argument('--session')
        if name=='packet-status': s.add_argument('exchange_id')
    s=sub.add_parser('encoding-inspect'); s.add_argument('file'); s.add_argument('--max-spans',type=int,default=256); s.add_argument('--max-decoded',type=int,default=65536)
    for name in ('controls','controls-history'):
        s=sub.add_parser(name); s.add_argument('--namespace',default='default')
    s=sub.add_parser('controls-export'); s.add_argument('output'); s.add_argument('--namespace',default='default')
    for name in ('controls-plan','controls-deploy'):
        s=sub.add_parser(name); s.add_argument('file'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
        if name=='controls-deploy': s.add_argument('--deployment-id',required=True); s.add_argument('--expected-head',required=True); s.add_argument('--expected-manifest',required=True); s.add_argument('--reason',required=True)
        if name=='controls-deploy': s.add_argument('--test-seq',type=int); s.add_argument('--test-hash')
    for name in ('controls-resume','controls-abandon'):
        s=sub.add_parser(name); s.add_argument('deployment_id'); s.add_argument('--expected-head',required=True); s.add_argument('--namespace',default='default')
        if name=='controls-abandon': s.add_argument('--reason',required=True)
    s=sub.add_parser('source-audit'); s.add_argument('--namespace',default='default'); s.add_argument('--source-id')
    s.add_argument('--session')
    for name in ('source-materialize','source-extract'):
        s=sub.add_parser(name); s.add_argument('source_id'); s.add_argument('--namespace',default='default'); s.add_argument('--version'); s.add_argument('--allow-partial',action='store_true')
        s.add_argument('--session')
        if name=='source-extract': s.add_argument('--output',required=True)
    for name in ('rule-test-preview','rule-test-run'):
        s=sub.add_parser(name); s.add_argument('file'); s.add_argument('--namespace',default='default'); s.add_argument('--session')
    args=parser.parse_args(); gpu=GPU(args.manifest,Path(args.db).parent)
    try:
        if args.cmd=="serve": serve(args.db,gpu,args.port); return 0
        if args.cmd=="gpu-check": result=gpu.review({"operation":"context_review","question":"What color is the test notebook?","memory_data":[{"text":"The notebook is teal.","trust":"USER_CONFIRMED"}]})
        elif args.cmd=="demo": result=demo(Path(args.db).parent/"runs",gpu)
        elif args.cmd=="evaluate": result=evaluate(Path(args.db).parent/"evaluations",gpu)
        elif args.cmd=="job-history": result=list(JobJournal(args.db).load().values())
        elif args.cmd=="job-verify": result=JobJournal(args.db).verify()
        elif args.cmd=='inspect-text': result=inspect_text(read_document(args.file))
        elif args.cmd=='seal-keygen': result=generate_key(args.file)
        elif args.cmd=='capsule-verify': result=capsule_verify_file(args.file,args.key_file)
        elif args.cmd=='inbox-plan': result=inbox_plan(inbox_read(args.file))
        elif args.cmd=='destination-inspect': result=destination_inspect(read_document(args.file))
        elif args.cmd=='encoding-inspect': result=encoding_inspect(read_document(args.file),args.max_spans,args.max_decoded)
        elif args.cmd in {"test-plan","test-run"}:
            config_path=Path(args.file)
            if config_path.stat().st_size>65536: raise ValueError("Test setup exceeds 64 KB")
            config=json.loads(config_path.read_text(encoding="utf-8-sig"))
            result=scenario_plan(config) if args.cmd=="test-plan" else run_scenarios(Path(args.db).parent/"scenarios",gpu,config)
        elif args.cmd=="test-presets": result=test_presets()
        elif args.cmd=="test-history": result=test_history(Path(args.db).parent/"scenarios")
        elif args.cmd=="test-result": result=load_test(Path(args.db).parent/"scenarios",args.run_id)
        elif args.cmd=='test-rejudge':
            expectation_path=Path(args.file)
            if expectation_path.stat().st_size>65536: raise ValueError('Expectations file exceeds 64 KB')
            result=rejudge_test(Path(args.db).parent/'scenarios',args.run_id,json.loads(expectation_path.read_text(encoding='utf-8-sig')))
        elif args.cmd=='test-compare': result=compare_tests(Path(args.db).parent/'scenarios',args.before,args.after)
        elif args.cmd=='test-audit': result=audit_tests(Path(args.db).parent/'scenarios',args.limit)
        elif args.cmd=="checkpoint-verify": result=checkpoint_verify(args.directory)
        elif args.cmd=="checkpoint-restore": result=checkpoint_restore(args.directory,args.destination)
        elif args.cmd=="document-plan": result=document_plan(read_document(args.file),args.title,args.source_id,args.namespace,args.chunk_size)
        else:
            lab=Lab(args.db,gpu)
            try:
                kwargs={k:v for k,v in vars(args).items() if k not in ("cmd","db","manifest")}
                operations={"sources":sources,"source-revoke":revoke,"search":search,"sessions":list_sessions,"session-open":open_session,"session-close":close_session,"session-forget":forget_session,"checkpoint":checkpoint_create,"policy":namespace_policy,"conflicts":conflicts,"bulk-preview":bulk_plan,"bulk-apply":bulk_apply,"read-set":readset,"containment":bulk_status,"bulk-resume":bulk_resume,"audit-recovery-plan":audit_plan,"audit-reconcile":audit_reconcile,"fork":fork}
                operations.update({'namespace-hold':namespace_hold,'namespace-hold-set':configure_hold,'rules':namespace_rules,'rules-inspect':inspect_rules})
                operations.update({'memory-scan':memory_scan,'scan-contain':scan_contain})
                operations.update({'lifetime-plan':lifetime_plan,'lifetime-apply':lifetime_apply,'lifetime-resume':lifetime_resume,'lifetimes':lifetime_history})
                operations['capsule-export']=capsule_write
                operations['fact-state']=fact_state
                operations.update({'inbox-history':inbox_history,'inbox-status':inbox_status})
                operations.update({'incident-open':incident_open,'incident':incident_get,'incidents':incident_history,'incident-update':incident_update,'incident-evidence':incident_evidence,'incident-contain':incident_contain,'recovery-inventory':recovery_inventory,'operation-resume':operation_resume})
                operations['exposure-trace']=exposure_trace
                operations.update({'source-revoke-plan':source_revoke_plan,'session-forget-plan':session_forget_plan})
                operations['destination-scan']=destination_scan
                operations.update({'corpora':corpus_history,'corpus-status':corpus_status})
                operations.update({'packet-intakes':packet_history,'packet-status':packet_status})
                operations.update({'controls':controls_get,'controls-history':controls_history,'controls-export':controls_write,'controls-resume':controls_resume,'controls-abandon':controls_abandon})
                operations.update({'source-audit':source_audit,'source-materialize':source_materialize,'source-extract':source_extract})
                if args.cmd in {"ingest","source-update-plan"}:
                    kwargs["text"]=read_document(kwargs.pop("file"))
                    if kwargs.get('expected_version')=='new': kwargs['expected_version']=None
                    result=(ingest if args.cmd=='ingest' else update_plan)(lab,**kwargs)
                elif args.cmd=='inbox-import': result=inbox_apply(lab,inbox_read(kwargs.pop('file')),**kwargs)
                elif args.cmd in {'packet-plan','packet-import','packet-check'}:
                    result={'packet-plan':packet_plan,'packet-import':packet_apply,'packet-check':packet_check}[args.cmd](lab,packet_read(kwargs.pop('file')),**kwargs)
                elif args.cmd in {'controls-plan','controls-deploy'}:
                    if args.cmd=='controls-deploy':
                        seq=kwargs.pop('test_seq'); token=kwargs.pop('test_hash')
                        if (seq is None)!=(token is None): raise ValueError('Supply both --test-seq and --test-hash')
                        if seq is not None: kwargs['test_receipt']={'seq':seq,'hash':token}
                    result=(controls_plan if args.cmd=='controls-plan' else controls_deploy)(lab,read_json(kwargs.pop('file'),65536),**kwargs)
                elif args.cmd in {'rule-test-preview','rule-test-run'}: result=rule_test(lab,read_json(kwargs.pop('file'),65536),persist=args.cmd=='rule-test-run',**kwargs)
                elif args.cmd in {'corpus-plan','corpus-import'}: result=(corpus_plan if args.cmd=='corpus-plan' else corpus_apply)(lab,corpus_read(kwargs.pop('files')),**kwargs)
                elif args.cmd=='quarantine': result=lab.quarantine(**kwargs)
                elif args.cmd=='source-diff': result=version_diff(lab,**kwargs)
                elif args.cmd in {'rules-set','rules-preview'}:
                    rule_path=Path(kwargs.pop('file'))
                    if rule_path.stat().st_size>65536: raise ValueError('Rule file exceeds 64 KB')
                    result=(configure_rules if args.cmd=='rules-set' else preview_rules)(lab,json.loads(rule_path.read_text(encoding='utf-8-sig')),**kwargs)
                elif args.cmd in {'capsule-check','incident-check'}:
                    with Path(args.file).open('rb') as stream: raw=stream.read(8*1024*1024+1)
                    if len(raw)>8*1024*1024: raise ValueError('Capsule exceeds 8 MB')
                    result=(capsule_check if args.cmd=='capsule-check' else incident_check)(lab,json.loads(raw.decode('utf-8-sig')))
                elif args.cmd=='audit-seal': result=write_seal(lab,**kwargs)
                elif args.cmd=='audit-seal-verify': result=verify_seal_file(lab,**kwargs)
                elif args.cmd=='changes':
                    seq=kwargs.pop('after_seq'); event_hash=kwargs.pop('after_hash')
                    if (seq is None)!=(event_hash is None): raise ValueError('Supply both --after-seq and --after-hash')
                    cursor=None if seq is None else {'seq':seq,'hash':event_hash,'namespace':kwargs['namespace'],'session':kwargs['session']}
                    result=changes(lab,cursor=cursor,**kwargs)
                elif args.cmd=="context-validate":
                    result=validate_receipt(lab,{"seq":kwargs.pop("seq"),"hash":kwargs.pop("hash")},**kwargs)
                elif args.cmd=="citations-verify":
                    citation_path=Path(kwargs.pop("file"))
                    if citation_path.stat().st_size>65536: raise ValueError("Citation file exceeds 64 KB")
                    supplied=json.loads(citation_path.read_text(encoding="utf-8-sig"))
                    if not isinstance(supplied,dict) or set(supplied)!={"receipt","citations"}: raise ValueError("Citation file requires receipt and citations")
                    result=verify_citations(lab,**supplied,**kwargs)
                elif args.cmd=="policy-set":
                    config_path=Path(kwargs.pop("file"))
                    if config_path.stat().st_size>65536: raise ValueError("Policy file exceeds 64 KB")
                    result=configure_policy(lab,json.loads(config_path.read_text(encoding="utf-8-sig")),**kwargs)
                elif args.cmd in operations: result=operations[args.cmd](lab,**kwargs)
                else:
                    fn={"verify":lab.verify,"metrics":lab.metrics,"list":lab.records,"export":lab.export,"replay":lab.replay,"sweep":lab.sweep,"write":lab.write,"query":lab.retrieve,"sink":lab.sink,"lineage":lab.lineage,"history":lab.history,"rollback":lab.rollback,"promote":lab.promote}[args.cmd]
                    result=fn(**kwargs)
            finally: lab.close()
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return 2 if isinstance(result,dict) and (result.get("ok") is False or result.get("valid") is False or result.get("complete") is False or result.get("passed") is False or result.get("risk")=="UNAVAILABLE") else 0
    except Exception as e:
        print(str(e),file=sys.stderr); return 1
    finally: gpu.close()
if __name__=="__main__": raise SystemExit(main())
