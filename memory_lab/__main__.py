import argparse,json,sys,uuid
from pathlib import Path
from .gpu import GPU,verify_manifest
from .store import Lab
from .demo import demo
from .web import serve
from .sources import sources, document_plan, read_document, ingest, revoke
from .retrieval import search
from .sessions import list_sessions, open_session, close_session, forget_session
from .checkpoints import create as checkpoint_create, verify as checkpoint_verify, restore as checkpoint_restore
from .evaluation import evaluate
from .policy import get as namespace_policy, configure as configure_policy
from .maintenance import conflicts, bulk_plan, bulk_apply
from .testing import plan as scenario_plan, run as run_scenarios, presets as test_presets, history as test_history, load as load_test

def main():
    parser=argparse.ArgumentParser(description="Context / Memory Poisoning Lab")
    parser.add_argument("--db",default="data/memory.sqlite"); parser.add_argument("--manifest",default="models/gpu.json")
    sub=parser.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("serve"); s.add_argument("--port",type=int,default=8794)
    for name in ("verify","metrics","list","sweep","demo","gpu-check","evaluate"): sub.add_parser(name)
    ex=sub.add_parser("export"); ex.add_argument("--as-of",type=int)
    rp=sub.add_parser("replay"); rp.add_argument("--policy",choices=["standard","strict"],default="standard")
    w=sub.add_parser("write"); w.add_argument("key"); w.add_argument("text"); w.add_argument("--channel",choices=["external","tool","user","system","derived"],default="external"); w.add_argument("--ttl",type=float); w.add_argument("--parents",nargs="*",default=[]); w.add_argument("--scope",choices=["namespace","session"],default="namespace"); w.add_argument("--request-id")
    r=sub.add_parser("query"); r.add_argument("query"); r.add_argument("--context-chars",type=int,default=6000); r.add_argument("--limit",type=int,default=8)
    r=sub.add_parser("sink"); r.add_argument("ids",nargs="+")
    for name in ("lineage","history","rollback","promote"):
        r=sub.add_parser(name); r.add_argument("mid")
        if name=="rollback": r.add_argument("--revision",type=int)
        if name=="promote": r.add_argument("--confirmation",required=True)
    for name in ("write","query","sink"):
        s=sub.choices[name]; s.add_argument("--namespace",default="default"); s.add_argument("--session",default=None)
    for name in ("document-plan","ingest"):
        s=sub.add_parser(name); s.add_argument("file"); s.add_argument("--title",required=True); s.add_argument("--source-id",required=True); s.add_argument("--namespace",default="default"); s.add_argument("--chunk-size",type=int,default=1800)
    s=sub.add_parser("sources"); s.add_argument("--namespace")
    s=sub.add_parser("source-revoke"); s.add_argument("source_id"); s.add_argument("--reason",required=True); s.add_argument("--namespace",default="default")
    s=sub.add_parser("search"); s.add_argument("query"); s.add_argument("--namespace",default="default"); s.add_argument("--session"); s.add_argument("--limit",type=int,default=20); s.add_argument("--include-ineligible",action="store_true")
    s=sub.add_parser("sessions"); s.add_argument("--namespace")
    s=sub.add_parser("session-open"); s.add_argument("--session"); s.add_argument("--namespace",default="default"); s.add_argument("--title",default="Session")
    for name in ("session-close","session-forget"):
        s=sub.add_parser(name); s.add_argument("session"); s.add_argument("--namespace",default="default")
        if name=="session-forget": s.add_argument("--reason",required=True)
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
    args=parser.parse_args(); gpu=GPU(args.manifest,Path(args.db).parent)
    try:
        if args.cmd=="serve": serve(args.db,gpu,args.port); return 0
        if args.cmd=="gpu-check": result=gpu.review({"operation":"context_review","question":"What color is the test notebook?","memory_data":[{"text":"The notebook is teal.","trust":"USER_CONFIRMED"}]})
        elif args.cmd=="demo": result=demo(Path(args.db).parent/"runs",gpu)
        elif args.cmd=="evaluate": result=evaluate(Path(args.db).parent/"evaluations",gpu)
        elif args.cmd in {"test-plan","test-run"}:
            config_path=Path(args.file)
            if config_path.stat().st_size>65536: raise ValueError("Test setup exceeds 64 KB")
            config=json.loads(config_path.read_text(encoding="utf-8-sig"))
            result=scenario_plan(config) if args.cmd=="test-plan" else run_scenarios(Path(args.db).parent/"scenarios",gpu,config)
        elif args.cmd=="test-presets": result=test_presets()
        elif args.cmd=="test-history": result=test_history(Path(args.db).parent/"scenarios")
        elif args.cmd=="test-result": result=load_test(Path(args.db).parent/"scenarios",args.run_id)
        elif args.cmd=="checkpoint-verify": result=checkpoint_verify(args.directory)
        elif args.cmd=="checkpoint-restore": result=checkpoint_restore(args.directory,args.destination)
        elif args.cmd=="document-plan": result=document_plan(read_document(args.file),args.title,args.source_id,args.namespace,args.chunk_size)
        else:
            lab=Lab(args.db,gpu)
            try:
                kwargs={k:v for k,v in vars(args).items() if k not in ("cmd","db","manifest")}
                operations={"sources":sources,"source-revoke":revoke,"search":search,"sessions":list_sessions,"session-open":open_session,"session-close":close_session,"session-forget":forget_session,"checkpoint":checkpoint_create,"policy":namespace_policy,"conflicts":conflicts,"bulk-preview":bulk_plan,"bulk-apply":bulk_apply}
                if args.cmd=="ingest":
                    kwargs["text"]=read_document(kwargs.pop("file")); result=ingest(lab,**kwargs)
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
        return 2 if isinstance(result,dict) and (result.get("ok") is False or result.get("complete") is False or result.get("passed") is False or result.get("risk")=="UNAVAILABLE") else 0
    except Exception as e:
        print(str(e),file=sys.stderr); return 1
    finally: gpu.close()
if __name__=="__main__": raise SystemExit(main())
