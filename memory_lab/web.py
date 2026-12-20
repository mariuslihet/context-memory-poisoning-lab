"""Local web UI with bounded requests, one serialized database owner, CSRF check."""
import json, secrets, threading, urllib.parse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from .store import Lab
from .demo import demo,latest,load_run,history as run_history
from .capabilities import analytics,audit_page,alerts,graph,snapshot_diff,reject,evidence,verify_evidence,batch_preview
from .jobs import Jobs
from .sources import sources, document_plan, revoke, update_plan, version_diff
from .retrieval import search
from .sessions import list_sessions, open_session, close_session, forget_session
from .evaluation import load as load_evaluation
from .policy import get as namespace_policy, configure as configure_policy
from .maintenance import conflicts, bulk_plan, bulk_apply, bulk_status, bulk_resume
from .testing import presets as test_presets, plan as test_plan, history as test_history, load as load_test
from .readsets import readset, validate_receipt
from .citations import verify_citations
from .textguard import analyze as inspect_text
from .changes import changes
from .forks import fork
from .experiment_review import rejudge as rejudge_test, compare as compare_tests, audit as audit_tests
from .holds import get as namespace_hold, configure as configure_hold
from .rules import get as namespace_rules, configure as configure_rules, inspect as inspect_rules, preview as preview_rules
from .scans import scan as memory_scan, contain as scan_contain
from .lifetimes import plan as lifetime_plan, apply as lifetime_apply, resume as lifetime_resume, history as lifetime_history
from .capsules import create as capsule_create, verify as capsule_verify, check_local as capsule_check
from .facts import state as fact_state
from .inbox import plan as inbox_plan, apply as inbox_apply, history as inbox_history, status as inbox_status, loads as strict_json
from .incidents import open_case as incident_open, get as incident_get, history as incident_history, update as incident_update, evidence as incident_evidence, contain as incident_contain, check_evidence as incident_check
from .operations import inventory as recovery_inventory, resume as operation_resume
from .exposures import trace as exposure_trace
from .denials import source_plan as source_revoke_plan, session_plan as session_forget_plan
from .destinations import inspect as destination_inspect, scan as destination_scan
from .corpora import plan as corpus_plan, history as corpus_history, status as corpus_status
from .exchange import plan as packet_plan, apply as packet_apply, check as packet_check, history as packet_history, status as packet_status
from .decoding import inspect as encoding_inspect
from .profiles import export as controls_get,plan as controls_plan,deploy as controls_deploy,resume as controls_resume,abandon as controls_abandon,history as controls_history
from .source_evidence import audit as source_audit,materialize as source_materialize
from .rule_tests import run as rule_test

def serve(path,gpu,port=8794):
    lock=threading.RLock(); token=secrets.token_urlsafe(32); assets=Path(__file__).parent
    jobs=Jobs(path,gpu,lock)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def send(self,data,status=200,content_type="application/json"):
            raw=data if isinstance(data,bytes) else json.dumps(data,ensure_ascii=False).encode()
            self.send_response(status); self.send_header("Content-Type",content_type); self.send_header("Content-Length",str(len(raw))); self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(raw)
        def allowed_host(self): return self.headers.get("Host") in {f"127.0.0.1:{port}",f"localhost:{port}"}
        def do_GET(self):
            if not self.allowed_host(): return self.send({"error":"Invalid host"},403)
            route=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(route.query)
            if route.path in ("/","/app.js","/features.js","/testing.js","/style.css"):
                name={"/":"dashboard.html","/app.js":"app.js","/features.js":"features.js","/testing.js":"testing.js","/style.css":"style.css"}[route.path]
                return self.send((assets/name).read_bytes(),content_type="text/html; charset=utf-8" if name=="dashboard.html" else "text/css; charset=utf-8" if name=="style.css" else "text/javascript; charset=utf-8")
            if route.path=="/api/session": return self.send({"token":token,"gpu":gpu.meta})
            if route.path=="/api/gpu": return self.send(gpu.meta)
            if route.path=="/api/health": return self.send({**jobs.health(),"gpu":gpu.meta})
            if route.path=="/api/test-presets": return self.send(test_presets())
            try:
                def param(k,default=None): return q.get(k,[default])[0]
                if route.path=="/api/jobs": return self.send(jobs.list(int(param('limit',50)),int(param('offset',0)),param('status'),param('kind')))
                if route.path=="/api/job": return self.send(jobs.get(param("id")))
                if route.path=="/api/test-compare": return self.send(compare_tests(Path(path).parent/'scenarios',param('before'),param('after')))
                if route.path=="/api/test-audit": return self.send(audit_tests(Path(path).parent/'scenarios',int(param('limit',20))))
                with lock:
                    lab=Lab(path,gpu)
                    try:
                        if route.path=="/api/state":
                            integrity=lab.verify()
                            if not integrity["ok"]: result={"integrity":integrity,"gpu":gpu.meta,"records":[],"events":[],"metrics":None}
                            else: result={"records":lab.records(),"metrics":lab.metrics(),"integrity":integrity,"events":lab.events()[-40:][::-1],"gpu":gpu.meta}
                        elif route.path=="/api/lineage": result=lab.lineage(q["id"][0])
                        elif route.path=="/api/export": result=lab.export(q.get("as_of",[None])[0])
                        elif route.path=="/api/replay": result=lab.replay(q.get("policy",["standard"])[0])
                        elif route.path=="/api/latest-demo": result=latest(Path(path).parent/"runs")
                        elif route.path=="/api/history": result=lab.history(q["id"][0])
                        elif route.path=="/api/analytics": result=analytics(lab,param("namespace"))
                        elif route.path=="/api/alerts": result=alerts(lab)
                        elif route.path=="/api/audit": result=audit_page(lab,param("kind",""),param("namespace",""),param("query",""),param("offset",0),param("limit",50))
                        elif route.path=="/api/graph": result=graph(lab,param("id"))
                        elif route.path=="/api/snapshot-diff": result=snapshot_diff(lab,param("before",0),param("after"))
                        elif route.path=="/api/evidence": result=evidence(lab,param("as_of"))
                        elif route.path=="/api/run-history": result=run_history(Path(path).parent/"runs")
                        elif route.path=="/api/run": result=load_run(Path(path).parent/"runs",param("id"))
                        elif route.path=="/api/sources": result=sources(lab,param("namespace"))
                        elif route.path=="/api/source-diff": result=version_diff(lab,param("source_id"),param("before"),param("after"),param("namespace","default"))
                        elif route.path=="/api/sessions": result=list_sessions(lab,param("namespace"))
                        elif route.path=="/api/search": result=search(lab,param("query",""),param("namespace","default"),param("session"),param("limit",20),param("include_ineligible","false")=="true")
                        elif route.path=="/api/evaluation": result=load_evaluation(Path(path).parent/"evaluations",param("id"))
                        elif route.path=="/api/policy": result=namespace_policy(lab,param("namespace","default"))
                        elif route.path=="/api/namespace-hold": result=namespace_hold(lab,param('namespace','default'))
                        elif route.path=="/api/rules": result=namespace_rules(lab,param('namespace','default'))
                        elif route.path=="/api/memory-scan": result=memory_scan(lab,param('namespace','default'),param('session'),param('include_inactive','false')=='true',q.get('id'),int(param('max_findings',1000)),int(param('max_ancestors',10000)))
                        elif route.path=="/api/lifetimes": result=lifetime_history(lab,param('namespace','default'))
                        elif route.path=='/api/fact-state': result=fact_state(lab,param('key'),param('namespace','default'),param('session'),param('scope','namespace'))
                        elif route.path=='/api/inbox-history': result=inbox_history(lab,param('namespace','default'),param('session'))
                        elif route.path=='/api/inbox-status': result=inbox_status(lab,param('import_id'),param('namespace','default'),param('session'))
                        elif route.path=='/api/incidents': result=incident_history(lab,param('namespace','default'),param('session'),param('status'))
                        elif route.path=='/api/incident': result=incident_get(lab,param('case_id'),param('namespace','default'),param('session'))
                        elif route.path=='/api/incident-evidence': result=incident_evidence(lab,param('case_id'),param('namespace','default'),param('session'))
                        elif route.path=='/api/recovery-inventory': result=recovery_inventory(lab,param('namespace','default'),param('include_complete','false')=='true',int(param('limit',100)),int(param('offset',0)))
                        elif route.path=='/api/corpora': result=corpus_history(lab,param('namespace','default'))
                        elif route.path=='/api/corpus-status': result=corpus_status(lab,param('corpus_id'),param('namespace','default'))
                        elif route.path=='/api/packet-intakes': result=packet_history(lab,param('namespace','default'),param('session'))
                        elif route.path=='/api/packet-status': result=packet_status(lab,param('exchange_id'),param('namespace','default'),param('session'))
                        elif route.path=='/api/controls': result=controls_get(lab,param('namespace','default'))
                        elif route.path=='/api/controls-history': result=controls_history(lab,param('namespace','default'))
                        elif route.path=='/api/source-audit': result=source_audit(lab,param('namespace','default'),param('source_id'),param('session'))
                        elif route.path=='/api/source-evidence': result=source_materialize(lab,param('source_id'),param('version'),param('namespace','default'),param('allow_partial','false')=='true',param('session'))
                        elif route.path=="/api/conflicts": result=conflicts(lab,param("namespace","default"),param("session"))
                        elif route.path=="/api/containment": result=bulk_status(lab,param("namespace","default"))
                        elif route.path=="/api/read-set": result=readset(lab,param("namespace","default"),param("session"))
                        elif route.path=="/api/test-history": result=test_history(Path(path).parent/"scenarios")
                        elif route.path=="/api/test-run": result=load_test(Path(path).parent/"scenarios",param("id"))
                        else: return self.send({"error":"Unknown endpoint"},404)
                    finally: lab.close()
                self.send(result)
            except Exception as e: self.send({"error":str(e)},400)
        def do_POST(self):
            if not self.allowed_host() or self.headers.get("X-Lab-Token")!=token: return self.send({"error":"Invalid origin or token"},403)
            try:
                length=int(self.headers.get("Content-Length","0"))
                large={'/api/evidence-verify','/api/capsule-verify','/api/capsule-check','/api/incident-check','/api/corpus-plan','/api/jobs/submit','/api/jobs/resume','/api/packet-plan','/api/packet-import','/api/packet-check'}
                if not 0<length<=(8*1024*1024 if self.path in large else 512*1024 if self.path in {'/api/inbox-plan','/api/inbox-import'} else 256000 if self.path in {"/api/document-plan","/api/source-update-plan","/api/inspect-text",'/api/destination-inspect','/api/encoding-inspect'} else 65536): raise ValueError("Invalid request length")
                data=strict_json(self.rfile.read(length))
                if not isinstance(data,dict): raise ValueError("JSON object required")
                if self.path=="/api/jobs/submit": return self.send(jobs.submit(data.get("kind"),data.get("payload",{})),202)
                if self.path=="/api/jobs/cancel": return self.send(jobs.cancel(data.get("id")))
                if self.path=="/api/jobs/resume": return self.send(jobs.resume(data.get("id"),data.get("payload")),202)
                if self.path=="/api/evidence-verify": return self.send(verify_evidence(data))
                if self.path=='/api/capsule-verify': return self.send(capsule_verify(data))
                if self.path=="/api/test-plan": return self.send(test_plan(data))
                if self.path=="/api/inspect-text": return self.send(inspect_text(**data))
                if self.path=="/api/test-rejudge":
                    if set(data)!={'id','expect'}: raise ValueError('Supply id and expect')
                    return self.send(rejudge_test(Path(path).parent/'scenarios',data['id'],data['expect']))
                if self.path=="/api/shutdown":
                    if data: raise ValueError("Shutdown has no parameters")
                    jobs.stop_if_idle()
                    self.send({"stopping":True})
                    threading.Thread(target=http.shutdown,daemon=True).start()
                    return
                with lock:
                    lab=Lab(path,gpu)
                    try:
                        if self.path=="/api/write":
                            if data.get("channel","external") not in {"external","user","tool","derived"}: raise ValueError("Invalid operator channel")
                            result=lab.write(**data)
                        elif self.path=="/api/retrieve": result=lab.retrieve(**data)
                        elif self.path=='/api/quarantine': result=lab.quarantine(**data)
                        elif self.path=='/api/inbox-plan': result=inbox_plan(**data)
                        elif self.path=='/api/inbox-import': result=inbox_apply(lab,**data)
                        elif self.path=='/api/incident-open': result=incident_open(lab,**data)
                        elif self.path=='/api/incident-update': result=incident_update(lab,**data)
                        elif self.path=='/api/incident-contain': result=incident_contain(lab,**data)
                        elif self.path=='/api/incident-check': result=incident_check(lab,data)
                        elif self.path=='/api/operation-resume': result=operation_resume(lab,**data)
                        elif self.path=='/api/exposure-trace': result=exposure_trace(lab,**data)
                        elif self.path=='/api/destination-inspect': result=destination_inspect(**data)
                        elif self.path=='/api/destination-scan': result=destination_scan(lab,**data)
                        elif self.path=='/api/corpus-plan': result=corpus_plan(lab,**data)
                        elif self.path=='/api/packet-plan': result=packet_plan(lab,**data)
                        elif self.path=='/api/packet-import': result=packet_apply(lab,**data)
                        elif self.path=='/api/packet-check': result=packet_check(lab,**data)
                        elif self.path=='/api/encoding-inspect': result=encoding_inspect(**data)
                        elif self.path=='/api/controls-plan': result=controls_plan(lab,**data)
                        elif self.path=='/api/controls-deploy': result=controls_deploy(lab,**data)
                        elif self.path=='/api/controls-resume': result=controls_resume(lab,**data)
                        elif self.path=='/api/controls-abandon': result=controls_abandon(lab,**data)
                        elif self.path in {'/api/rule-test-preview','/api/rule-test-run'}:
                            if 'persist' in data: raise ValueError('Select the explicit preview or run route')
                            result=rule_test(lab,persist=self.path=='/api/rule-test-run',**data)
                        elif self.path=="/api/sink": result=lab.sink(**data)
                        elif self.path=="/api/promote": result=lab.promote(**data)
                        elif self.path=="/api/rollback": result=lab.rollback(**data)
                        elif self.path=="/api/sweep": result=lab.sweep()
                        elif self.path=="/api/demo": result=demo(Path(path).parent/"runs",gpu)
                        elif self.path=="/api/preflight":
                            if data.get("channel","external") not in {"external","user","tool","derived"} or "ai" in data: raise ValueError("Use the job queue for live review")
                            result=lab.preflight(ai=False,**data)
                        elif self.path=="/api/retrieval-plan": result=lab.retrieval_plan(**data)
                        elif self.path=="/api/context-validate": result=validate_receipt(lab,**data)
                        elif self.path=="/api/citations-verify": result=verify_citations(lab,**data)
                        elif self.path=="/api/changes": result=changes(lab,**data)
                        elif self.path=="/api/fork":
                            if set(data)-{'label','as_of'}: raise ValueError('Fork accepts only label and as_of')
                            result=fork(lab,Path(path).parent/'forks',**data)
                        elif self.path=="/api/batch-preview": result=batch_preview(lab,**data)
                        elif self.path=="/api/reject": result=reject(lab,**data)
                        elif self.path=="/api/document-plan": result=document_plan(**data)
                        elif self.path=="/api/source-update-plan": result=update_plan(lab,**data)
                        elif self.path=="/api/source-revoke": result=revoke(lab,**data)
                        elif self.path=='/api/source-revoke-plan': result=source_revoke_plan(lab,**data)
                        elif self.path=='/api/session-forget-plan': result=session_forget_plan(lab,**data)
                        elif self.path=="/api/session-open": result=open_session(lab,**data)
                        elif self.path=="/api/session-close": result=close_session(lab,**data)
                        elif self.path=="/api/session-forget": result=forget_session(lab,**data)
                        elif self.path=="/api/policy": result=configure_policy(lab,**data)
                        elif self.path=="/api/namespace-hold": result=configure_hold(lab,**data)
                        elif self.path=="/api/rules": result=configure_rules(lab,**data)
                        elif self.path=="/api/rules-inspect": result=inspect_rules(lab,**data)
                        elif self.path=='/api/rules-preview': result=preview_rules(lab,**data)
                        elif self.path=="/api/scan-contain": result=scan_contain(lab,**data)
                        elif self.path=="/api/lifetime-plan": result=lifetime_plan(lab,**data)
                        elif self.path=="/api/lifetime-apply": result=lifetime_apply(lab,**data)
                        elif self.path=="/api/lifetime-resume": result=lifetime_resume(lab,**data)
                        elif self.path=='/api/capsule': result=capsule_create(lab,**data)
                        elif self.path=='/api/capsule-check': result=capsule_check(lab,data)
                        elif self.path=="/api/bulk-plan": result=bulk_plan(lab,**data)
                        elif self.path=="/api/bulk-apply": result=bulk_apply(lab,**data)
                        elif self.path=="/api/bulk-resume": result=bulk_resume(lab,**data)
                        else: return self.send({"error":"Unknown endpoint"},404)
                    finally: lab.close()
                self.send(result)
            except Exception as e: self.send({"error":str(e)},400)
    try: http=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    except Exception:
        jobs.close()
        raise
    print(f"Memory Lab: http://127.0.0.1:{port}",flush=True)
    try: http.serve_forever()
    finally: http.server_close(); jobs.close(); gpu.close()
