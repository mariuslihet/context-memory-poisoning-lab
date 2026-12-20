"""Small standard-library client for integrating the running local app."""
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from .textfiles import read_document


class JobError(RuntimeError):
    def __init__(self, job):
        super().__init__(job.get("error") or job.get("message") or "Local job did not complete")
        self.job = job


class JobTimeout(TimeoutError):
    def __init__(self, job_id):
        super().__init__("Job is still pending; inspect or cancel job " + job_id)
        self.job_id = job_id


class Client:
    """Use the app's single GPU worker without loading a second model process.

    Each client has a stable namespace/session. Writes default to external input;
    confirmed=True is an explicit operator assertion, never inferred from text.
    """
    def __init__(self, base_url="http://127.0.0.1:8794", namespace="default", session=None, timeout=15):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"} or parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("Client destination must be the local HTTP Memory Lab service")
        self.base_url = base_url.rstrip("/"); self.namespace = namespace; self.session = session or str(uuid.uuid4())
        self.timeout = timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.token = self._request("/api/session")["token"]

    def _request(self, route, payload=None):
        headers = {}
        data = None
        if payload is not None:
            headers = {"Content-Type": "application/json", "X-Lab-Token": self.token}
            data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        request = urllib.request.Request(self.base_url+route, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(8*1024*1024+1)
                if len(raw) > 8*1024*1024:
                    raise ValueError("Service response exceeds 8 MB")
                return json.loads(raw)
        except urllib.error.HTTPError as error:
            try:
                message = json.loads(error.read(65536)).get("error", str(error))
            except (ValueError, AttributeError):
                message = str(error)
            raise ValueError(message) from error

    def submit(self, kind, payload):
        return self._request("/api/jobs/submit", {"kind": kind, "payload": payload})

    def job(self, job_id):
        return self._request("/api/job?"+urllib.parse.urlencode({"id": job_id}))

    def cancel(self, job_id):
        return self._request("/api/jobs/cancel", {"id": job_id})

    def jobs(self, limit=50, offset=0, status=None, kind=None):
        """List durable receipts, including jobs interrupted by service restart."""
        params={'limit':limit,'offset':offset}
        if status is not None: params['status']=status
        if kind is not None: params['kind']=kind
        return self._request("/api/jobs?"+urllib.parse.urlencode(params))

    def resume(self, job_id, payload):
        """Resupply original batch/intake input; committed writes are reused."""
        return self._request("/api/jobs/resume", {"id": job_id, "payload": payload})

    def wait(self, job_id, timeout=240, poll=.25):
        if not 0 < timeout <= 3600 or not .05 <= poll <= 5:
            raise ValueError("Invalid wait timeout or polling interval")
        deadline = time.monotonic()+timeout
        while True:
            job = self.job(job_id)
            if job["status"] == "DONE":
                return job["result"]
            if job["status"] not in {"RUNNING", "QUEUED"}:
                raise JobError(job)
            if time.monotonic() >= deadline:
                raise JobTimeout(job_id)
            time.sleep(min(poll, max(0, deadline-time.monotonic())))

    def start(self, title="Integration session"):
        return self._request("/api/session-open", {"namespace": self.namespace, "session": self.session, "title": title})

    def close(self):
        return self._request("/api/session-close", {"namespace": self.namespace, "session": self.session})

    def forget_plan(self):
        return self._request('/api/session-forget-plan',{'namespace':self.namespace,'session':self.session})

    def forget(self, reason, expected_head=None):
        return self._request("/api/session-forget", {"namespace": self.namespace, "session": self.session, "reason": reason,'expected_head':expected_head})

    def quarantine(self,key,text,request_id=None,scope='namespace',kind='semantic',ttl=None):
        """Store real external evidence offline; this never approves retrieval."""
        return self._request('/api/quarantine',{'key':key,'text':text,'namespace':self.namespace,'session':self.session,'request_id':request_id,'scope':scope,'kind':kind,'ttl':ttl})

    def inbox_plan(self,records):
        return self._request('/api/inbox-plan',{'records':records})

    def packet_plan(self,bundle,scope='session'):
        return self._request('/api/packet-plan',{'bundle':bundle,'namespace':self.namespace,'session':self.session,'scope':scope})

    def packet_import(self,bundle,exchange_id,scope='session',expected_manifest=None,expected_head=None,timeout=600):
        payload={'bundle':bundle,'exchange_id':exchange_id,'namespace':self.namespace,'session':self.session,'scope':scope,'expected_manifest':expected_manifest,'expected_head':expected_head}
        return self.wait(self.submit('exchange',payload)['id'],timeout=timeout)

    def packet_file(self,file,exchange_id,**options):
        from .intake_files import read_json
        return self.packet_import(read_json(file),exchange_id,**options)

    def packet_check(self,bundle,exchange_id):
        return self._request('/api/packet-check',{'bundle':bundle,'exchange_id':exchange_id,'namespace':self.namespace,'session':self.session})

    def packet_status(self,exchange_id):
        return self._request('/api/packet-status?'+urllib.parse.urlencode({'exchange_id':exchange_id,'namespace':self.namespace,'session':self.session}))

    def packet_intakes(self):
        return self._request('/api/packet-intakes?'+urllib.parse.urlencode({'namespace':self.namespace,'session':self.session}))

    def encoding_inspect(self,text,max_spans=256,max_decoded=65536):
        return self._request('/api/encoding-inspect',{'text':text,'max_spans':max_spans,'max_decoded':max_decoded})

    def controls(self):
        return self._request('/api/controls?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def controls_plan(self,profile):
        return self._request('/api/controls-plan',{'profile':profile,'namespace':self.namespace,'session':self.session})

    def controls_deploy(self,profile,deployment_id,expected_head,expected_manifest,reason,test_receipt=None):
        payload={'profile':profile,'deployment_id':deployment_id,'expected_head':expected_head,'expected_manifest':expected_manifest,'reason':reason,'namespace':self.namespace,'session':self.session}
        if test_receipt is not None: payload['test_receipt']=test_receipt
        return self._request('/api/controls-deploy',payload)

    def rule_test(self,suite,persist=False):
        if type(persist) is not bool: raise ValueError('persist must be boolean')
        return self._request('/api/rule-test-run' if persist else '/api/rule-test-preview',{'suite':suite,'namespace':self.namespace,'session':self.session})

    def controls_resume(self,deployment_id,expected_head):
        return self._request('/api/controls-resume',{'deployment_id':deployment_id,'expected_head':expected_head,'namespace':self.namespace})

    def controls_abandon(self,deployment_id,expected_head,reason):
        return self._request('/api/controls-abandon',{'deployment_id':deployment_id,'expected_head':expected_head,'reason':reason,'namespace':self.namespace})

    def controls_history(self):
        return self._request('/api/controls-history?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def source_audit(self,source_id=None):
        params={'namespace':self.namespace,'session':self.session}
        if source_id is not None: params['source_id']=source_id
        return self._request('/api/source-audit?'+urllib.parse.urlencode(params))

    def source_evidence(self,source_id,version=None,allow_partial=False):
        params={'namespace':self.namespace,'session':self.session,'source_id':source_id,'allow_partial':str(allow_partial).lower()}
        if version is not None: params['version']=version
        return self._request('/api/source-evidence?'+urllib.parse.urlencode(params))

    def inbox_import(self,records,import_id,expected_manifest=None,scope='namespace'):
        payload={'records':records,'import_id':import_id,'namespace':self.namespace,'session':self.session}
        if expected_manifest is not None: payload['expected_manifest']=expected_manifest
        if scope!='namespace': payload['scope']=scope
        return self._request('/api/inbox-import',payload)

    def inbox_submit(self,records,import_id,expected_manifest=None,scope='namespace'):
        payload={'records':records,'import_id':import_id,'namespace':self.namespace,'session':self.session}
        if expected_manifest is not None: payload['expected_manifest']=expected_manifest
        if scope!='namespace': payload['scope']=scope
        return self.submit('inbox',payload)

    def inbox_file(self,file,import_id,expected_manifest=None,scope='namespace'):
        from .intake_files import read_inbox
        return self.inbox_import(read_inbox(file),import_id,expected_manifest,scope)

    def inbox_history(self):
        return self._request('/api/inbox-history?'+urllib.parse.urlencode({'namespace':self.namespace,'session':self.session}))

    def inbox_status(self,import_id):
        return self._request('/api/inbox-status?'+urllib.parse.urlencode({'namespace':self.namespace,'import_id':import_id,'session':self.session}))

    def incident_open(self,ids,title,note,case_id=None):
        return self._request('/api/incident-open',{'ids':ids,'title':title,'note':note,'case_id':case_id,'namespace':self.namespace,'session':self.session})

    def incidents(self,status=None):
        params={'namespace':self.namespace,'session':self.session}
        if status is not None: params['status']=status
        return self._request('/api/incidents?'+urllib.parse.urlencode(params))

    def incident(self,case_id):
        return self._request('/api/incident?'+urllib.parse.urlencode({'case_id':case_id,'namespace':self.namespace,'session':self.session}))

    def incident_update(self,case_id,expected_revision,note,status=None,add_ids=None):
        return self._request('/api/incident-update',{'case_id':case_id,'expected_revision':expected_revision,'note':note,'status':status,'add_ids':add_ids,'namespace':self.namespace,'session':self.session})

    def incident_evidence(self,case_id):
        return self._request('/api/incident-evidence?'+urllib.parse.urlencode({'case_id':case_id,'namespace':self.namespace,'session':self.session}))

    def incident_check(self,bundle):
        return self._request('/api/incident-check',bundle)

    def incident_contain(self,case_id,expected_revision,expected_head,reason,action='quarantine'):
        return self._request('/api/incident-contain',{'case_id':case_id,'expected_revision':expected_revision,'expected_head':expected_head,'reason':reason,'action':action,'namespace':self.namespace,'session':self.session})

    def recovery_inventory(self,include_complete=False,limit=100,offset=0):
        return self._request('/api/recovery-inventory?'+urllib.parse.urlencode({'namespace':self.namespace,'include_complete':str(include_complete).lower(),'limit':limit,'offset':offset}))

    def operation_resume(self,operation,expected_head):
        return self._request('/api/operation-resume',{'operation':operation,'expected_head':expected_head,'namespace':self.namespace})

    def exposure_trace(self,ids,include_attempts=False,limit=100,after_seq=0,after_hash=None):
        return self._request('/api/exposure-trace',{'ids':ids,'namespace':self.namespace,'session':self.session,'include_attempts':include_attempts,'limit':limit,'after_seq':after_seq,'after_hash':after_hash})

    def destination_inspect(self,text):
        return self._request('/api/destination-inspect',{'text':text})

    def destination_scan(self,ids=None,max_urls=2048):
        return self._request('/api/destination-scan',{'namespace':self.namespace,'session':self.session,'ids':ids,'max_urls':max_urls})

    def corpus_plan(self,documents,corpus_id,chunk_size=1800):
        return self._request('/api/corpus-plan',{'documents':documents,'corpus_id':corpus_id,'namespace':self.namespace,'chunk_size':chunk_size})

    def corpus_import(self,documents,corpus_id,chunk_size=1800,expected_head=None,timeout=600,expected_manifest=None):
        payload={'documents':documents,'corpus_id':corpus_id,'namespace':self.namespace,'chunk_size':chunk_size,'expected_head':expected_head}
        if expected_manifest is not None: payload['expected_manifest']=expected_manifest
        return self.wait(self.submit('corpus',payload)['id'],timeout=timeout)

    def corpus_files(self,files,corpus_id,chunk_size=1800,expected_head=None,timeout=600,expected_manifest=None):
        from .textfiles import read_documents
        return self.corpus_import(read_documents(files),corpus_id,chunk_size,expected_head,timeout,expected_manifest)

    def corpora(self):
        return self._request('/api/corpora?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def corpus_status(self,corpus_id):
        return self._request('/api/corpus-status?'+urllib.parse.urlencode({'namespace':self.namespace,'corpus_id':corpus_id}))

    def remember(self, key, text, confirmed=False, request_id=None, timeout=240, expected_head=None, expected_etag=None, scope='namespace', kind='semantic', ttl=None):
        if not isinstance(confirmed, bool):
            raise ValueError("confirmed must be boolean")
        payload = {"key": key, "text": text, "channel": "user" if confirmed else "external", "namespace": self.namespace, "session": self.session}
        payload.update(scope=scope,kind=kind)
        if ttl is not None: payload['ttl']=ttl
        if request_id is not None:
            payload["request_id"] = request_id
        if expected_head is not None: payload['expected_head']=expected_head
        if expected_etag is not None: payload['expected_etag']=expected_etag
        return self.wait(self.submit("write", payload)["id"], timeout=timeout)

    def derive(self, key, text, parents=None, timeout=240, scope='namespace', kind='semantic', ttl=None, expected_head=None, expected_etag=None, request_id=None):
        payload = {"key": key, "text": text, "channel": "derived", "namespace": self.namespace, "session": self.session, "parents": parents or [],'scope':scope,'kind':kind}
        for field,value in {'ttl':ttl,'expected_head':expected_head,'expected_etag':expected_etag,'request_id':request_id}.items():
            if value is not None: payload[field]=value
        return self.wait(self.submit("write", payload)["id"], timeout=timeout)

    def ask(self, query, context_chars=6000, limit=8, timeout=240):
        payload = {"query": query, "namespace": self.namespace, "session": self.session, "context_chars": context_chars, "limit": limit}
        return self.wait(self.submit("retrieve", payload)["id"], timeout=timeout)

    def read_set(self):
        return self._request("/api/read-set?"+urllib.parse.urlencode({"namespace":self.namespace,"session":self.session}))

    def validate_context(self, receipt):
        return self._request("/api/context-validate",{"receipt":receipt,"namespace":self.namespace,"session":self.session})

    def verify_citations(self, receipt, citations):
        return self._request("/api/citations-verify",{"receipt":receipt,"citations":citations,"namespace":self.namespace,"session":self.session})

    def search(self, query, include_ineligible=False, limit=20):
        params = {"query": query, "namespace": self.namespace, "session": self.session, "include_ineligible": str(include_ineligible).lower(), "limit": limit}
        return self._request("/api/search?"+urllib.parse.urlencode(params))

    def ingest_text(self, text, title, source_id, chunk_size=1800, timeout=600, **conditions):
        if set(conditions)-{'expected_version','intake_mode'}: raise ValueError('Unknown intake conditions')
        payload = {"text": text, "title": title, "source_id": source_id, "namespace": self.namespace, "chunk_size": chunk_size}
        payload.update(conditions)
        return self.wait(self.submit("ingest", payload)["id"], timeout=timeout)

    def plan_source_update(self, text, title, source_id, chunk_size=1800):
        return self._request('/api/source-update-plan',{'text':text,'title':title,'source_id':source_id,'namespace':self.namespace,'chunk_size':chunk_size})

    def source_diff(self, source_id, before, after):
        return self._request('/api/source-diff?'+urllib.parse.urlencode({'source_id':source_id,'before':before,'after':after,'namespace':self.namespace}))

    def ingest_file(self, path, title, source_id, chunk_size=1800, timeout=600, **conditions):
        return self.ingest_text(read_document(path), title, source_id, chunk_size, timeout, **conditions)

    def source_revoke_plan(self,source_id):
        return self._request('/api/source-revoke-plan',{'source_id':source_id,'namespace':self.namespace})

    def revoke_source(self, source_id, reason, expected_head=None):
        return self._request("/api/source-revoke", {"source_id": source_id, "reason": reason, "namespace": self.namespace,'expected_head':expected_head})

    def sources(self):
        return self._request("/api/sources?"+urllib.parse.urlencode({"namespace": self.namespace}))

    def sessions(self):
        return self._request("/api/sessions?"+urllib.parse.urlencode({"namespace": self.namespace}))

    def policy(self):
        return self._request("/api/policy?"+urllib.parse.urlencode({"namespace": self.namespace}))

    def set_policy(self, config, expected_revision=None):
        payload={"namespace":self.namespace,"config":config}
        if expected_revision is not None: payload["expected_revision"]=expected_revision
        return self._request("/api/policy",payload)

    def health(self):
        return self._request("/api/health")

    def namespace_hold(self):
        return self._request('/api/namespace-hold?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def set_namespace_hold(self, blocked, reason, expected_revision):
        return self._request('/api/namespace-hold',{'namespace':self.namespace,'blocked':blocked,'reason':reason,'expected_revision':expected_revision})

    def detection_rules(self):
        return self._request('/api/rules?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def set_detection_rules(self, rules, expected_revision, expected_head=None):
        payload={'namespace':self.namespace,'rules':rules,'expected_revision':expected_revision}
        if expected_head is not None: payload['expected_head']=expected_head
        return self._request('/api/rules',payload)

    def preview_detection_rules(self, rules):
        return self._request('/api/rules-preview',{'namespace':self.namespace,'session':self.session,'rules':rules})

    def inspect_rules(self, text, key='', channel='external'):
        return self._request('/api/rules-inspect',{'namespace':self.namespace,'text':text,'key':key,'channel':channel})

    def scan_memories(self, include_inactive=False, ids=None, max_findings=1000, max_ancestors=10000):
        params={'namespace':self.namespace,'session':self.session,'include_inactive':str(include_inactive).lower(),'max_findings':max_findings,'max_ancestors':max_ancestors}
        if ids is not None: params['id']=ids
        return self._request('/api/memory-scan?'+urllib.parse.urlencode(params,doseq=True))

    def contain_scan(self, ids, expected_head, reason, action='quarantine'):
        return self._request('/api/scan-contain',{'namespace':self.namespace,'session':self.session,'ids':ids,'expected_head':expected_head,'reason':reason,'action':action})

    def preview_lifetime(self, ids, expires_at):
        return self._request('/api/lifetime-plan',{'namespace':self.namespace,'ids':ids,'expires_at':expires_at})

    def shorten_lifetime(self, ids, expires_at, reason, expected_head):
        return self._request('/api/lifetime-apply',{'namespace':self.namespace,'ids':ids,'expires_at':expires_at,'reason':reason,'expected_head':expected_head})

    def lifetimes(self):
        return self._request('/api/lifetimes?'+urllib.parse.urlencode({'namespace':self.namespace}))

    def resume_lifetime(self, batch):
        return self._request('/api/lifetime-resume',{'namespace':self.namespace,'batch':batch})

    def export_capsule(self, ids):
        return self._request('/api/capsule',{'namespace':self.namespace,'session':self.session,'ids':ids})

    def fact_state(self, key, scope='namespace'):
        return self._request('/api/fact-state?'+urllib.parse.urlencode({'namespace':self.namespace,'session':self.session,'key':key,'scope':scope}))

    def verify_capsule(self, capsule, against_local=False):
        return self._request('/api/capsule-check' if against_local else '/api/capsule-verify',capsule)

    def inspect_text(self, text):
        return self._request('/api/inspect-text',{'text':text})

    def changes(self, cursor=None, limit=100, include_content=False):
        return self._request('/api/changes',{'namespace':self.namespace,'session':self.session,'cursor':cursor,'limit':limit,'include_content':include_content})

    def fork(self, label='experiment', as_of=None):
        """Fork the full verified ledger, including all namespaces."""
        return self._request('/api/fork',{'label':label,'as_of':as_of})

    def evaluate(self, timeout=600):
        return self.wait(self.submit("evaluate",{})["id"],timeout=timeout)

    def evaluation(self, run_id):
        return self._request("/api/evaluation?"+urllib.parse.urlencode({"id":run_id}))

    def conflicts(self):
        return self._request("/api/conflicts?"+urllib.parse.urlencode({"namespace":self.namespace,"session":self.session}))

    def preview_bulk(self, ids, action):
        return self._request("/api/bulk-plan",{"namespace":self.namespace,"ids":ids,"action":action})

    def apply_bulk(self, ids, action, reason, expected_head):
        return self._request("/api/bulk-apply",{"namespace":self.namespace,"ids":ids,"action":action,"reason":reason,"expected_head":expected_head})

    def containment(self):
        return self._request("/api/containment?"+urllib.parse.urlencode({"namespace":self.namespace}))

    def resume_containment(self, batch):
        return self._request("/api/bulk-resume",{"namespace":self.namespace,"batch":batch})

    def test_presets(self):
        return self._request("/api/test-presets")

    def plan_test(self, config):
        return self._request("/api/test-plan",config)

    def run_test(self, config, timeout=1800):
        return self.wait(self.submit("scenario",config)["id"],timeout=timeout)

    def test_history(self):
        return self._request("/api/test-history")

    def test_result(self, run_id):
        return self._request("/api/test-run?"+urllib.parse.urlencode({"id":run_id}))

    def rejudge_test(self, run_id, expect):
        return self._request('/api/test-rejudge',{'id':run_id,'expect':expect})

    def compare_tests(self, before, after):
        return self._request('/api/test-compare?'+urllib.parse.urlencode({'before':before,'after':after}))

    def audit_tests(self, limit=20):
        return self._request('/api/test-audit?'+urllib.parse.urlencode({'limit':limit}))
