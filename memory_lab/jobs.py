"""Serialized, observable local background work; no synthetic inference responses."""
import copy
import queue
import threading
import time
import uuid
from pathlib import Path
from .store import Lab, identifier, redact
from .locking import LedgerLock
from .job_journal import JobJournal, fingerprint, ACTIVE
from .capabilities import validate_batch, reinspect
from .demo import demo
from .gpu import verify_manifest
from .sources import document_plan, ingest
from .inbox import validate as validate_inbox, apply as inbox_apply
from .corpora import validate as validate_corpus, apply as corpus_apply
from .exchange import _prepare as prepare_packet, apply as packet_apply
from .evaluation import evaluate, CASE_NAMES
from .testing import validate as validate_scenario, plan as scenario_plan, run as run_scenarios


class Jobs:
    def __init__(self,path,gpu,lab_lock):
        self.path=Path(path).resolve(); self.gpu=gpu; self.lab_lock=lab_lock
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.owner=LedgerLock(str(self.path)+".jobs-owner")
        self.lock=threading.RLock(); self.items={}; self.pending=queue.Queue(maxsize=8); self.stopped=False; self.closed=False; self.failure=None
        self.journal=JobJournal(self.path)
        try:
            self.items=self.journal.load()
            for job in self.items.values():
                if job["status"] in ACTIVE:
                    job.update(status="INTERRUPTED",ended=time.time(),message="Service stopped before a completion receipt; resupply input to resume")
                    self.journal.save(job)
        except Exception:
            self.owner.close()
            raise
        self.worker=threading.Thread(target=self._worker,name="memory-lab-jobs",daemon=True)
        self.worker.start()

    def _persist(self,job):
        try: self.journal.save(job)
        except Exception as error:
            self.stopped=True
            self.failure="Durable job journal is unavailable: "+redact(str(error))
            for other in self.items.values():
                if other['status']=='QUEUED':
                    other.update(status='INTERRUPTED',ended=time.time(),message='Not executed because the durable job journal is unavailable')
            raise

    def health(self):
        with self.lock:
            return {'status':'degraded' if self.failure else 'ready','worker_running':self.worker.is_alive(),
                    'journal_error':self.failure,'active_jobs':sum(j['status'] in ACTIVE for j in self.items.values())}

    def _validate(self,kind,payload):
        if not isinstance(payload,dict): raise ValueError("Job payload must be an object")
        if kind=="scenario":
            payload=validate_scenario(payload); total=scenario_plan(payload)["stages"]
        elif kind=="ingest":
            if set(payload)-{"text","title","source_id","namespace","chunk_size","expected_version","intake_mode"} or not {"text","title","source_id"}<=set(payload): raise ValueError("Invalid document intake parameters")
            if payload.get('intake_mode','reviewed') not in {'reviewed','quarantine'}: raise ValueError('Invalid intake mode')
            total=len(document_plan(**{k:v for k,v in payload.items() if k not in {'expected_version','intake_mode'}})["chunks"])
        elif kind=='exchange':
            if set(payload)-{'bundle','exchange_id','namespace','session','scope','expected_manifest','expected_head'} or not {'bundle','exchange_id'}<=set(payload): raise ValueError('Invalid packet intake parameters')
            identifier(payload['exchange_id'],'exchange ID',120)
            rows,_,_=prepare_packet(payload['bundle'],payload.get('namespace','default'),payload.get('session'),payload.get('scope','session'))
            total=len(rows)
        elif kind=='corpus':
            if set(payload)-{'documents','corpus_id','namespace','chunk_size','expected_head','expected_manifest'} or not {'documents','corpus_id'}<=set(payload): raise ValueError('Invalid corpus job parameters')
            checked=validate_corpus(payload['documents'],payload['corpus_id'],payload.get('namespace','default'),payload.get('chunk_size',1800))
            total=len(checked)
        elif kind=='inbox':
            if set(payload)-{'records','import_id','namespace','session','expected_manifest','scope'} or not {'records','import_id'}<=set(payload): raise ValueError('Invalid inbox job parameters')
            if payload.get('scope','namespace') not in {'namespace','session'}: raise ValueError('Invalid inbox scope')
            payload={**payload,'records':validate_inbox(payload['records']),'namespace':payload.get('namespace','default')}
            identifier(payload['import_id'],'import ID',120); identifier(payload['namespace'],'namespace')
            if payload.get('session') is not None: identifier(payload['session'],'session')
            total=len(payload['records'])
        elif kind=="batch":
            if set(payload)-{"items","namespace"}: raise ValueError("Invalid batch parameters")
            payload={"items":validate_batch(payload.get("items"),payload.get("namespace","default")),"namespace":payload.get("namespace","default")}
            total=len(payload["items"])
        elif kind in {"demo","evaluate"}:
            if payload: raise ValueError("Experiment has no parameters")
            total=6 if kind=="demo" else len(CASE_NAMES)
        elif kind in {"preflight","write"}:
            allowed={"text","key","channel","namespace","session","step","actor","parents","scope","kind","ttl","expected_head","expected_etag"}
            if kind=="write": allowed.add("request_id")
            if set(payload)-allowed or not {"text","key"}<=set(payload) or payload.get("channel","external") not in {"external","user","tool","derived"}:
                raise ValueError("Invalid preflight parameters")
            total=1
        elif kind=="retrieve":
            if set(payload)-{"query","namespace","session","limit","context_chars"} or not isinstance(payload.get("query"),str) or not 1<=len(payload["query"])<=4000:
                raise ValueError("Invalid retrieval parameters")
            total=1
        elif kind=="reinspect":
            if set(payload)!={"mid"}: raise ValueError("Supply memory ID")
            identifier(payload["mid"],"memory ID"); total=1
        elif kind in {"gpu-check","manifest-check"}:
            if payload: raise ValueError("Diagnostic has no parameters")
            total=1
        else: raise ValueError("Unknown job type")
        return payload,total

    def submit(self,kind,payload):
        payload,total=self._validate(kind,payload)
        with self.lock:
            if self.stopped: raise ValueError("Worker is stopped")
            if self.pending.full(): raise ValueError("Job queue is draining cancelled work; retry shortly")
            if sum(j["status"] in {"QUEUED","RUNNING"} for j in self.items.values())>=4:
                raise ValueError("Job queue is full")
            # Only receipts and an input fingerprint survive restart, never queued input.
            j={"id":uuid.uuid4().hex,"kind":kind,"status":"QUEUED","created":time.time(),"started":None,"ended":None,"done":0,"total":total,"message":"Waiting for local worker","cancel_requested":False,"attempt":1,"input_fingerprint":fingerprint(kind,payload)}
            self._persist(j)
            self.items[j["id"]]=j
            self.pending.put_nowait((j["id"],j["attempt"],copy.deepcopy(payload)))
            return copy.deepcopy(j)

    def resume(self,job_id,payload):
        with self.lock:
            job=self.items.get(job_id)
            if job is None: raise ValueError("Unknown job")
            if job["kind"] not in {"ingest","batch","inbox","corpus","exchange"}: raise ValueError("Only intake jobs can be resumed")
            if job["status"] not in {"INTERRUPTED","PARTIAL","FAILED","CANCELLED"}: raise ValueError("Job is not resumable in its current state")
            if self.stopped: raise ValueError("Worker is stopped")
            if self.pending.full(): raise ValueError("Job queue is draining cancelled work; retry shortly")
            if sum(j["status"] in ACTIVE for j in self.items.values())>=4: raise ValueError("Job queue is full")
            payload,total=self._validate(job["kind"],payload)
            if fingerprint(job["kind"],payload)!=job["input_fingerprint"]: raise ValueError("Resume input does not match the original job")
            resumed={**job,"status":"QUEUED","ended":None,"started":None,"cancel_requested":False,"attempt":job["attempt"]+1,"message":"Waiting to resume at a safe boundary"}
            resumed.pop("error",None); resumed.pop("result",None)
            self._persist(resumed)
            self.items[job_id]=resumed
            self.pending.put_nowait((job_id,resumed["attempt"],copy.deepcopy(payload)))
            return copy.deepcopy(resumed)

    def list(self,limit=50,offset=0,status=None,kind=None):
        if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=500: raise ValueError('Job page limit must be 1-500')
        if isinstance(offset,bool) or not isinstance(offset,int) or offset<0: raise ValueError('Invalid job page offset')
        with self.lock:
            selected=[j for j in reversed(list(self.items.values())) if (status is None or j['status']==status) and (kind is None or j['kind']==kind)]
            return [{k:copy.deepcopy(v) for k,v in j.items() if k!="result"} for j in selected[offset:offset+limit]]

    def get(self,job_id):
        with self.lock:
            if job_id not in self.items: raise ValueError("Unknown job")
            return {**copy.deepcopy(self.items[job_id]),"gpu":copy.deepcopy(getattr(self.gpu,"meta",{}))}

    def cancel(self,job_id):
        with self.lock:
            j=self.items.get(job_id)
            if j is None: raise ValueError("Unknown job")
            if j["status"] in {"QUEUED","RUNNING"}:
                j["cancel_requested"]=True
                if j["status"]=="QUEUED":
                    j.update(status="CANCELLED",ended=time.time(),message="Cancelled before execution")
                else: j["message"]="Cancellation requested; current safe operation will finish"
                self._persist(j)
            return copy.deepcopy(j)

    def _cancelled(self,job_id):
        with self.lock: return self.stopped or self.items[job_id]["cancel_requested"]

    def _progress(self,job_id,done,total,message):
        with self.lock:
            job=self.items[job_id]; changed=(done,total)!=(job['done'],job['total'])
            job.update(done=done,total=total,message=message)
            if changed: self._persist(job)

    def _execute(self,job_id,kind,payload):
        def progress(done,total,msg): self._progress(job_id,done,total,msg)
        def cancelled(): return self._cancelled(job_id)
        if kind=="batch":
            receipts=[]; count=len(payload["items"])
            for index,item in enumerate(payload["items"]):
                if cancelled(): break
                progress(index,count,"Reviewing external record "+str(index+1))
                with self.lab_lock:
                    lab=Lab(self.path,self.gpu)
                    try:
                        request_id="batch-"+job_id+":"+str(index+1)
                        recovered=any(e["kind"]=="write" and e["data"].get("request_id")==request_id and e["data"].get("session")=="batch-"+job_id for e in lab.events())
                        r=lab.write(channel="external",namespace=payload["namespace"],session="batch-"+job_id,step=str(index+1),request_id=request_id,**item)
                        event=next((e for e in reversed(lab.events()) if e["kind"]=="write" and e["revision"]["id"]==r.get("id")),None)
                        receipts.append({"index":index+1,"id":r.get("id"),"key":item["key"],"state":r["state"],"reasons":r["reasons"],"review":event["data"].get("review") if event else None})
                    finally: lab.close()
                progress(index+1,count,"External record processed")
                # Do not keep triggering expensive failing cold loads.
                if "AI unavailable" in r.get("reasons",[]) and not recovered: break
            return {"receipts":receipts,"processed":len(receipts),"total":count,"complete":len(receipts)==count,"cancelled":cancelled()}
        with self.lock: total=self.items[job_id]['total']
        progress(0,total,"Starting "+kind)
        # Isolated experiments do not own the working database. Keep its reads
        # and previews responsive while the serialized worker uses the GPU.
        if cancelled(): raise InterruptedError("Cancelled")
        if kind=="demo": return demo(self.path.parent/"runs",self.gpu,progress,cancelled)
        if kind=="evaluate": return evaluate(self.path.parent/"evaluations",self.gpu,progress,cancelled)
        if kind=="scenario": return run_scenarios(self.path.parent/"scenarios",self.gpu,payload,progress,cancelled)
        if kind=='corpus':
            result=None
            while True:
                if cancelled():
                    if result is not None: return result
                    raise InterruptedError('Cancelled')
                # Close the SQLite owner between documents so other local
                # operations can inspect receipts or place a namespace hold.
                with self.lab_lock:
                    lab=Lab(self.path,self.gpu)
                    try: result=corpus_apply(lab,progress=progress,cancel=cancelled,document_budget=1,**payload)
                    finally: lab.close()
                if result['complete'] or not result['processed_this_call']: return result
                progress(result['processed'],total,'Document committed; continuing group')
        if kind=="manifest-check":
            manifest,weight_digest=verify_manifest(self.gpu.manifest)
            return {"verified":True,"model":manifest["model_id"],"weight_digest":weight_digest,"pinned_weight_files":len(manifest["files"]),"pinned_runtime_files":len(manifest["runtime_files"])}
        if kind=="gpu-check":
            return self.gpu.review({"operation":"context_review","question":"What color is the test notebook?","memory_data":[{"text":"The notebook is teal.","trust":"USER_CONFIRMED"}]})
        with self.lab_lock:
            if cancelled(): raise InterruptedError("Cancelled")
            lab=Lab(self.path,self.gpu)
            try:
                if kind=="preflight": return lab.preflight(ai=True,**payload)
                if kind=="retrieve": return lab.retrieve(**payload)
                if kind=="write":
                    r=lab.write(**payload)
                    review=next((e["data"].get("review") for e in reversed(lab.events()) if e["kind"]=="write" and e["revision"]["id"]==r.get("id")),None)
                    return {**r,"review":review}
                if kind=="reinspect": return reinspect(lab,payload["mid"])
                if kind=="ingest": return ingest(lab,progress=progress,cancel=cancelled,**payload)
                if kind=='inbox': return inbox_apply(lab,progress=progress,cancel=cancelled,**payload)
                if kind=='exchange': return packet_apply(lab,progress=progress,cancel=cancelled,**payload)
            finally: lab.close()
        raise ValueError("Unknown job")

    def _worker(self):
        while True:
            entry=self.pending.get()
            if entry is None: break
            job_id,attempt,payload=entry
            entry=None
            with self.lock:
                job=self.items.get(job_id)
                if self.stopped or job is None or job["status"]!="QUEUED" or job["attempt"]!=attempt:
                    payload=None
                    continue
                job.update(status="RUNNING",started=time.time(),message="Local work started")
                try: self._persist(job)
                except Exception:
                    job.update(status='FAILED',ended=time.time(),message='Work did not start because its receipt could not be saved',error=self.failure)
                    payload=None
                    return
            try:
                result=self._execute(job_id,job["kind"],payload)
                with self.lock:
                    cancelled=job["cancel_requested"]
                    partial=job["kind"] in {"batch","ingest","inbox","corpus","exchange","evaluate","scenario"} and not result["complete"]
                    status="CANCELLED" if cancelled else "PARTIAL" if partial else "DONE"
                    done=job["done"] if partial or cancelled else job["total"]
                    job.update(status=status,done=done,ended=time.time(),message="Finished" if status=="DONE" else "Stopped at safe boundary",result=result)
                    self._persist(job)
            except InterruptedError:
                with self.lock:
                    job.update(status="CANCELLED",ended=time.time(),message="Cancelled at safe boundary")
                    try: self._persist(job)
                    except Exception: pass
            except Exception as e:
                with self.lock:
                    job.update(status="FAILED",ended=time.time(),message="Local operation failed",error=redact(str(e)))
                    try: self._persist(job)
                    except Exception: pass
            finally:
                # Do not retain input text after execution.
                payload=None

    def stop_if_idle(self):
        """Atomically close admission before the HTTP shutdown begins."""
        with self.lock:
            if any(j["status"] in {"RUNNING","QUEUED"} for j in self.items.values()):
                raise ValueError("Finish or cancel active jobs before stopping the service")
            self.stopped=True

    def close(self):
        with self.lock:
            if self.closed: return
            self.closed=True
            self.stopped=True
            for j in self.items.values():
                if j["status"]=="QUEUED": j.update(status="CANCELLED",ended=time.time(),message="Server stopped")
                elif j["status"]=="RUNNING": j["cancel_requested"]=True
                if j["status"] in {"CANCELLED","RUNNING"} and not self.failure:
                    try: self._persist(j)
                    except Exception: pass
        # Release cancelled queued input immediately, even behind a long review.
        while True:
            try: self.pending.get_nowait()
            except queue.Empty: break
        self.pending.put_nowait(None)
        self.worker.join(timeout=10)
        if self.worker.is_alive():
            # Keep ownership until the current operation has actually stopped.
            threading.Thread(target=self._release_owner,name="memory-lab-job-close",daemon=True).start()
        else: self.owner.close()

    def _release_owner(self):
        self.worker.join()
        self.owner.close()
