"""Serialized, observable local background work; no synthetic inference responses."""
import copy
import queue
import threading
import time
import uuid
from pathlib import Path
from .store import Lab, identifier
from .capabilities import validate_batch, reinspect
from .demo import demo
from .gpu import verify_manifest
from .sources import document_plan, ingest
from .evaluation import evaluate, CASE_NAMES
from .testing import validate as validate_scenario, plan as scenario_plan, run as run_scenarios


class Jobs:
    def __init__(self,path,gpu,lab_lock):
        self.path=Path(path); self.gpu=gpu; self.lab_lock=lab_lock
        self.lock=threading.RLock(); self.items={}; self.pending=queue.Queue(); self.stopped=False
        self.worker=threading.Thread(target=self._worker,name="memory-lab-jobs",daemon=True)
        self.worker.start()

    def submit(self,kind,payload):
        if not isinstance(payload,dict): raise ValueError("Job payload must be an object")
        if kind=="scenario":
            payload=validate_scenario(payload); total=scenario_plan(payload)["stages"]
        elif kind=="ingest":
            if set(payload)-{"text","title","source_id","namespace","chunk_size"} or not {"text","title","source_id"}<=set(payload): raise ValueError("Invalid document intake parameters")
            total=len(document_plan(**payload)["chunks"])
        elif kind=="batch":
            if set(payload)-{"items","namespace"}: raise ValueError("Invalid batch parameters")
            payload={"items":validate_batch(payload.get("items"),payload.get("namespace","default")),"namespace":payload.get("namespace","default")}
            total=len(payload["items"])
        elif kind in {"demo","evaluate"}:
            if payload: raise ValueError("Experiment has no parameters")
            total=6 if kind=="demo" else len(CASE_NAMES)
        elif kind in {"preflight","write"}:
            allowed={"text","key","channel","namespace","session","step","actor","parents","scope","kind","ttl"}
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
        with self.lock:
            if self.stopped: raise ValueError("Worker is stopped")
            if sum(j["status"] in {"QUEUED","RUNNING"} for j in self.items.values())>=4:
                raise ValueError("Job queue is full")
            # Only status/result is retained; raw input is held temporarily in the worker queue.
            j={"id":uuid.uuid4().hex,"kind":kind,"status":"QUEUED","created":time.time(),"started":None,"ended":None,"done":0,"total":total,"message":"Waiting for local worker","cancel_requested":False}
            self.items[j["id"]]=j
            terminal=[k for k,v in self.items.items() if v["status"] not in {"QUEUED","RUNNING"}]
            for k in terminal[:-40]: self.items.pop(k,None)
            self.pending.put((j["id"],copy.deepcopy(payload)))
            return copy.deepcopy(j)

    def list(self):
        with self.lock:
            return [{k:copy.deepcopy(v) for k,v in j.items() if k!="result"} for j in reversed(list(self.items.values()))]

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
            return copy.deepcopy(j)

    def _cancelled(self,job_id):
        with self.lock: return self.stopped or self.items[job_id]["cancel_requested"]

    def _progress(self,job_id,done,total,message):
        with self.lock: self.items[job_id].update(done=done,total=total,message=message)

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
                        r=lab.write(channel="external",namespace=payload["namespace"],session="batch-"+job_id,step=str(index+1),**item)
                        event=lab.events()[-1]
                        receipts.append({"index":index+1,"id":r.get("id"),"key":item["key"],"state":r["state"],"reasons":r["reasons"],"review":event["data"].get("review")})
                    finally: lab.close()
                progress(index+1,count,"External record processed")
                # Do not keep triggering expensive failing cold loads.
                if "AI unavailable" in r.get("reasons",[]): break
            return {"receipts":receipts,"processed":len(receipts),"total":count,"complete":len(receipts)==count,"cancelled":cancelled()}
        progress(0,6 if kind=="demo" else len(CASE_NAMES) if kind=="evaluate" else 1,"Starting "+kind)
        # Isolated experiments do not own the working database. Keep its reads
        # and previews responsive while the serialized worker uses the GPU.
        if cancelled(): raise InterruptedError("Cancelled")
        if kind=="demo": return demo(self.path.parent/"runs",self.gpu,progress,cancelled)
        if kind=="evaluate": return evaluate(self.path.parent/"evaluations",self.gpu,progress,cancelled)
        if kind=="scenario": return run_scenarios(self.path.parent/"scenarios",self.gpu,payload,progress,cancelled)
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
            finally: lab.close()
        raise ValueError("Unknown job")

    def _worker(self):
        while True:
            entry=self.pending.get()
            if entry is None: break
            job_id,payload=entry
            entry=None
            with self.lock:
                job=self.items.get(job_id)
                if self.stopped or job is None or job["status"]=="CANCELLED":
                    payload=None
                    continue
                job.update(status="RUNNING",started=time.time(),message="Local work started")
            try:
                result=self._execute(job_id,job["kind"],payload)
                with self.lock:
                    cancelled=job["cancel_requested"]
                    partial=job["kind"] in {"batch","ingest","evaluate","scenario"} and not result["complete"]
                    status="CANCELLED" if cancelled else "PARTIAL" if partial else "DONE"
                    done=job["done"] if partial or cancelled else job["total"]
                    job.update(status=status,done=done,ended=time.time(),message="Finished" if status=="DONE" else "Stopped at safe boundary",result=result)
            except InterruptedError:
                with self.lock: job.update(status="CANCELLED",ended=time.time(),message="Cancelled at safe boundary")
            except Exception as e:
                with self.lock: job.update(status="FAILED",ended=time.time(),message="Local operation failed",error=str(e))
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
            self.stopped=True
            for j in self.items.values():
                if j["status"]=="QUEUED": j.update(status="CANCELLED",ended=time.time(),message="Server stopped")
                elif j["status"]=="RUNNING": j["cancel_requested"]=True
        self.pending.put(None)
