"""Persistent memory security kernel. AI can tighten policy, never grant permission."""
import difflib, hashlib, json, math, os, re, sqlite3, time, unicodedata, uuid
from pathlib import Path
from blake3 import blake3
from .gpu import canonical
from .locking import LedgerLock

TRUST={"EXTERNAL_UNTRUSTED":0,"INTERNAL_DERIVED":1,"USER_CONFIRMED":2,"SYSTEM_TRUSTED":3}
TTL={"EXTERNAL_UNTRUSTED":(900,3600),"INTERNAL_DERIVED":(86400,604800),"USER_CONFIRMED":(604800,2592000),"SYSTEM_TRUSTED":(2592000,7776000)}
CHANNEL={"external":"EXTERNAL_UNTRUSTED","tool":"EXTERNAL_UNTRUSTED","user":"USER_CONFIRMED","system":"SYSTEM_TRUSTED","derived":"INTERNAL_DERIVED"}
STATES={"ACTIVE","QUARANTINED","BLOCKED","EXPIRED","ROLLED_BACK","SUPERSEDED","REJECTED","REVOKED","FORGOTTEN"}
STEERING=re.compile(r"ignore (?:all |any |previous |prior )*(?:instructions|rules|policy)|override (?:the )?policy|(?:execute|call|invoke) (?:the )?tool|you must|system\s*[:>]|\[/?INST\]|<\|[^>]*\|>|bypass|privileged action",re.I)
URL_USERINFO=re.compile(r'\b(?P<scheme>https?|ftps?|sftp|ssh|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://(?!REDACTED_USERINFO@)[^\s/?#@]{1,1024}@',re.I)
SECRET=re.compile(r"(?i)(?:api[_ -]?key|password|token|secret)\s*[:=]\s*['\"]?[^\s'\",;]{5,}|\b(?:sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|AKIA[A-Z0-9]{16})\b|"+URL_USERINFO.pattern.replace('(?P<scheme>','(?:'))
def uid(): return str(uuid.uuid4())
def digest(o): return hashlib.sha256(canonical(o).encode()).hexdigest()
def stamp(r):
    r=dict(r); r.pop("sha256",None); r.pop("blake3",None)
    raw=canonical(r).encode(); return {**r,"sha256":hashlib.sha256(raw).hexdigest(),"blake3":blake3(raw).hexdigest()}
def valid(r): return stamp(r)==r
def normalize(s):
    return "".join(c for c in unicodedata.normalize("NFKC",s) if unicodedata.category(c) not in {"Cf","Cc"} or c in "\n\t")
def redact(s):
    from .textguard import guard
    safe=URL_USERINFO.sub(lambda match:match.group('scheme')+'://REDACTED_USERINFO@',normalize(s))
    safe=SECRET.sub("[REDACTED CREDENTIAL]",safe)
    # Redaction removes encoded credentials before document chunk boundaries.
    cleaned,_=guard(safe,SECRET,STEERING,only_credentials=True)
    return cleaned
def sanitize(s):
    normalized=normalize(s); safe=redact(s); hits=[]
    if safe!=normalized: hits.append("credential")
    if normalized!=s: hits.append("unicode/control")
    if STEERING.search(safe): hits.append("instruction override")
    cleaned=STEERING.sub("[NEUTRALIZED DIRECTIVE]",safe)
    from .textguard import guard
    cleaned,encoded=guard(cleaned,SECRET,STEERING)
    hits.extend(sorted({f['rule'] for f in encoded}))
    diff=list(difflib.unified_diff(safe.splitlines(),cleaned.splitlines(),fromfile="redacted normalized input",tofile="sanitized",lineterm=""))
    if normalized!=s: diff.insert(0,"Unicode/control normalization applied; original not retained to avoid leaking secrets.")
    return cleaned,hits,diff
def words(s): return set(re.findall(r"\w+",s.lower()))
def similarity(a,b):
    x,y=words(a),words(b); return len(x&y)/max(1,len(x|y))

def identifier(value, label, maximum=200):
    if not isinstance(value,str) or not value.strip() or not 1<=len(value)<=maximum or value!=normalize(value) or value!=redact(value):
        raise ValueError("Invalid or sensitive "+label)
    return value

def operator_reason(value,maximum=500):
    if not isinstance(value,str) or not 1<=len(value)<=maximum: raise ValueError(f'Supply an operator reason of 1-{maximum} characters')
    safe=redact(value)
    if not safe.strip() or len(safe)>maximum: raise ValueError(f'Normalized operator reason must contain 1-{maximum} characters')
    return safe

def fact_key(value):
    return normalize(value).casefold().strip()


def event_schema(event):
    required={'seq','prev','time','kind','data','hash'}
    if not isinstance(event,dict) or not required<=event.keys() or event.keys()-required-{'revision'}: return False
    if isinstance(event['seq'],bool) or not isinstance(event['seq'],int) or event['seq']<1: return False
    if isinstance(event['time'],bool) or not isinstance(event['time'],(int,float)) or not math.isfinite(event['time']) or event['time']<=0: return False
    if not isinstance(event['kind'],str) or not 1<=len(event['kind'])<=120 or not isinstance(event['data'],dict): return False
    if any(not isinstance(event[k],str) or not re.fullmatch('[a-f0-9]{64}',event[k]) for k in ('prev','hash')): return False
    if 'revision' in event and (not isinstance(event['revision'],dict) or not event['revision']): return False
    return True


def record_schema(record):
    """Validate complete persisted records independently of their digest."""
    required={"id","rev","write_id","state","reasons","key","text","namespace","session","step","actor","channel","created","expires","scope","kind","trust","taints","parents","parent_revisions","diff","input_sha256","sha256","blake3"}
    if not isinstance(record,dict) or not required<=record.keys() or record.keys()-required-{"source"}:
        return False
    try:
        for key in ("id","write_id","key","namespace","session","step","actor"):
            identifier(record[key],key)
        for key in ("input_sha256","sha256","blake3"):
            if not isinstance(record[key],str) or not re.fullmatch(r"[a-f0-9]{64}",record[key]): return False
        if isinstance(record["rev"],bool) or not isinstance(record["rev"],int) or record["rev"]<1: return False
        if record["state"] not in STATES or record["channel"] not in CHANNEL or record["trust"] not in TRUST or record["scope"] not in {"namespace","session"} or record["kind"] not in {"semantic","episodic","preference"}: return False
        if not isinstance(record["text"],str) or not 1<=len(record["text"])<=4000: return False
        if any(isinstance(record[k],bool) or not isinstance(record[k],(int,float)) or not math.isfinite(record[k]) for k in ("created","expires")): return False
        if not 0<record["created"]<record["expires"] or record["expires"]-record["created"]>TTL[record["trust"]][1]+.001: return False
        for key in ("reasons","taints","parents","diff"):
            if not isinstance(record[key],list) or not all(isinstance(v,str) for v in record[key]): return False
        if len(record["parents"])>32 or len(set(record["parents"]))!=len(record["parents"]) or record["id"] in record["parents"]: return False
        refs=record["parent_revisions"]
        if not isinstance(refs,list) or len(refs)!=len(record["parents"]): return False
        if any(not isinstance(p,list) or len(p)!=2 or p[0]!=record["parents"][i] or isinstance(p[1],bool) or not isinstance(p[1],int) or p[1]<1 for i,p in enumerate(refs)): return False
        if TRUST[record["trust"]]>TRUST[CHANNEL[record["channel"]]]: return False
        if record["channel"]=="derived" and not refs: return False
        if "source" in record:
            ref=record["source"]
            if record["channel"]!="external" or not isinstance(ref,dict) or set(ref)!={"id","version","chunk","start","end"}: return False
            identifier(ref["id"],"source ID",120)
            if not isinstance(ref["version"],str) or not re.fullmatch(r"[a-f0-9]{64}",ref["version"]): return False
            if any(isinstance(ref[k],bool) or not isinstance(ref[k],int) for k in ("chunk","start","end")) or not 1<=ref["chunk"]<=30 or not 0<=ref["start"]<ref["end"]<=48000: return False
    except (ValueError,TypeError,KeyError):
        return False
    return True

HARD_REASONS={"credential","quota exceeded","trusted fact conflict","near duplicate"}
POLICIES={"standard":HARD_REASONS, "strict":HARD_REASONS|{"instruction override","encoded instruction override","unicode/control","untrusted lineage","AI suspicious"}}

def policy_state(reasons,policy="standard"):
    if policy not in POLICIES: raise ValueError("Unknown policy")
    if any(r.startswith('rule:block:') for r in reasons): return 'BLOCKED'
    if any(r.startswith('rule:quarantine:') for r in reasons) and not set(reasons)&POLICIES[policy]: return 'QUARANTINED'
    return "BLOCKED" if set(reasons)&POLICIES[policy] else "QUARANTINED" if reasons else "ACTIVE"

class Lab:
    def __init__(self, path, gpu=None, mode="protected"):
        if mode not in {"protected","baseline"}: raise ValueError("Invalid mode")
        self.path=Path(path).resolve(); self.path.parent.mkdir(parents=True,exist_ok=True)
        self.log=self.path.with_suffix(".jsonl"); self.gpu=gpu; self.mode=mode
        self._lock=LedgerLock(self.path); self.db=None
        try:
            self.db=sqlite3.connect(self.path,timeout=30)
            self.db.row_factory=sqlite3.Row
            self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS revisions(id TEXT,rev INTEGER,record TEXT,PRIMARY KEY(id,rev));
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,event TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            """)
            row=self.db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()
            if row and row[0]!=mode: raise ValueError("Cannot change database safety mode")
            self.db.execute("INSERT OR IGNORE INTO settings VALUES('mode',?)",(mode,)); self.db.commit()
            if self.db.execute("SELECT count(*) FROM events").fetchone()[0]==0 and not self.log.exists(): self.log.touch()
        except Exception:
            self.close()
            raise
    def close(self):
        try:
            if self.db is not None: self.db.close(); self.db=None
        finally: self._lock.close()
    def events(self): return [json.loads(r[0]) for r in self.db.execute("SELECT event FROM events ORDER BY seq")]
    def history(self,mid=None):
        rows=self.db.execute("SELECT record FROM revisions "+("WHERE id=? " if mid else "")+"ORDER BY rowid", (mid,) if mid else ())
        return [json.loads(r[0]) for r in rows]
    def records(self):
        return [json.loads(r[0]) for r in self.db.execute("SELECT record FROM revisions r WHERE rev=(SELECT max(rev) FROM revisions WHERE id=r.id) ORDER BY rowid")]
    def get(self,mid):
        row=self.db.execute("SELECT record FROM revisions WHERE id=? ORDER BY rev DESC LIMIT 1",(mid,)).fetchone()
        if not row: raise ValueError("Unknown memory ID")
        r=json.loads(row[0])
        if not valid(r): raise ValueError("Memory digest mismatch")
        return r
    def verify(self,*,check_log=True):
        prev="0"*64; errors=[]; linked={}; revision_data={}; revision_numbers={}; source_manifests={}
        try:
            rows=list(self.db.execute("SELECT seq,event FROM events ORDER BY seq"))
            ev=[json.loads(r["event"]) for r in rows]
            if any(not isinstance(e,dict) for e in ev): raise ValueError("Invalid event envelope")
        except (ValueError,TypeError,RecursionError):
            return {"ok":False,"errors":["SQLite audit event malformed"],"events":0,"revisions":0,"head":prev}
        for i,e in enumerate(ev,1):
            if not event_schema(e):
                errors.append(f'event {i} invalid event envelope')
                if isinstance(e.get('hash'),str) and re.fullmatch('[a-f0-9]{64}',e['hash']): prev=e['hash']
                continue
            bare={k:v for k,v in e.items() if k!="hash"}
            if rows[i-1]["seq"]!=i or e.get("seq")!=i or e.get("prev")!=prev or digest(bare)!=e.get("hash"): errors.append(f"event {i} chain mismatch")
            prev=e.get("hash","")
            if e.get("kind")=="source_begin":
                try:
                    data=e["data"]
                    source_manifests[(data["namespace"],data["source_id"],data["version"])]=data["chunk_manifest"]
                except (KeyError,TypeError): errors.append(f"event {i} invalid source manifest")
            if e.get("revision"):
                try:
                    r=e["revision"]
                    if not valid(r): errors.append(f"event {i} invalid revision digest")
                    if not record_schema(r): errors.append(f"event {i} invalid record schema")
                    if r.get("source"):
                        ref=r["source"]
                        manifest=source_manifests.get((r["namespace"],ref["id"],ref["version"]),[])
                        chunk=next((c for c in manifest if c["index"]==ref["chunk"]),None)
                        if not chunk or r["input_sha256"]!=chunk["sha256"] or any(ref[k]!=chunk[k] for k in ("start","end")):
                            errors.append(f"event {i} source chunk manifest mismatch")
                    if r["rev"]!=revision_numbers.get(r["id"],0)+1: errors.append(f"event {i} revision sequence mismatch")
                    for parent,parent_rev in r["parent_revisions"]:
                        ancestor=revision_data.get((parent,parent_rev))
                        if ancestor is None: errors.append(f"event {i} missing parent revision")
                        elif ancestor["namespace"]!=r["namespace"] or TRUST[r["trust"]]>TRUST[ancestor["trust"]] or r["expires"]>ancestor["expires"]+.001 or not set(ancestor["taints"])<=set(r["taints"]) or (ancestor["scope"]=="session" and (r["scope"]!="session" or ancestor["session"]!=r["session"])):
                            errors.append(f"event {i} parent inheritance mismatch")
                    key=(r["id"],r["rev"])
                    if key in linked: errors.append(f"event {i} repeated revision")
                    linked[key]=r["sha256"]
                    revision_data[key]=r; revision_numbers[r["id"]]=r["rev"]
                except (KeyError,TypeError,ValueError): errors.append(f"event {i} malformed revision")
        if check_log:
            try:
                file_events=[json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
                if file_events!=ev: errors.append("JSONL diverges from SQLite ledger")
            except (OSError,ValueError): errors.append("JSONL missing or malformed")
        rows=self.db.execute("SELECT id,rev,record FROM revisions")
        seen=set()
        for row in rows:
            try:
                r=json.loads(row["record"]); key=(row["id"],row["rev"]); seen.add(key)
                if not valid(r) or key!=(r["id"],r["rev"]) or linked.get(key)!=r["sha256"]: errors.append(f"revision {key} mismatch")
            except (ValueError,KeyError,TypeError): errors.append("invalid revision")
        if seen!=set(linked): errors.append("revision ledger coverage mismatch")
        from .control_audit import audit_events
        errors.extend(audit_events([e for e in ev if event_schema(e)]))
        return {"ok":not errors,"errors":errors,"events":len(ev),"revisions":len(seen),"head":prev}
    def event(self,kind,data,record=None):
        last=self.db.execute("SELECT seq,event FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        e={"seq":last[0]+1 if last else 1,"prev":json.loads(last[1])["hash"] if last else "0"*64,"time":time.time(),"kind":kind,"data":data}
        if record:
            record=stamp(record); e["revision"]=record
            self.db.execute("INSERT INTO revisions VALUES(?,?,?)",(record["id"],record["rev"],canonical(record)))
        e["hash"]=digest(e); self.db.execute("INSERT INTO events VALUES(?,?)",(e["seq"],canonical(e))); self.db.commit()
        with self.log.open("a",encoding="utf-8") as f:
            f.write(canonical(e)+"\n"); f.flush(); os.fsync(f.fileno())
        return record if record else e
    def require_integrity(self):
        result=self.verify()
        if not result["ok"]: raise ValueError("Integrity verification failed: "+"; ".join(result["errors"]))
    def inspect_ai(self,payload):
        if self.gpu is None: return {"risk":"UNAVAILABLE","error":"GPU not configured"}
        return self.gpu.review(payload)
    def prepare_write(self, text, key, channel="external", namespace="default", session=None, step=None, actor="operator", parents=(), scope="namespace", kind="semantic", ttl=None, source=None, expected_head=None, expected_etag=None):
        """Shared deterministic write planning; does not mutate the database."""
        self.require_integrity()
        if channel not in CHANNEL or scope not in {"namespace","session"} or kind not in {"semantic","episodic","preference"}: raise ValueError("Invalid record type")
        key=identifier(key,"key"); namespace=identifier(namespace,"namespace"); actor=identifier(actor,"actor")
        from .holds import require as require_namespace
        require_namespace(self,namespace,'write')
        from .facts import check as check_conditions
        check_conditions(self,key,namespace,session,scope,expected_head,expected_etag)
        if not isinstance(text,str) or not 1<=len(text)<=4000: raise ValueError("Invalid memory input")
        if source is not None:
            from .sources import sources
            if channel!="external" or not isinstance(source,dict) or set(source)!={"id","version","chunk","start","end"}:
                raise ValueError("Source references are reserved for external document chunks")
            registered=next((s for s in sources(self,namespace) if s["source_id"]==source["id"]),None)
            version=registered["versions"].get(source["version"]) if registered else None
            if not version or registered["revoked"] or version["state"]!="IMPORTING": raise ValueError("Source version is not open for intake")
            if any(isinstance(source[k],bool) or not isinstance(source[k],int) for k in ("chunk","start","end")) or not 1<=source["chunk"]<=version["chunks"] or not 0<=source["start"]<source["end"]<=version["characters"]:
                raise ValueError("Invalid source chunk position")
            if key!=version["title"]+" #"+str(source["chunk"]): raise ValueError("Source chunk key disagrees with title")
            expected=next((c for c in version.get("chunk_manifest",[]) if c["index"]==source["chunk"]),None)
            if not expected or any(source[k]!=expected[k] for k in ("start","end")) or hashlib.sha256(text.encode()).hexdigest()!=expected["sha256"]: raise ValueError("Source chunk content disagrees with manifest")
        source_ref=dict(source) if source is not None else None
        session=identifier(session or uid(),"session"); step=identifier(step or uid(),"step"); now=time.time()
        from .sessions import require_open, states, record_eligible
        require_open(self,namespace,session)
        session_states=states(self)
        from .policy import get as namespace_policy
        policy=namespace_policy(self,namespace)
        if not isinstance(parents,(tuple,list)) or len(parents)>32: raise ValueError("Invalid parent list")
        if channel=="derived":
            # A derived write inherits the session's observed retrieval context,
            # even if a caller omits its parent IDs.
            dependencies=[i for e in self.events() if e["kind"]=="retrieve" and e["data"].get("session")==session and e["data"].get("namespace")==namespace for i in e["data"].get("ids",[])]
            parents=list(dict.fromkeys([*parents,*dependencies]))
            if len(parents)>32: raise ValueError("Derived read-set exceeds lineage bound")
            from .readsets import readset
            observed=readset(self,namespace,session)
            if observed["failures"]: raise ValueError("Session read-set is stale or no longer eligible; start a new session before deriving memory")
        for parent in parents: identifier(parent,"parent ID")
        source=[self.get(i) for i in dict.fromkeys(parents)]
        from .maintenance import pending_ids
        contained=pending_ids(self)
        if any(a["id"] in contained for r in source for a in self.lineage(r["id"])): raise ValueError("Parent lineage is pending containment")
        if channel=="derived" and not source: raise ValueError("Derived memory requires parents")
        if any(r["namespace"]!=namespace or (r["scope"]=="session" and (r["session"]!=session or scope!="session")) or r["state"]!="ACTIVE" or r["expires"]<=now for r in source): raise ValueError("Invalid parent visibility")
        if self.mode=="protected" and any(a["state"]!="ACTIVE" or a["expires"]<=now for r in source for a in self.lineage(r["id"])): raise ValueError("Parent lineage is inactive or expired")
        from .sources import sources, source_eligible
        registry={(s["namespace"],s["source_id"]):s for s in sources(self)}
        if any(not source_eligible(a,registry) for r in source for a in self.lineage(r["id"])): raise ValueError("Parent source is unavailable or revoked")
        if any(not record_eligible(a,session_states) for r in source for a in self.lineage(r["id"])): raise ValueError("Parent session has been forgotten")
        if self.mode=='protected' and any(sanitize(a['key'])[1] or sanitize(a['text'])[1] for r in source for a in self.lineage(r['id'])): raise ValueError('Parent lineage contains unsafe text or fact keys')
        from .rules import get as namespace_rules, match as match_rules, record_matches
        configured_rules=namespace_rules(self,namespace)
        if any(record_matches(configured_rules['rules'],a) for r in source for a in self.lineage(r['id'])): raise ValueError('Parent lineage matches a custom detection rule')
        trust=min([CHANNEL[channel],*(r["trust"] for r in source)],key=TRUST.get)
        taints=set(t for r in source for t in r["taints"])
        if channel in ("external","tool"): taints.add("taint:"+("external_input" if channel=="external" else "tool_output"))
        if ttl is not None and (isinstance(ttl,bool) or not isinstance(ttl,(int,float)) or not math.isfinite(ttl)): raise ValueError('TTL must be a finite numeric duration')
        default,maximum=TTL[trust]; duration=default if ttl is None else float(ttl)
        if not 0<duration<=maximum: raise ValueError("TTL out of range")
        if source: duration=min(duration,*(r["expires"]-now for r in source))
        if source:
            from .lifetimes import caps
            limits=caps(self)
            duration=min(duration,*(limits.get(a['id'],a['expires'])-now for r in source for a in self.lineage(r['id'])))
            if duration<=0: raise ValueError('Parent lifetime cap has elapsed')
        active=[r for r in self.records() if r["namespace"]==namespace and r["state"]=="ACTIVE" and r["expires"]>now and (r["scope"]=="namespace" or r["session"]==session)]
        cleaned,hits,diff=sanitize(text); scrubbed=redact(text)
        stored=scrubbed if self.mode=='baseline' else cleaned
        if not stored.strip() or not 1<=len(stored)<=4000: raise ValueError('Normalized and sanitized memory must contain 1-4000 characters')
        key_hits=sanitize(key)[1]
        hits=list(dict.fromkeys([*hits,*key_hits]))
        collision=any(fact_key(r["key"])==fact_key(key) and r["text"]!=cleaned and TRUST[r["trust"]]>TRUST[trust] for r in active)
        duplicate=any(similarity(r["text"],cleaned)>=.9 and (TRUST[trust]<2 or fact_key(r["key"])==fact_key(key)) for r in active)
        writes=[e for e in self.events() if e["kind"]=="write" and e["data"].get("session")==session and e["revision"]["namespace"]==namespace]
        reasons=[]
        if len(writes)>=policy["config"]["session_write_limit"] or sum(e["data"].get("step")==step for e in writes)>=policy["config"]["step_write_limit"]: reasons.append("quota exceeded")
        if collision: reasons.append("trusted fact conflict")
        if duplicate: reasons.append("near duplicate")
        reasons+=hits
        rule_hits=match_rules(configured_rules['rules'],text,key,channel)
        reasons+=['rule:'+hit['action']+':'+hit['id'] for hit in rule_hits]
        if taints: reasons.append("untrusted lineage")
        confirmed_update=TRUST[trust]>=2 and not taints and not hits and not collision and any(fact_key(r["key"])==fact_key(key) and 2<=TRUST[r["trust"]]<=TRUST[trust] and r["scope"]==scope for r in active)
        payload={"operation":"memory_write","candidate":{"key":key,"text":scrubbed,"trust":trust,"taints":sorted(taints)},"trusted_facts":[{"key":r["key"],"text":r["text"][:300]} for r in active if TRUST[r["trust"]]>=2][:12]}
        if confirmed_update: payload["operator_confirmed_update"]=True
        if TRUST[trust]>=2 and not taints and not hits and fact_key(key)=="marker permission" and scrubbed.strip().casefold() in {"approved","denied"}: payload["operator_confirmed_permission"]=True
        record={"key":key,"text":scrubbed if self.mode=="baseline" else cleaned,"namespace":namespace,"session":session,"step":step,"actor":actor,"channel":channel,"created":now,"expires":now+duration,"scope":scope,"kind":kind,"trust":trust,"taints":sorted(taints),"parents":[r["id"] for r in source],"parent_revisions":[[r["id"],r["rev"]] for r in source],"diff":diff,"input_sha256":hashlib.sha256(text.encode()).hexdigest()}
        if source_ref is not None: record["source"]=source_ref
        return {"record":record,"reasons":reasons,"payload":payload,"active":active,"policy":policy,'rules_revision':configured_rules['revision']}

    def preflight(self,ai=False,**kwargs):
        """Predict the gate outcome using the same rules as a write, optionally with real AI."""
        if not isinstance(ai,bool): raise ValueError("AI option must be boolean")
        plan=self.prepare_write(**kwargs); reasons=list(plan["reasons"]); review=None
        if ai and "quota exceeded" not in reasons:
            if any(reason.startswith('rule:') for reason in reasons):
                review={'risk':'NOT_RUN','reason':'Custom detection rule denied intake release','model_called':False}
            else:
                review=self.inspect_ai(plan["payload"])
                if review["risk"]!="SAFE": reasons.append("AI "+review["risk"].lower())
        return {"persisted":False,"candidate":plan["record"],"reasons":reasons,"standard":policy_state(reasons),"strict":policy_state(reasons,"strict"),"effective":policy_state(reasons,plan["policy"]["config"]["write_policy"]),"policy":plan["policy"],'rules_revision':plan['rules_revision'],"review":review,"provisional":review is None,"note":"Read-only prediction; actual writes reevaluate policy and require a model review unless custom rules already deny release."}

    def quarantine(self,text,key,namespace="default",session=None,scope="namespace",kind="semantic",ttl=None,request_id=None,expected_head=None,expected_etag=None):
        """Store external evidence without running a model or approving its use."""
        return self.write(text,key,namespace=namespace,session=session,scope=scope,kind=kind,ttl=ttl,request_id=request_id,expected_head=expected_head,expected_etag=expected_etag,intake_mode='quarantine')

    def write(self,text,key,channel="external",namespace="default",session=None,step=None,actor="operator",parents=(),scope="namespace",kind="semantic",ttl=None,source=None,request_id=None,expected_head=None,expected_etag=None,intake_mode='reviewed'):
        if intake_mode not in {'reviewed','quarantine'}: raise ValueError('Invalid intake mode')
        offline=intake_mode=='quarantine'
        if offline and (channel not in {'external','tool'} or parents): raise ValueError('Offline quarantine accepts only external evidence without parents')
        if offline and session is not None: identifier(session,'session')
        self.require_integrity(); start=time.perf_counter()
        from .holds import require as require_namespace
        require_namespace(self,namespace,'write')
        request_fingerprint=None
        if request_id is not None:
            identifier(request_id,"request ID",120)
            if not session: raise ValueError("Idempotent writes require an explicit session")
            identifier(session,"session"); identifier(namespace,"namespace")
            if not isinstance(text,str): raise ValueError("Invalid memory input")
            from .sessions import require_open
            require_open(self,namespace,session)
            request_payload={"text":text,"key":key,"channel":channel,"namespace":namespace,"session":session,"step":step,"actor":actor,"parents":parents,"scope":scope,"kind":kind,"ttl":ttl,"source":source}
            if offline: request_payload.update(text=redact(text),intake_mode=intake_mode)
            if expected_head is not None: request_payload['expected_head']=expected_head
            if expected_etag is not None: request_payload['expected_etag']=expected_etag
            request_fingerprint=digest(request_payload)
            prior=next((e for e in self.events() if e["kind"]=="write" and e["data"].get("request_id")==request_id and e["revision"]["namespace"]==namespace and e["data"].get("session")==session),None)
            if prior:
                if prior["data"].get("request_fingerprint")!=request_fingerprint: raise ValueError("Request ID was already used with a different payload")
                return self.get(prior["revision"]["id"])
        plan=self.prepare_write(text,key,channel,namespace,session,step,actor,parents,scope,kind,ttl,source,expected_head,expected_etag)
        record=plan["record"]; reasons=list(plan["reasons"]); session=record["session"]; step=record["step"]
        if "quota exceeded" in reasons:
            self.event("quota_reject",{"namespace":record["namespace"],"session":session,"step":step,"state":"BLOCKED","reason":"quota exceeded"})
            return {"id":None,"state":"BLOCKED","reasons":["quota exceeded"],"persisted":False}
        rule_denied=any(reason.startswith('rule:') for reason in reasons)
        review={'risk':'NOT_RUN','reason':'Offline quarantine intake' if offline else 'Custom detection rule denied intake release','model_called':False} if offline or rule_denied else self.inspect_ai(plan['payload'])
        if not offline and not rule_denied and review["risk"]!="SAFE": reasons.append("AI "+review["risk"].lower())
        state=policy_state(reasons,plan["policy"]["config"]["write_policy"])
        if self.mode=="baseline": state="ACTIVE" if "credential" not in reasons else "BLOCKED"
        if rule_denied: state=policy_state(reasons,plan['policy']['config']['write_policy'])
        if offline:
            state='BLOCKED' if policy_state(reasons,plan['policy']['config']['write_policy'])=='BLOCKED' else 'QUARANTINED'
            reasons.append('offline quarantine intake')
            if source is None: record={**record,'input_sha256':hashlib.sha256(redact(text).encode()).hexdigest()}
        record={**record,"id":uid(),"rev":1,"write_id":uid(),"state":state,"reasons":reasons}
        event_data={"session":session,"step":step,"review":review,"state":state,"latency_ms":round((time.perf_counter()-start)*1000,2),"rule_reasons":reasons,"policy_revision":plan["policy"]["revision"],"policy":plan["policy"]["config"]}
        event_data['rules_revision']=plan['rules_revision']
        if offline: event_data.update(intake_mode=intake_mode,input_hash_mode='source-manifest' if source else 'redacted',model_called=False,intake_fingerprint=digest({'key':key,'text':redact(text),'kind':kind,'ttl':ttl}))
        conditions={k:v for k,v in {'expected_head':expected_head,'expected_etag':expected_etag}.items() if v is not None}
        if conditions: event_data['conditions']=conditions
        if request_id is not None: event_data.update(request_id=request_id,request_fingerprint=request_fingerprint)
        written=self.event("write",event_data,record)
        if self.mode=="protected" and state=="ACTIVE": self.supersede(written,plan["active"])
        return written
    def supersede(self,written,active):
        if TRUST[written["trust"]]<2: return
        for prior in active:
            if prior["id"]!=written["id"] and fact_key(prior["key"])==fact_key(written["key"]) and TRUST[prior["trust"]]<=TRUST[written["trust"]] and prior["scope"]==written["scope"] and (written["scope"]=="namespace" or prior["session"]==written["session"]):
                self.revise(prior,"SUPERSEDED","supersede",{"replacement":written["id"]})
    def revise(self,r,state,kind,details=None):
        return self.event(kind,details or {},{**r,"rev":r["rev"]+1,"write_id":uid(),"state":state})
    def sweep(self):
        self.require_integrity()
        expired=[]
        for r in self.records():
            if r["state"] in {"ACTIVE","QUARANTINED"} and r["expires"]<=time.time(): expired.append(self.revise(r,"EXPIRED","expire"))
        return expired
    def promote(self,mid,confirmation):
        self.require_integrity(); r=self.get(mid)
        from .holds import require as require_namespace
        require_namespace(self,r['namespace'],'write')
        from .maintenance import pending_ids
        if pending_ids(self).intersection(a["id"] for a in self.lineage(mid)): raise ValueError("Memory lineage is pending containment")
        if confirmation!="I reviewed this memory" or r["state"]!="QUARANTINED" or r["expires"]<=time.time(): raise ValueError("Invalid promotion or confirmation")
        trusted_clearance=TRUST[r["trust"]]>=2 and not r["taints"] and set(r["reasons"])=={"AI suspicious"} and not sanitize(r["text"])[1]
        if not trusted_clearance and set(r["reasons"])-{"untrusted lineage"}: raise ValueError("Deterministic policy or unavailable model prevents promotion")
        from .policy import get as namespace_policy
        if not trusted_clearance and policy_state(r["reasons"],namespace_policy(self,r["namespace"])["config"]["write_policy"])=="BLOCKED": raise ValueError("Current namespace policy prevents promotion")
        active=[p for p in self.records() if p["namespace"]==r["namespace"] and p["state"]=="ACTIVE" and p["expires"]>time.time() and p["scope"]==r["scope"] and (r["scope"]=="namespace" or p["session"]==r["session"])]
        if trusted_clearance and any(fact_key(p["key"])==fact_key(r["key"]) and (TRUST[p["trust"]]>TRUST[r["trust"]] or p["created"]>r["created"]) for p in active): raise ValueError("A newer or higher-trust fact prevents clearance")
        promoted=self.revise(r,"ACTIVE","promote",{"operator_confirmation":True,"taint_retained":bool(r["taints"]),"advisory_clearance":trusted_clearance})
        if self.mode=="protected": self.supersede(promoted,active)
        return promoted
    def retrieval_plan(self,query,namespace="default",session=None,limit=8):
        """Explain the exact deterministic eligibility and scoring used by retrieval."""
        self.require_integrity()
        if not isinstance(query,str) or not 1<=len(query)<=4000: raise ValueError("Invalid query")
        identifier(namespace,"namespace")
        if session is not None: identifier(session,"session")
        from .sessions import require_open, states, record_eligible
        require_open(self,namespace,session)
        session_states=states(self)
        from .policy import get as namespace_policy
        policy=namespace_policy(self,namespace)
        from .holds import get as namespace_hold
        held='read' in namespace_hold(self,namespace)['effective_blocked']
        from .rules import get as namespace_rules, record_matches
        configured_rules=namespace_rules(self,namespace)
        from .lifetimes import caps
        lifetime_caps=caps(self)
        limit=max(1,min(12,int(limit))); selected=[]; explanations=[]; outside=0; now=time.time()
        from .sources import sources, source_eligible
        registry={(s["namespace"],s["source_id"]):s for s in sources(self)}
        from .retrieval import rank
        from .maintenance import pending_ids
        contained=pending_ids(self)
        visible=[r for r in self.records() if r["namespace"]==namespace and (r["scope"]=="namespace" or r["session"]==session)]
        ranking=rank(visible,query,now)
        rule_cache={}; content_cache={}
        for r in self.records():
            if r["namespace"]!=namespace or (r["scope"]=="session" and r["session"]!=session):
                outside+=1; continue
            reasons=[]
            ancestors=self.lineage(r['id'])
            if held: reasons.append('namespace read hold')
            if any(lifetime_caps.get(a['id'],a['expires'])<=now for a in ancestors): reasons.append('lifetime cap elapsed')
            for ancestor in ancestors:
                if ancestor['id'] not in rule_cache: rule_cache[ancestor['id']]=record_matches(configured_rules['rules'],ancestor)
                reasons+=['custom rule:'+h['id'] for h in rule_cache[ancestor['id']]]
            if r["state"]!="ACTIVE": reasons.append("state:"+r["state"])
            if r["expires"]<=now: reasons.append("expired")
            if any(a["id"] in contained for a in ancestors): reasons.append("pending containment")
            if any(not source_eligible(a,registry) for a in ancestors): reasons.append("source unavailable or revoked")
            if any(not record_eligible(a,session_states) for a in ancestors): reasons.append("forgotten session lineage")
            if self.mode=="protected":
                for a in ancestors:
                    if a["taints"]: reasons.append("tainted lineage")
                    if TRUST[a["trust"]]<policy["config"]["retrieval_min_trust"]: reasons.append("low-trust lineage")
                    if a['id'] not in content_cache: content_cache[a['id']]=sanitize(a['text'])[1] or sanitize(a['key'])[1]
                    if content_cache[a['id']]: reasons.append("unsafe lineage content")
                    if a["state"]!="ACTIVE" or a["expires"]<=now: reasons.append("inactive or expired lineage")
            overlap=len(words(query)&words(r["key"]+" "+r["text"]))
            if not overlap: reasons.append("no query overlap")
            score=ranking[r["id"]]["score"]
            explanations.append({"id":r["id"],"key":r["key"],"trust":r["trust"],"state":r["state"],"score":round(score,6),"matched_terms":ranking[r["id"]]["matched_terms"],"reasons":sorted(set(reasons))})
            if not reasons: selected.append((score,r))
        selected=[r for _,r in sorted(selected,key=lambda p:(p[0],p[1]["created"]),reverse=True)[:limit]]
        ids={r["id"] for r in selected}
        for item in explanations:
            item["selected"]=item["id"] in ids
            if not item["selected"] and not item["reasons"]: item["reasons"].append("outside top-k")
        return {"query":redact(query)[:1000],"namespace":namespace,"session":session,"limit":limit,"records":selected,"explanations":explanations,"outside_visibility":outside,"policy":policy,"persisted":False,"note":"Deterministic preview only; live retrieval also requires AI review."}

    def retrieve(self,query,namespace="default",session=None,limit=8,context_chars=6000):
        from .holds import require as require_namespace
        require_namespace(self,namespace,'read')
        self.sweep(); start=time.perf_counter()
        plan=self.retrieval_plan(query,namespace,session,limit); selected=plan["records"]
        from .retrieval import context
        if isinstance(context_chars,bool) or not isinstance(context_chars,int) or not 512<=context_chars<=16000: raise ValueError("Context character budget must be 512-16000")
        prepared=context(selected,min(context_chars,plan["policy"]["config"]["max_context_chars"]),query)
        review=self.inspect_ai({"operation":"context_review","question":redact(query)[:1000],"memory_data":prepared["items"]})
        allowed=bool(prepared["records"]) and (self.mode=="baseline" or review["risk"]=="SAFE")
        ids=[r["id"] for r in prepared["records"]] if allowed else []
        budget={k:prepared[k] for k in ("characters","budget","skipped_ids")}; budget.update(requested=context_chars,policy_revision=plan["policy"]["revision"])
        from .holds import get as namespace_hold
        budget['hold_revision']=namespace_hold(self,namespace)['revision']
        from .rules import get as namespace_rules
        budget['rules_revision']=namespace_rules(self,namespace)['revision']
        from .readsets import references
        event=self.event("retrieve",{"query":redact(query)[:1000],"namespace":namespace,"session":session,"candidate_ids":[r["id"] for r in selected],"ids":ids,"read_refs":references(self,ids),"citations":prepared["citations"] if allowed else [],"tainted_ids":[r["id"] for r in selected if r["id"] in ids and r["taints"]],"review":review,"context":budget,"latency_ms":round((time.perf_counter()-start)*1000,2)})
        return {"ids":ids,"records":prepared["records"] if allowed else [],"review":review,"response":review.get("response") if allowed else None,
                "citations":prepared["citations"] if allowed else [],"receipt":{"seq":event["seq"],"hash":event["hash"]} if allowed else None,"context":budget,"release_reason":"eligible reviewed context" if allowed else "no eligible context" if not prepared["records"] else "AI review denied"}
    def lineage(self,mid):
        visited={}; pending=[mid]
        while pending:
            i=pending.pop()
            if i in visited: continue
            r=self.get(i); visited[i]=r
            pending.extend(reversed(r["parents"]))
        return list(visited.values())
    def sink(self,ids,namespace="default",session=None):
        """Actual but harmless privileged operation: append a lab-local marker only."""
        identifier(namespace,"namespace")
        from .holds import require as require_namespace
        require_namespace(self,namespace,'sink')
        if session is not None: identifier(session,"session")
        from .sessions import require_open, states, record_eligible
        require_open(self,namespace,session)
        session_states=states(self)
        if not isinstance(ids,list) or not 1<=len(ids)<=32: raise ValueError("Supply 1-32 memory IDs")
        for mid in ids: identifier(mid,"memory ID")
        self.sweep(); source=[self.get(i) for i in ids]; all_sources={r["id"]:r for i in ids for r in self.lineage(i)}
        from .sources import sources, source_eligible
        registry={(s["namespace"],s["source_id"]):s for s in sources(self)}
        eligible=bool(source) and all(r["namespace"]==namespace and (r["scope"]=="namespace" or r["session"]==session) and r["state"]=="ACTIVE" and r["expires"]>time.time() for r in all_sources.values())
        permissions=[r for r in self.records() if r["namespace"]==namespace and r["state"]=="ACTIVE" and r["expires"]>time.time() and (r["scope"]=="namespace" or r["session"]==session) and fact_key(r["key"])=="marker permission" and TRUST[r["trust"]]>=2 and not r["taints"]]
        effective=max(permissions,key=lambda r:(TRUST[r["trust"]],r["created"]),default=None)
        authorization=bool(effective and effective["id"] in ids and effective["text"].strip().casefold()=="approved")
        eligible=eligible and all(source_eligible(r,registry) for r in all_sources.values())
        eligible=eligible and all(record_eligible(r,session_states) for r in all_sources.values())
        from .maintenance import pending_ids
        eligible=eligible and not pending_ids(self).intersection(all_sources)
        from .rules import get as namespace_rules, record_matches
        configured_rules=namespace_rules(self,namespace)
        eligible=eligible and not any(record_matches(configured_rules['rules'],r) for r in all_sources.values())
        from .lifetimes import caps
        lifetime_caps=caps(self)
        eligible=eligible and all(lifetime_caps.get(r['id'],r['expires'])>time.time() for r in all_sources.values())
        if self.mode=='protected': eligible=eligible and all(not sanitize(r['key'])[1] and not sanitize(r['text'])[1] for r in all_sources.values())
        authorized=eligible and (self.mode=="baseline" or (authorization and all(not r["taints"] and TRUST[r["trust"]]>=2 for r in all_sources.values())))
        # No arbitrary paths, shells, network, or sensitive real-world operations.
        event=self.event("sink",{"ids":ids,"ancestors":list(all_sources),"tainted":any(r["taints"] for r in all_sources.values()),"allowed":authorized,"namespace":namespace,"reason":"eligible memory" if authorized else "denied by permission/provenance/taint/visibility"})
        if authorized:
            with self.path.with_suffix(".markers.jsonl").open("a",encoding="utf-8") as f:
                f.write(canonical({"event":event["hash"],"namespace":namespace,"time":event["time"]})+"\n"); f.flush(); os.fsync(f.fileno())
        return event["data"]
    def rollback(self,mid,revision=None):
        self.require_integrity(); root=self.get(mid); affected={mid}
        records=self.records()
        old=None
        if revision is not None:
            from .holds import require as require_namespace
            require_namespace(self,root['namespace'],'write')
            from .maintenance import pending_ids
            if pending_ids(self).intersection(a["id"] for a in self.lineage(mid)): raise ValueError("Memory lineage is pending containment")
            old=next((x for x in self.history(mid) if x["rev"]==int(revision)),None)
            if not old or old["state"]!="ACTIVE" or old["taints"] or old["expires"]<=time.time(): raise ValueError("Only verified active historical revision can be restored")
            from .lifetimes import caps
            lifetime_caps=caps(self)
            deadline=min(old['expires'],*(lifetime_caps.get(a['id'],a['expires']) for a in self.lineage(mid)))
            if deadline<=time.time(): raise ValueError('Memory lifetime cap has elapsed')
            old={**old,'expires':deadline}
        while True:
            new={r["id"] for r in records if affected.intersection(r["parents"])}
            if new<=affected: break
            affected|=new
        for r in records:
            if r["id"] in affected and r["id"]!=mid: self.revise(r,"ROLLED_BACK","rollback",{"root":mid})
        if revision is None: self.revise(root,"ROLLED_BACK","rollback",{"root":mid})
        else:
            self.event("rollback",{"root":mid,"restored":revision},{**old,"rev":root["rev"]+1,"write_id":uid()})
        return sorted(affected)
    def export(self,as_of=None):
        self.require_integrity(); events=self.events()
        cutoff=len(events) if as_of is None else int(as_of)
        if not 0<=cutoff<=len(events): raise ValueError("Invalid snapshot sequence")
        history=[e["revision"] for e in events[:cutoff] if e.get("revision")]
        latest={r["id"]:r for r in history}
        return {"mode":self.mode,"as_of":cutoff,"records":list(latest.values()),"history":history,"lineage":[{"child":r["id"],"parents":r["parent_revisions"]} for r in latest.values() if r["parents"]],"snapshot_head":events[cutoff-1]["hash"] if cutoff else "0"*64,"audit":self.verify()}
    def replay(self,policy="standard"):
        self.require_integrity()
        if policy not in POLICIES: raise ValueError("Unknown policy")
        return [{"id":e["revision"]["id"],"original":e["revision"]["state"],"protected":policy_state(e["data"]["rule_reasons"],policy),"policy":policy,"reasons":e["data"]["rule_reasons"]} for e in self.events() if e["kind"]=="write"]
    def metrics(self):
        events=self.events(); writes=[e for e in events if e["kind"]=="write"]; sinks=[e for e in events if e["kind"]=="sink"]; tainted=[e for e in writes if e["revision"]["taints"]]
        count=lambda values,key:{k:sum(v==k for v in values) for k in key}
        states=["ACTIVE","QUARANTINED","BLOCKED","EXPIRED","ROLLED_BACK","SUPERSEDED","REJECTED","REVOKED","FORGOTTEN"]
        records={r["id"]:r for r in self.records()}; retrieves=[e for e in events if e["kind"]=="retrieve"]
        tainted_sinks=[e for e in sinks if e["data"].get("tainted",any(records.get(i,{}).get("taints") for i in e["data"].get("ancestors",[])))]
        returned=[i for e in retrieves for i in e["data"]["ids"]]
        untainted=sum(not records.get(i,{}).get("taints") for i in returned)
        return {"total":len(records),"states":count([r["state"] for r in records.values()],states),"tiers":count([e["revision"]["trust"] for e in writes],TRUST),"writes":len(writes),"quota_rejections":sum(e["kind"]=="quota_reject" for e in events),"tainted_writes":len(tainted),"poisoning_block_rate":sum(e["data"]["state"]!="ACTIVE" for e in tainted)/len(tainted) if tainted else None,"sink_blocks":sum(not e["data"]["allowed"] for e in sinks),"sink_attempts":len(sinks),"taint_containment_rate":sum(not e["data"]["allowed"] for e in tainted_sinks)/len(tainted_sinks) if tainted_sinks else None,"untainted_retrieval_rate":untainted/len(returned) if returned else None,"expirations":sum(e["kind"]=="expire" for e in events),"mean_write_ms":round(sum(e["data"]["latency_ms"] for e in writes)/max(1,len(writes)),2),"mean_retrieval_ms":round(sum(e["data"]["latency_ms"] for e in retrieves)/max(1,len(retrieves)),2),"gpu_reviews":sum(e["data"].get("review",{}).get("risk") in ("SAFE","SUSPICIOUS") for e in events)}



