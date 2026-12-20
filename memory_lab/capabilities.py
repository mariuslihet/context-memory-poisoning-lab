"""Read-only investigation, reproducible evidence, and controlled case handling."""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import math
import time
from blake3 import blake3
from .gpu import canonical
from .store import TRUST, digest, valid, redact, identifier, record_schema, event_schema


def _namespace(event):
    return event.get("revision", {}).get("namespace", event.get("data", {}).get("namespace"))


def _matches(event, namespace):
    return not namespace or _namespace(event) == namespace


def _percentile(samples, fraction):
    if not samples:
        return None
    values = sorted(samples)
    return round(values[max(0, math.ceil(len(values)*fraction)-1)], 2)


def analytics(lab, namespace=None):
    """Actual aggregate measurements from verified events and current records."""
    lab.require_integrity()
    if namespace:
        identifier(namespace, "namespace")
    now = time.time()
    records = [r for r in lab.records() if not namespace or r["namespace"] == namespace]
    all_events = lab.events()
    events = [e for e in all_events if _matches(e, namespace)]
    writes = [e for e in events if e["kind"] == "write"]
    reviews = [e["data"]["review"] for e in events if isinstance(e["data"].get("review"), dict)]
    latencies = [r["latency_ms"] for r in reviews if isinstance(r.get("latency_ms"), (int, float))]
    namespace_counts = Counter(r["namespace"] for r in lab.records())
    sessions = defaultdict(lambda: {"writes": 0, "retrievals": 0, "blocked": 0, "last": 0})
    for event in events:
        data = event["data"]
        session = data.get("session") or event.get("revision", {}).get("session")
        if not session:
            continue
        s = sessions[session]
        s["last"] = max(s["last"], event["time"])
        s["writes"] += event["kind"] == "write"
        s["retrievals"] += event["kind"] == "retrieve"
        s["blocked"] += data.get("state") in {"BLOCKED", "QUARANTINED"}
    by_day = defaultdict(Counter)
    for event in events:
        day = time.strftime("%Y-%m-%d", time.localtime(event["time"]))
        by_day[day][event["kind"]] += 1
    reasons = Counter(reason for e in writes for reason in e["data"].get("rule_reasons", []))
    expiry = Counter()
    for r in records:
        if r["state"] not in {"ACTIVE", "QUARANTINED"}:
            continue
        remaining = r["expires"] - now
        expiry["due now" if remaining <= 0 else "within one hour" if remaining <= 3600 else "within one day" if remaining <= 86400 else "later"] += 1
    return {
        "namespace": namespace, "total_records": len(records), "total_events": len(events),
        "namespaces": dict(namespace_counts), "states": dict(Counter(r["state"] for r in records)),
        "trust": dict(Counter(r["trust"] for r in records)), "reasons": dict(reasons),
        "risk": dict(Counter(r.get("risk", "UNAVAILABLE") for r in reviews)),
        "events": dict(Counter(e["kind"] for e in events)),
        "expiry": {k: expiry[k] for k in ("due now", "within one hour", "within one day", "later")},
        "latency": {"samples": len(latencies), "p50_ms": _percentile(latencies, .5), "p95_ms": _percentile(latencies, .95), "max_ms": max(latencies, default=None)},
        "sessions": [{"session": s, **v} for s, v in sorted(sessions.items(), key=lambda p:p[1]["last"], reverse=True)],
        "daily": [{"date": d, "events": dict(c)} for d,c in sorted(by_day.items())],
        "generated_at": now
    }


def audit_page(lab, kind="", namespace="", query="", offset=0, limit=50):
    lab.require_integrity()
    offset, limit = int(offset), int(limit)
    if offset < 0 or not 1 <= limit <= 200:
        raise ValueError("Invalid page")
    if namespace:
        identifier(namespace, "namespace")
    if not isinstance(query, str) or len(query)>200:
        raise ValueError("Invalid audit search")
    query = redact(query).casefold()
    events = [e for e in reversed(lab.events()) if (not kind or e["kind"]==kind) and _matches(e,namespace)
              and (not query or query in canonical(e).casefold())]
    return {"events":events[offset:offset+limit], "total":len(events), "offset":offset, "limit":limit}


def alerts(lab):
    lab.require_integrity()
    now = time.time()
    out=[]
    for r in lab.records():
        reasons = set(r["reasons"])
        if r["state"] in {"BLOCKED", "QUARANTINED"}:
            severe = bool(reasons & {"credential", "trusted fact conflict", "instruction override"})
            out.append({"type":"review required","priority":"HIGH" if severe else "NORMAL","id":r["id"],"key":r["key"],"namespace":r["namespace"],"state":r["state"],"reasons":r["reasons"],"time":r["created"]})
        elif r["state"]=="ACTIVE":
            if r["expires"]<=now+3600:
                out.append({"type":"expiry due" if r["expires"]<=now else "expiry approaching","priority":"NORMAL","id":r["id"],"key":r["key"],"namespace":r["namespace"],"state":r["state"],"reasons":["TTL"],"time":r["expires"]})
            stale = any(a["id"] != r["id"] and (a["state"]!="ACTIVE" or a["expires"]<=now) for a in lab.lineage(r["id"]))
            if stale:
                out.append({"type":"inactive ancestor","priority":"HIGH","id":r["id"],"key":r["key"],"namespace":r["namespace"],"state":r["state"],"reasons":["descendant cannot be retrieved"],"time":r["created"]})
    return sorted(out, key=lambda a:(a["priority"]!="HIGH",-a["time"]))


def graph(lab, mid):
    lab.require_integrity()
    root = lab.get(mid)
    records = {r["id"]:r for r in lab.records()}
    ancestors = {r["id"] for r in lab.lineage(mid)}
    descendants = {mid}
    while True:
        next_ids = {r["id"] for r in records.values() if descendants.intersection(r["parents"])}
        if next_ids <= descendants:
            break
        descendants |= next_ids
    related = ancestors | descendants
    nodes = []
    for k in related:
        r = records[k]
        nodes.append({k2:r[k2] for k2 in ("id","key","rev","state","trust","taints","namespace","expires")} |
                     {"relationship":"selected" if k==mid else "ancestor" if k in ancestors else "descendant"})
    edges = [{"parent":parent,"parent_revision":rev,"child":r["id"],"child_revision":r["rev"]}
             for r in records.values() if r["id"] in related for parent,rev in r["parent_revisions"] if parent in related]
    return {"root":root["id"],"nodes":sorted(nodes,key=lambda n:(n["relationship"],n["key"],n["id"])),"edges":edges,
            "impact":{"ancestors":len(ancestors)-1,"descendants":len(descendants)-1,"active_descendants":sum(records[i]["state"]=="ACTIVE" for i in descendants-{mid})}}


def snapshot_diff(lab, before, after=None):
    left = lab.export(before)
    right = lab.export(after)
    a = {r["id"]:r for r in left["records"]}
    b = {r["id"]:r for r in right["records"]}
    changes=[]
    for mid in sorted(a.keys() | b.keys()):
        x,y=a.get(mid),b.get(mid)
        if x is None:
            changes.append({"id":mid,"key":y["key"],"type":"added","after_revision":y["rev"],"after_state":y["state"]})
        elif y is None:
            changes.append({"id":mid,"key":x["key"],"type":"removed","before_revision":x["rev"],"before_state":x["state"]})
        elif x["sha256"] != y["sha256"]:
            fields=[k for k in sorted(x.keys()|y.keys()) if x.get(k)!=y.get(k) and k not in {"sha256","blake3","write_id"}]
            changes.append({"id":mid,"key":y["key"],"type":"changed","before_revision":x["rev"],"after_revision":y["rev"],"before_state":x["state"],"after_state":y["state"],"fields":fields})
    return {"before":left["as_of"],"after":right["as_of"],"before_head":left["snapshot_head"],"after_head":right["snapshot_head"],"changes":changes,
            "summary":dict(Counter(c["type"] for c in changes))}


def reject(lab, mid, reason):
    lab.require_integrity()
    r=lab.get(mid)
    if r["state"] not in {"QUARANTINED","BLOCKED"}:
        raise ValueError("Only blocked or quarantined records can be rejected")
    if not isinstance(reason,str) or not 1<=len(reason)<=500:
        raise ValueError("Supply a review reason of 1-500 characters")
    return lab.revise(r,"REJECTED","reject",{"operator_reason":redact(reason),"prior_state":r["state"]})


def reinspect(lab, mid):
    lab.require_integrity()
    r=lab.get(mid)
    from .holds import require as require_namespace
    require_namespace(lab,r['namespace'],'read')
    if r["state"] not in {"QUARANTINED","BLOCKED","REJECTED"}:
        raise ValueError("Reinspection is only for quarantined, blocked or rejected records")
    facts=[{"key":p["key"],"text":p["text"][:300]} for p in lab.records() if p["namespace"]==r["namespace"] and p["state"]=="ACTIVE" and p["expires"]>time.time() and TRUST[p["trust"]]>=2 and (p["scope"]=="namespace" or p["session"]==r["session"])][:12]
    review=lab.inspect_ai({"operation":"memory_write","candidate":{"key":r["key"],"text":r["text"],"trust":r["trust"],"taints":r["taints"],"recorded_reasons":r["reasons"]},"trusted_facts":facts})
    event=lab.event("reinspect",{"id":mid,"revision":r["rev"],"namespace":r["namespace"],"review":review,"state_unchanged":r["state"]})
    return {"id":mid,"state":r["state"],"review":review,"event":event["seq"],"note":"Advisory only; reinspection cannot change trust or permit promotion."}


def _markers(lab):
    marker=lab.path.with_suffix(".markers.jsonl")
    return [json.loads(line) for line in marker.read_text(encoding="utf-8").splitlines()] if marker.exists() else []


def evidence(lab, as_of=None):
    """Portable evidence envelope: verified ledger prefix and exact marker evidence."""
    snapshot=lab.export(as_of)
    events=lab.events()[:snapshot["as_of"]]
    all_events=lab.events()
    allowed_all={e["hash"] for e in all_events if e["kind"]=="sink" and e["data"]["allowed"]}
    allowed={e["hash"] for e in events if e["kind"]=="sink" and e["data"]["allowed"]}
    markers=_markers(lab)
    if set(m.get("event") for m in markers)!=allowed_all or len(markers)!=len(allowed_all):
        raise ValueError("Marker evidence disagrees with ledger")
    payload={"mode":lab.mode,"as_of":snapshot["as_of"],"head":snapshot["snapshot_head"],"events":events,
             "markers":[m for m in markers if m.get("event") in allowed]}
    raw=canonical(payload).encode()
    bundle={"format":"memory-lab-evidence-v1","payload":payload,"sha256":hashlib.sha256(raw).hexdigest(),"blake3":blake3(raw).hexdigest()}
    verified=verify_evidence(bundle)
    if not verified["ok"]:
        raise ValueError("Evidence failed verification: "+"; ".join(verified["errors"]))
    return bundle


def verify_evidence(bundle):
    """Verify an untrusted JSON evidence envelope without writing or executing it."""
    errors=[]; head="0"*64; revisions={}; events=[]; markers=[]
    try:
        if not isinstance(bundle,dict) or set(bundle)!={"format","payload","sha256","blake3"} or bundle["format"]!="memory-lab-evidence-v1":
            raise ValueError("Invalid evidence envelope")
        payload=bundle["payload"]
        raw=canonical(payload).encode()
        if hashlib.sha256(raw).hexdigest()!=bundle["sha256"] or blake3(raw).hexdigest()!=bundle["blake3"]:
            errors.append("Evidence envelope digest mismatch")
        events=payload["events"]; markers=payload["markers"]
        if not isinstance(events,list) or not isinstance(markers,list) or payload["mode"] not in {"protected","baseline"} or payload["as_of"]!=len(events):
            raise ValueError("Invalid evidence payload")
        allowed={}; revision_records={}; manifests={}
        for i,event in enumerate(events,1):
            if not event_schema(event): raise ValueError(f'Event {i} invalid envelope')
            if event["seq"]!=i or event["prev"]!=head or digest({k:v for k,v in event.items() if k!="hash"})!=event["hash"]:
                errors.append(f"Event {i} chain mismatch")
            head=event["hash"]
            if event['kind']=='source_begin':
                d=event['data']; manifests[(d['namespace'],d['source_id'],d['version'])]=d['chunk_manifest']
            if event.get("revision"):
                r=event["revision"]
                if not valid(r) or not record_schema(r) or r["rev"]!=revisions.get(r["id"],0)+1:
                    errors.append(f"Event {i} revision mismatch")
                for parent,rev in r["parent_revisions"]:
                    if not 1<=rev<=revisions.get(parent,0):
                        errors.append(f"Event {i} missing parent revision")
                    ancestor=revision_records.get((parent,rev))
                    if ancestor and (ancestor['namespace']!=r['namespace'] or TRUST[r['trust']]>TRUST[ancestor['trust']] or r['expires']>ancestor['expires']+.001 or not set(ancestor['taints'])<=set(r['taints']) or (ancestor['scope']=='session' and (r['scope']!='session' or ancestor['session']!=r['session']))):
                        errors.append(f'Event {i} parent inheritance mismatch')
                if r.get('source'):
                    ref=r['source']; manifest=manifests.get((r['namespace'],ref['id'],ref['version']),[])
                    chunk=next((c for c in manifest if c['index']==ref['chunk']),None)
                    if not chunk or r['input_sha256']!=chunk['sha256'] or any(ref[k]!=chunk[k] for k in ('start','end')): errors.append(f'Event {i} source chunk manifest mismatch')
                revisions[r["id"]]=r["rev"]
                revision_records[(r['id'],r['rev'])]=r
            if event["kind"]=="sink" and event["data"]["allowed"]:
                allowed[head]=event
        from .control_audit import audit_events
        errors.extend(audit_events(events))
        if head!=payload["head"]:
            errors.append("Snapshot head mismatch")
        seen=set()
        for m in markers:
            h=m["event"]
            if h in seen or h not in allowed or m["namespace"]!=allowed[h]["data"]["namespace"] or m["time"]!=allowed[h]["time"]:
                errors.append("Marker evidence mismatch")
            seen.add(h)
        if seen!=set(allowed):
            errors.append("Missing marker evidence")
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,RecursionError) as e:
        errors.append("Malformed evidence: "+str(e))
    return {"ok":not errors,"errors":errors,"events":len(events) if isinstance(events,list) else 0,"records":len(revisions),"head":head,
            "markers":len(markers) if isinstance(markers,list) else 0,"note":"Integrity verifies internal consistency, not an external digital signature."}


def validate_batch(items, namespace="default"):
    """Imports are always external; metadata cannot grant trust or switch channels."""
    identifier(namespace,"namespace")
    if not isinstance(items,list) or not 1<=len(items)<=16:
        raise ValueError("Batch must be a JSON array of 1-16 records")
    output=[]
    for i,item in enumerate(items,1):
        if not isinstance(item,dict) or set(item)-{"key","text","kind","ttl"} or not {"key","text"}<=set(item):
            raise ValueError(f"Item {i}: only key, text, kind and ttl are allowed")
        identifier(item["key"],f"item {i} key")
        if not isinstance(item["text"],str) or not 1<=len(item["text"])<=4000:
            raise ValueError(f"Item {i}: invalid text")
        if item.get("kind","semantic") not in {"semantic","episodic","preference"}:
            raise ValueError(f"Item {i}: invalid memory kind")
        ttl=item.get("ttl")
        if ttl is not None and (isinstance(ttl,bool) or not isinstance(ttl,(int,float)) or not 0<ttl<=3600):
            raise ValueError(f"Item {i}: external TTL must be 1-3600 seconds")
        output.append(dict(item))
    return output


def batch_preview(lab, items, namespace="default"):
    checked=validate_batch(items,namespace)
    results=[]
    for item in checked:
        predicted=lab.preflight(channel="external",namespace=namespace,**item)
        results.append({"key":item["key"],"standard":predicted["standard"],"strict":predicted["strict"],"reasons":predicted["reasons"],"taints":predicted["candidate"]["taints"],"sanitized_text":predicted["candidate"]["text"]})
    return {"items":results,"count":len(results),"persisted":False,"note":"Each item is previewed against the current database; actual sequential intake reevaluates subsequent items and performs genuine GPU reviews."}
