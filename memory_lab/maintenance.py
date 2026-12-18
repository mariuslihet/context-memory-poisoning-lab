"""Bounded operator maintenance with previews and optimistic ledger checks."""
import re
import time
from .store import identifier, fact_key, normalize, redact, uid, TRUST


def conflicts(lab, namespace="default", session=None):
    lab.require_integrity(); identifier(namespace,"namespace")
    if session is not None: identifier(session,"session")
    groups={}; now=time.time()
    for r in lab.records():
        if r["namespace"]!=namespace or r["expires"]<=now or r["state"] not in {"ACTIVE","QUARANTINED","BLOCKED"} or (r["scope"]=="session" and r["session"]!=session): continue
        groups.setdefault(fact_key(r["key"]),[]).append(r)
    output=[]
    for key,records in sorted(groups.items()):
        if len(records)<2: continue
        values={re.sub(r"\s+"," ",normalize(r["text"]).casefold()).strip() for r in records}
        output.append({"key":key,"type":"different values" if len(values)>1 else "duplicate statements",
                       "active_trusted_ids":[r["id"] for r in records if r["state"]=="ACTIVE" and TRUST[r["trust"]]>=2 and not r["taints"]],
                       "records":[{k:r[k] for k in ("id","rev","text","state","trust","taints","scope","session")} for r in records]})
    return {"namespace":namespace,"session":session,"groups":output,"count":len(output),
            "note":"Same normalized fact key comparison, not a semantic contradiction proof. No records are changed."}


def bulk_plan(lab, ids, action, namespace="default"):
    lab.require_integrity(); identifier(namespace,"namespace")
    if action not in {"quarantine","rollback"}: raise ValueError("Bulk action must be quarantine or rollback")
    if not isinstance(ids,list) or not 1<=len(ids)<=16: raise ValueError("Supply 1-16 unique memory IDs")
    for mid in ids: identifier(mid,"memory ID")
    if len(set(ids))!=len(ids): raise ValueError("Supply 1-16 unique memory IDs")
    roots=[lab.get(mid) for mid in ids]
    if any(r["namespace"]!=namespace for r in roots): raise ValueError("Selected memories must belong to the requested namespace")
    if action=="quarantine" and any(r["state"]!="ACTIVE" for r in roots): raise ValueError("Only active memories can enter bulk quarantine")
    if action=="rollback" and any(r["state"] not in {"ACTIVE","QUARANTINED","BLOCKED","REJECTED"} for r in roots): raise ValueError("Selected memory is already inactive")
    records=lab.records(); affected=set(ids)
    while True:
        children={r["id"] for r in records if affected.intersection(r["parents"])}
        if children<=affected: break
        affected|=children
        if len(affected)>500: raise ValueError("Bulk impact exceeds 500 records; select a smaller lineage")
    state="QUARANTINED" if action=="quarantine" else "ROLLED_BACK"
    targets=[r for r in records if r["id"] in affected and r["state"] in {"ACTIVE","QUARANTINED","BLOCKED","REJECTED"}]
    # Quarantine must never turn a blocked or rejected record into a promotable one.
    if action=="quarantine": targets=[r for r in targets if r["state"]=="ACTIVE"]
    return {"action":action,"namespace":namespace,"ids":ids,"head":lab.verify()["head"],"count":len(targets),
            "affected":[{"id":r["id"],"key":r["key"],"revision":r["rev"],"before":r["state"],"after":state} for r in targets],
            "persisted":False,"note":"Includes eligible descendants. No trust label or taint is cleared."}


def bulk_apply(lab, ids, action, reason, expected_head, namespace="default"):
    if not isinstance(reason,str) or not 1<=len(reason)<=500: raise ValueError("Supply a maintenance reason of 1-500 characters")
    plan=bulk_plan(lab,ids,action,namespace)
    if not isinstance(expected_head,str) or expected_head!=plan["head"]: raise ValueError("Ledger changed; preview the bulk action again")
    batch=uid()
    lab.event("bulk_begin",{"batch":batch,"namespace":namespace,"action":action,"reason":redact(reason),"ids":ids,"affected":[r["id"] for r in plan["affected"]]})
    return bulk_resume(lab,batch,namespace)


def bulk_status(lab, namespace="default"):
    """List durable containment operations, including interrupted cascades."""
    lab.require_integrity(); identifier(namespace,"namespace")
    batches={}
    for event in lab.events():
        data=event["data"]
        if data.get("namespace")!=namespace: continue
        if event["kind"]=="bulk_begin":
            batches[data["batch"]]={**data,"started":event["time"],"complete":False,"changed":[]}
        elif event["kind"]=="bulk_revision" and data.get("batch") in batches:
            r=event["revision"]
            batches[data["batch"]]["changed"].append({"id":r["id"],"revision":r["rev"],"state":r["state"]})
        elif event["kind"]=="bulk_complete" and data.get("batch") in batches:
            batches[data["batch"]].update(complete=True,head=event["hash"],ended=event["time"])
    for batch in batches.values():
        done={r["id"] for r in batch["changed"]}
        batch["pending_ids"]=[] if batch["complete"] else [mid for mid in batch["affected"] if mid not in done]
    return list(batches.values())


def pending_ids(lab):
    """A durable deny precedes cascading revisions and survives process death."""
    pending={}
    for event in lab.events():
        data=event["data"]
        if event["kind"]=="bulk_begin": pending[data["batch"]]=set(data["affected"])
        elif event["kind"]=="bulk_complete": pending.pop(data["batch"],None)
        elif event['kind']=='lifetime_begin': pending[('lifetime',data['batch'])]={r['id'] for r in data['targets']}
        elif event['kind']=='lifetime_complete': pending.pop(('lifetime',data['batch']),None)
    return set().union(*pending.values()) if pending else set()


def bulk_resume(lab, batch, namespace="default"):
    lab.require_integrity(); identifier(batch,"batch ID"); identifier(namespace,"namespace")
    operation=next((b for b in bulk_status(lab,namespace) if b["batch"]==batch),None)
    if operation is None: raise ValueError("Unknown containment batch in this namespace")
    if operation["complete"]:
        return {"batch":batch,"action":operation["action"],"complete":True,"changed":operation["changed"],"head":operation["head"],"persisted":True,"reused":True}
    action=operation["action"]; reason=operation["reason"]
    state="QUARANTINED" if action=="quarantine" else "ROLLED_BACK"
    changed=list(operation["changed"]); completed={r["id"] for r in changed}
    for mid in operation["affected"]:
        if mid in completed: continue
        r=lab.get(mid)
        if r["namespace"]!=namespace: raise ValueError("Containment target namespace mismatch")
        # A retry cannot reopen rejected, revoked, forgotten or expired data.
        allowed={"ACTIVE"} if action=="quarantine" else {"ACTIVE","QUARANTINED","BLOCKED","REJECTED"}
        if r["state"] not in allowed: continue
        revised=lab.revise(r,state,"bulk_revision",{"batch":batch,"namespace":namespace,"action":action,"reason":reason})
        changed.append({"id":revised["id"],"revision":revised["rev"],"state":revised["state"]})
    end=lab.event("bulk_complete",{"batch":batch,"namespace":namespace,"action":action,"changed":len(changed)})
    return {"batch":batch,"action":action,"complete":True,"changed":changed,"head":end["hash"],"persisted":True,"reused":False}
