"""Persistent session boundaries and reversible forgetting with lineage denial."""
import time
from .store import identifier, uid, redact, operator_reason


def states(lab):
    result = {}
    for event in lab.events():
        if event["kind"] not in {"session_open", "session_close", "session_forget"}:
            continue
        data = event["data"]
        key = (data["namespace"], data["session"])
        item = result.setdefault(key, {"namespace": key[0], "session": key[1], "status": "OPEN", "title": ""})
        if event["kind"] == "session_open":
            item.update(title=data["title"], opened=event["time"])
        elif event["kind"] == "session_close":
            item.update(status="CLOSED", closed=event["time"])
        else:
            item.update(status="FORGOTTEN", forgotten=event["time"])
    return result


def require_open(lab, namespace, session):
    if session is None:
        return
    state = states(lab).get((namespace, session))
    if state and state["status"] != "OPEN":
        raise ValueError("Session is "+state["status"].lower()+"; start a new session")


def record_eligible(record, session_states):
    state = session_states.get((record["namespace"], record["session"]))
    return not state or state["status"] != "FORGOTTEN"


def open_session(lab, namespace="default", session=None, title="Session"):
    lab.require_integrity(); identifier(namespace, "namespace"); identifier(title, "session title", 100)
    session = identifier(session or uid(), "session")
    existing = states(lab).get((namespace, session))
    if existing:
        require_open(lab, namespace, session)
        if existing["title"] != title:
            raise ValueError("Session already exists with a different title")
        return existing
    lab.event("session_open", {"namespace": namespace, "session": session, "title": title})
    return states(lab)[(namespace, session)]


def list_sessions(lab, namespace=None):
    lab.require_integrity()
    if namespace is not None:
        identifier(namespace, "namespace")
    output = states(lab)
    for event in lab.events():
        data = event["data"]
        revision = event.get("revision", {})
        ns = data.get("namespace", revision.get("namespace"))
        session = data.get("session", revision.get("session"))
        if not ns or not session:
            continue
        item = output.setdefault((ns, session), {"namespace": ns, "session": session, "title": "Implicit session", "status": "OPEN"})
        item["last_activity"] = event["time"]
    records = lab.records()
    for key, item in output.items():
        matching = [r for r in records if (r["namespace"], r["session"]) == key]
        item["records"] = len(matching)
        item["active_records"] = sum(r["state"] == "ACTIVE" and r["expires"] > time.time() for r in matching)
        item["read_ids"] = list(dict.fromkeys(mid for e in lab.events() if e["kind"] == "retrieve" and (e["data"].get("namespace"), e["data"].get("session")) == key for mid in e["data"].get("ids", [])))
    return sorted((v for v in output.values() if namespace is None or v["namespace"] == namespace), key=lambda v: v.get("last_activity", 0), reverse=True)


def close_session(lab, session, namespace="default"):
    lab.require_integrity(); identifier(namespace, "namespace"); identifier(session, "session")
    existing = next((s for s in list_sessions(lab, namespace) if s["session"] == session), None)
    if existing is None:
        raise ValueError("Unknown session")
    if existing["status"] == "OPEN":
        lab.event("session_close", {"namespace": namespace, "session": session})
    return states(lab)[(namespace, session)]


def forget_session(lab, session, reason, namespace="default", expected_head=None):
    lab.require_integrity(); identifier(namespace, "namespace"); identifier(session, "session")
    reason=operator_reason(reason)
    existing = next((s for s in list_sessions(lab, namespace) if s["session"] == session), None)
    if existing is None:
        raise ValueError("Unknown session")
    from .denials import session_plan
    preview=session_plan(lab,session,namespace)
    if expected_head is not None and expected_head!=preview['head']: raise ValueError('Ledger changed; refresh the session forgetting plan')
    records = lab.records()
    affected = {r["id"] for r in records if r["namespace"] == namespace and r["session"] == session}
    while True:
        children = {r["id"] for r in records if affected.intersection(r["parents"])}
        if children <= affected:
            break
        affected |= children
    if existing["status"] != "FORGOTTEN":
        lab.event("session_forget", {"namespace": namespace, "session": session, "reason": redact(reason), "affected": sorted(affected),'plan_version':1,'targets':preview['targets']})
    for r in records:
        if r["id"] in affected and r["state"] != "FORGOTTEN":
            lab.revise(r, "FORGOTTEN", "session_invalidate", {"namespace": namespace, "session": session})
    return {"namespace": namespace, "session": session, "status": "FORGOTTEN", "affected": sorted(affected),
            "note": "Forgetting denies retrieval and derivation. Historical content remains in the audit ledger."}
