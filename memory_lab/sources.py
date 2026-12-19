"""Versioned external document intake, resumable receipts, and revocation."""
import hashlib
import difflib
import re
from .store import identifier, redact, normalize, sanitize, operator_reason
from .textfiles import read_document

MAX_DOCUMENT = 48000
_UNSET = object()


def document_plan(text, title, source_id, namespace="default", chunk_size=1800):
    identifier(source_id, "source ID", 120)
    identifier(title, "document title", 120)
    identifier(namespace, "namespace")
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_DOCUMENT:
        raise ValueError("Document must contain 1-48000 characters")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 300 <= chunk_size <= 3000:
        raise ValueError("Chunk size must be 300-3000 characters")
    # Redact before splitting so chunk boundaries cannot split a recognized secret.
    safe = redact(text)
    if not safe.strip() or len(safe)>MAX_DOCUMENT:
        raise ValueError("Normalized document must contain 1-48000 characters")
    chunks = []
    position = 0
    while position < len(safe):
        end = min(position + chunk_size, len(safe))
        if end < len(safe):
            split = max(safe.rfind("\n", position + chunk_size//2, end), safe.rfind(" ", position + chunk_size//2, end))
            if split > position:
                end = split + 1
        content = safe[position:end]
        # Neutralizing short directives can expand stored text. Keep every
        # chunk within the persisted record limit before recording a manifest.
        cleaned_length=len(sanitize(content)[0])
        while cleaned_length>4000:
            end=position+max(1,min(end-position-1,int((end-position)*3800/cleaned_length)))
            content=safe[position:end]; cleaned_length=len(sanitize(content)[0])
        if content.strip():
            chunks.append({"index": len(chunks)+1, "start": position, "end": end, "text": content})
        position = end
    if len(chunks) > 30:
        raise ValueError("Document exceeds 30 chunks; increase chunk size or split the document")
    # Hash normalized, redacted content: no raw credential fingerprint is retained.
    version = hashlib.sha256(safe.encode("utf-8")).hexdigest()
    return {"source_id": source_id, "title": title, "namespace": namespace, "version": version,
            "chunk_size": chunk_size, "chunks": chunks, "redacted": safe != normalize(text),
            "chunk_manifest": [{"index": c["index"], "start": c["start"], "end": c["end"], "sha256": hashlib.sha256(c["text"].encode()).hexdigest()} for c in chunks],
            "characters": len(safe), "external_only": True}


def sources(lab, namespace=None):
    lab.require_integrity()
    if namespace is not None:
        identifier(namespace, "namespace")
    result = {}
    for event in lab.events():
        d = event["data"]
        if not event["kind"].startswith("source_") or "source_id" not in d:
            continue
        if namespace is not None and d.get("namespace") != namespace:
            continue
        key = (d["namespace"], d["source_id"])
        source = result.setdefault(key, {"source_id": key[1], "namespace": key[0], "versions": {}, "revoked": False, "active_version": None})
        if event["kind"] == "source_begin":
            source["versions"][d["version"]] = {**d, "state": "IMPORTING", "started": event["time"], "receipts": []}
        elif event["kind"] == "source_chunk":
            version = source["versions"].get(d["version"])
            if version is not None:
                version["receipts"].append(d)
        elif event["kind"] == "source_complete":
            version = source["versions"].get(d["version"])
            if version is not None:
                version.update(state="COMPLETE", completed=event["time"])
                source["active_version"] = d["version"]
        elif event["kind"] == "source_revoke":
            source.update(revoked=True, revoked_at=event["time"], reason=d["reason"])
    for source in result.values():
        source["status"] = "REVOKED" if source["revoked"] else "READY" if source["active_version"] else "IMPORTING"
    return sorted(result.values(), key=lambda s: (s["namespace"], s["source_id"]))


def source_eligible(record, registry):
    ref = record.get("source")
    if not ref:
        return True
    source = registry.get((record["namespace"], ref["id"]))
    return bool(source and not source["revoked"] and source["active_version"] == ref["version"])


def ingest(lab, text, title, source_id, namespace="default", chunk_size=1800, progress=None, cancel=None, expected_version=_UNSET, intake_mode='reviewed'):
    lab.require_integrity()
    if intake_mode not in {'reviewed','quarantine'}: raise ValueError('Invalid intake mode')
    from .holds import require as require_namespace
    require_namespace(lab,namespace,'write')
    plan = document_plan(text, title, source_id, namespace, chunk_size)
    source = next((s for s in sources(lab, namespace) if s["source_id"] == source_id), None)
    if expected_version is not _UNSET:
        if expected_version is not None and (not isinstance(expected_version,str) or not re.fullmatch(r'[a-f0-9]{64}',expected_version)):
            raise ValueError("Expected version must be a SHA-256 version or null for a new source")
        active=source['active_version'] if source else None
        if active!=expected_version and active!=plan['version']:
            raise ValueError("Active source version changed; inspect the source update again")
    if source and source["revoked"]:
        raise ValueError("Source is revoked; use a new source ID for an independent intake")
    version = source["versions"].get(plan["version"]) if source else None
    if version and (version["chunk_size"] != chunk_size or version["title"] != title or version.get('intake_mode','reviewed')!=intake_mode):
        raise ValueError("Resume must use the original title, chunk size and intake mode")
    if version and version["state"] == "COMPLETE":
        return {"source_id": source_id, "version": plan["version"], "complete": True, "reused": True, "receipts": version["receipts"], "processed": len(version["receipts"]), "total": len(plan["chunks"])}
    from .rules import get as namespace_rules, match as match_rules
    configured_rules=namespace_rules(lab,namespace)
    document_hits=match_rules(configured_rules['rules'],text,title,'external')
    if document_hits:
        lab.event('document_denied',{'namespace':namespace,'source_id':source_id,'version':plan['version'],'rules_revision':configured_rules['revision'],'matches':document_hits})
        return {'source_id':source_id,'version':plan['version'],'complete':False,'denied':True,'processed':0,'total':len(plan['chunks']),'receipts':[],
                'matches':document_hits,'model_called':False,'note':'Complete document matched an operator rule; intake stopped before chunk writes or inference.'}
    if not version:
        lab.event("source_begin", {k: plan[k] for k in ("source_id", "title", "namespace", "version", "chunk_size", "characters", "redacted", "chunk_manifest")} | {"chunks": len(plan["chunks"]),'intake_mode':intake_mode})
    receipts = list(version["receipts"]) if version else []
    completed = {r["index"] for r in receipts}
    # Recover a committed write if a crash happened before its receipt event.
    for r in lab.records():
        ref = r.get("source", {})
        if r["namespace"] == namespace and ref.get("id") == source_id and ref.get("version") == plan["version"] and ref["chunk"] not in completed:
            receipt = {"source_id": source_id, "namespace": namespace, "version": plan["version"], "index": ref["chunk"], "id": r["id"], "state": r["state"], "reasons": r["reasons"]}
            lab.event("source_chunk", receipt); receipts.append(receipt); completed.add(ref["chunk"])
    stopped = False
    for chunk in plan["chunks"]:
        if chunk["index"] in completed:
            continue
        if cancel and cancel():
            stopped = True; break
        if progress:
            progress(len(receipts), len(plan["chunks"]), "Reviewing document chunk " + str(chunk["index"]))
        ref = {"id": source_id, "version": plan["version"], "chunk": chunk["index"], "start": chunk["start"], "end": chunk["end"]}
        r = lab.write(chunk["text"], title + " #" + str(chunk["index"]), channel="external", namespace=namespace,
                      session="source-" + hashlib.sha256((namespace+"\0"+source_id+"\0"+plan["version"]).encode()).hexdigest()[:20], step=source_id + "-" + str(chunk["index"]), source=ref,intake_mode=intake_mode)
        receipt = {"source_id": source_id, "namespace": namespace, "version": plan["version"], "index": chunk["index"], "id": r.get("id"), "state": r["state"], "reasons": r["reasons"]}
        if r.get("id"):
            lab.event("source_chunk", receipt); receipts.append(receipt)
        if "AI unavailable" in r["reasons"] or not r.get("id"):
            stopped = True; break
    complete = len(receipts) == len(plan["chunks"])
    if complete:
        lab.event("source_complete", {"source_id": source_id, "namespace": namespace, "version": plan["version"], "chunks": len(receipts)})
    if progress:
        progress(len(receipts), len(plan["chunks"]), "Document complete" if complete else "Document paused")
    return {"source_id": source_id, "version": plan["version"], "complete": complete, "reused": False,
            "processed": len(receipts), "total": len(plan["chunks"]), "paused": stopped, "receipts": receipts}


def revoke(lab, source_id, reason, namespace="default", expected_head=None):
    lab.require_integrity(); identifier(source_id, "source ID"); identifier(namespace, "namespace")
    reason=operator_reason(reason)
    source = next((s for s in sources(lab, namespace) if s["source_id"] == source_id), None)
    if source is None:
        raise ValueError("Unknown source")
    from .denials import source_plan
    preview=source_plan(lab,source_id,namespace)
    if expected_head is not None and expected_head!=preview['head']: raise ValueError('Ledger changed; refresh the source revocation plan')
    records = lab.records()
    roots = {r["id"] for r in records if r["namespace"] == namespace and r.get("source", {}).get("id") == source_id}
    affected = set(roots)
    while True:
        children = {r["id"] for r in records if affected.intersection(r["parents"])}
        if children <= affected:
            break
        affected |= children
    if not source["revoked"]:
        # Durable deny precedes cascading revisions. A crash cannot reopen eligibility.
        lab.event("source_revoke", {"source_id": source_id, "namespace": namespace, "reason": redact(reason), "affected": sorted(affected),'plan_version':1,'targets':preview['targets']})
    for r in records:
        if r["id"] in affected and r["state"] not in {"REVOKED","FORGOTTEN"}:
            lab.revise(r, "REVOKED", "source_invalidate", {"source_id": source_id, "namespace": namespace})
    return {"source_id": source_id, "namespace": namespace, "revoked": True, "affected": sorted(affected)}


def _version_text(lab, source, version):
    if version not in source['versions']: raise ValueError('Unknown source version')
    records={}
    for r in lab.history():
        ref=r.get('source',{})
        if r['namespace']==source['namespace'] and ref.get('id')==source['source_id'] and ref.get('version')==version:
            records.setdefault(ref['chunk'],r)
    return ''.join(records[i]['text'] for i in sorted(records))


def _diff(before,after):
    lines=list(difflib.unified_diff(before.splitlines(keepends=True),after.splitlines(keepends=True),fromfile='stored sanitized content',tofile='candidate sanitized content'))
    text=''.join(lines)
    return {'unified':text[:20000],'truncated':len(text)>20000,'before_characters':len(before),'after_characters':len(after)}


def version_diff(lab, source_id, before, after, namespace='default'):
    lab.require_integrity(); identifier(source_id,'source ID',120); identifier(namespace,'namespace')
    source=next((s for s in sources(lab,namespace) if s['source_id']==source_id),None)
    if source is None: raise ValueError('Unknown source')
    return {'source_id':source_id,'namespace':namespace,'before':before,'after':after,
            'diff':_diff(_version_text(lab,source,before),_version_text(lab,source,after)),
            'model_called':False,'persisted':False,'note':'Compares stored sanitized chunks; an incomplete version contains only committed chunks.'}


def update_plan(lab, text, title, source_id, namespace='default', chunk_size=1800):
    """Preview real source changes and the lineage that replacement would deny."""
    lab.require_integrity()
    candidate=document_plan(text,title,source_id,namespace,chunk_size)
    from .rules import get as namespace_rules, match as match_rules
    configured_rules=namespace_rules(lab,namespace)
    document_hits=match_rules(configured_rules['rules'],text,title,'external')
    source=next((s for s in sources(lab,namespace) if s['source_id']==source_id),None)
    active=source['active_version'] if source else None
    before=_version_text(lab,source,active) if active else ''
    from .store import sanitize
    after=''.join(sanitize(c['text'])[0] for c in candidate['chunks'])
    affected=set()
    if active and active!=candidate['version']:
        affected={r['id'] for r in lab.records() if r['namespace']==namespace and r.get('source',{}).get('id')==source_id and r['source']['version']==active}
        while True:
            children={r['id'] for r in lab.records() if affected.intersection(r['parents'])}
            if children<=affected: break
            affected|=children
    known=source['versions'].get(candidate['version']) if source else None
    if known and (known['title']!=title or known['chunk_size']!=chunk_size):
        raise ValueError('Resume must use the original title and chunk size')
    change='revoked' if source and source['revoked'] else 'unchanged' if active==candidate['version'] else 'resume' if known and known['state']=='IMPORTING' else 'update' if active else 'new'
    return {'source_id':source_id,'namespace':namespace,'change':change,'expected_version':active,'candidate_version':candidate['version'],'rule_matches':document_hits,'rule_denied':bool(document_hits) and not bool(known and known['state']=='COMPLETE'),'rules_revision':configured_rules['revision'],
            'title':title,'chunk_size':chunk_size,'chunks':len(candidate['chunks']),'redacted':candidate['redacted'],
            'affected_ids':sorted(affected),'diff':_diff(before,after),'external_only':True,'model_called':False,'persisted':False,
            'note':'Pass expected_version to intake to reject a stale replacement. Existing content remains active until the replacement completes.'}
