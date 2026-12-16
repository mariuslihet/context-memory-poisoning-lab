"""Deterministic lexical ranking and bounded, attributable model context."""
import math
import re
from collections import Counter
from .gpu import canonical


def tokens(text):
    return re.findall(r"\w+", text.casefold(), flags=re.UNICODE)


def rank(records, query, now):
    terms = set(tokens(query))
    documents = [Counter(tokens(r["key"] + " " + r["text"])) for r in records]
    average = sum(sum(d.values()) for d in documents) / max(1, len(documents))
    frequency = {t: sum(t in d for d in documents) for t in terms}
    scored = {}
    for r, document in zip(records, documents):
        length = sum(document.values())
        score = 0.0
        for term in terms:
            count = document[term]
            if not count:
                continue
            inverse = math.log(1 + (len(records)-frequency[term]+.5)/(frequency[term]+.5))
            score += inverse * count * 2.2 / (count + 1.2 * (.25 + .75 * length/max(1, average)))
        # A mild freshness weight; lexical evidence remains required.
        freshness = 1/(1+max(0, now-r["created"])/max(1,r["expires"]-r["created"]))
        scored[r["id"]] = {"score": score*(.8+.2*freshness), "matched_terms": sorted(terms & document.keys())}
    return scored


def context(records, max_chars=6000, query=""):
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or not 512 <= max_chars <= 16000:
        raise ValueError("Context character budget must be 512-16000")
    items = []; included = []; citations = []; skipped = []
    for record in records:
        item = {"id": record["id"], "revision": record["rev"], "key": record["key"], "text": "",
                "trust": record["trust"], "taints": record["taints"]}
        available = max_chars-len(canonical([*items, item]))
        # Keep whole records when possible, and explicitly expose clipped excerpts.
        window=min(1600,max(0,available))
        start=0; focus=None
        if query and len(record["text"])>window:
            query_terms=set(tokens(query))-{ "the","a","an","is","are","what","which","my","of","in","to" }
            matches=[m for m in re.finditer(r"\w+",record["text"]) if m.group().casefold() in query_terms]
            if matches:
                # Prefer a matching term in the body over repeating the title.
                focus=matches[0].start()
                start=max(0,min(focus-window//4,len(record["text"])-window))
        excerpt = record["text"][start:start+window]
        item["text"] = excerpt
        while excerpt and len(canonical([*items, item])) > max_chars:
            window-=1
            if focus is not None: start=max(0,min(focus-window//4,len(record["text"])-window))
            excerpt=record["text"][start:start+window]; item["text"] = excerpt
        if not excerpt.strip():
            skipped.append(record["id"]); continue
        items.append(item); included.append(record)
        citations.append({"id": record["id"], "revision": record["rev"], "sha256": record["sha256"],
                          "key": record["key"], "namespace": record["namespace"], "source": record.get("source"),
                          "excerpt": excerpt, "excerpt_start": start, "excerpt_end": start+len(excerpt),
                          "truncated": len(excerpt) < len(record["text"])})
    return {"items": items, "records": included, "citations": citations, "skipped_ids": skipped,
            "characters": len(canonical(items)), "budget": max_chars}


def search(lab, query, namespace="default", session=None, limit=20, include_ineligible=False):
    if not isinstance(include_ineligible, bool):
        raise ValueError("include_ineligible must be boolean")
    if isinstance(limit, bool) or not 1 <= int(limit) <= 100:
        raise ValueError("Search limit must be 1-100")
    plan = lab.retrieval_plan(query, namespace, session, limit=12)
    visible = {r["id"]: r for r in lab.records()}
    output = []
    for explanation in plan["explanations"]:
        reasons = [r for r in explanation["reasons"] if r != "outside top-k"]
        if explanation["score"] <= 0 or (reasons and not include_ineligible):
            continue
        record = visible[explanation["id"]]
        output.append({"id": record["id"], "key": record["key"], "text": record["text"], "revision": record["rev"],
                       "sha256": record["sha256"], "state": record["state"], "trust": record["trust"],
                       "source": record.get("source"), "score": explanation["score"], "eligible": not reasons,
                       "reasons": reasons, "matched_terms": explanation["matched_terms"]})
    output.sort(key=lambda r: (r["score"], r["id"]), reverse=True)
    return {"query": plan["query"], "namespace": namespace, "matches": output[:int(limit)], "total": len(output),
            "ranker": "BM25", "model_called": False, "persisted": False,
            "note": "Investigation search only. Ineligible results never become model context."}
