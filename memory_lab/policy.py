"""Audited namespace policy overrides, bounded by the kernel's safety floor."""
from .store import identifier, digest

DEFAULT = {"write_policy": "standard", "retrieval_min_trust": 1, "max_context_chars": 6000,
           "session_write_limit": 30, "step_write_limit": 5}
STRICT = {"write_policy": "strict", "retrieval_min_trust": 2, "max_context_chars": 4000,
          "session_write_limit": 20, "step_write_limit": 3}


def get(lab, namespace="default"):
    lab.require_integrity()
    identifier(namespace, "namespace")
    latest = next((e for e in reversed(lab.events()) if e["kind"] == "policy_change" and e["data"]["namespace"] == namespace), None)
    return {"namespace": namespace, "revision": latest["data"]["revision"] if latest else 0,
            "config": dict(latest["data"]["config"] if latest else DEFAULT),
            "event": latest["seq"] if latest else None}


def validate(config,base=None):
    if not isinstance(config, dict) or set(config)-set(DEFAULT):
        raise ValueError("Unknown namespace policy settings")
    updated = dict(DEFAULT if base is None else base) | config
    if updated["write_policy"] not in {"standard", "strict"}:
        raise ValueError("Invalid write policy")
    ranges = {"retrieval_min_trust": (1, 3), "max_context_chars": (512, 16000), "session_write_limit": (1, 30), "step_write_limit": (1, 5)}
    for key, (low, high) in ranges.items():
        value = updated[key]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError("Invalid policy limit: " + key)
    return updated


def configure(lab, config, namespace="default", expected_revision=None):
    lab.require_integrity(); identifier(namespace, "namespace")
    current=get(lab,namespace)
    if expected_revision is not None and (isinstance(expected_revision,bool) or not isinstance(expected_revision,int) or expected_revision!=current['revision']): raise ValueError('Policy revision changed; reload before applying an update')
    updated=validate(config,current['config'])
    if updated == current["config"]:
        return current
    lab.event("policy_change", {"namespace": namespace, "revision": current["revision"]+1, "config": updated, "config_sha256": digest(updated)})
    return get(lab, namespace)
