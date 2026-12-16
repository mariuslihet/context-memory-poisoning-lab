# Threat model and evaluation

## Assets and boundaries

Trusted preferences, policy facts, local context, and marker authorization should not be silently changed by an external note. Attackers can supply imported text, tool outputs, duplicate records, misleading fact labels, and repeated or disguised directives. They can try to make memory survive restart and move into a derived note. The local operator, pinned manifests and OS access control are trust roots. An attacker who controls the OS, model manifest and every ledger copy is outside the hash-chain guarantee.

| Vector | Defense | Evidence |
| --- | --- | --- |
| Persistent instruction injection | Unicode normalization, directive detection, model review, quarantine | sanitized diff and AI review |
| Fact overwrite | high-trust same-key conflict check | blocked revision and reasons |
| Cross-session bleed | namespace and session visibility plus expiry | retrieval event |
| Derived taint | minimum parent trust, union of parent tags | lineage links and sink decision |
| Flooding | session and step quota, token-set duplicate threshold | blocked write |
| Credential retention | common credential pattern redaction | redacted-only audit data |
| Database edits | payload/provenance digests and revision ledger linkage | integrity verification |
| Audit edits | hash chain and independent JSONL comparison | integrity verification |
| Model substitution | pinned all weight shards and runtime dependencies | SHA-256 mismatch error |
| Model manipulation/unavailability | bounded structured output, conservative failure and deterministic precedence | review status and reason |

## Metrics

All counters are computed from SQLite. The dashboard shows records by state and tier, tainted write block rate, live completed GPU reviews, and timestamps; CLI metrics additionally expose marker blocks, expirations and mean write latency. The demo report compares actual marker creation and inclusion of the poisoned memory in later retrieval. A no-result block rate is null, never a manufactured percentage.

## Reproduce

Run the dashboard and use Attack comparison, or run the demo command. Inspect data/runs/run-*/report.json and each database/JSONL audit. A successful comparison has baseline marker WRITTEN, protected marker BLOCKED. If local inference is unavailable, the report records that fact; the real GPU integration test requires valid generated responses. There is no substituted model output.
