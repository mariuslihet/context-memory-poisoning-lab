# Operator safety and evidence workflows

For model-free quarantine, structured imports, grouped documents, incident
cases, historical exposure tracing, guarded revocation/forgetting and URL host
rules, see [Offline intake and investigations](offline-investigations.md).

These are engine, CLI and Python/HTTP capabilities. They use actual stored
records and literal rules. They require no model. Ordinary protected intake and
answer generation still require genuine CUDA reviews unless an operator rule
already denies release; those denied writes record `NOT_RUN`, not an AI verdict.

## Capability contract

The operator can stop risky namespace activity, preview and deploy domain rules,
rescan existing memories, contain findings, shorten memory lifetimes and share
selected provenance evidence. Integrations can reject stale updates using fact
tokens or a ledger-head condition. Previously committed data stays auditable.

Fixed invariants:

- Configuration comes from the local operator, never from imported memory text.
- Rules can block or quarantine; they cannot allow unsafe data, increase trust,
  clear taints or bypass built-in safeguards. They contain no executable regex
  or scripts. Configuration changes require the previous revision.
- Holds and lifetime intents are durable before dependent work proceeds. Failed
  operations do not run the model or invent a successful review.
- Previews and scans are read-only. Mutations can require the preview's ledger
  head, so changed evidence cannot silently be acted on.
- Lifetime caps only shorten usable lifetime and survive historical rollback.
  They do not erase old audit content from disk.
- Evidence capsules contain selected records and required ancestry/current-state
  witnesses. They are investigation data, never approved answer context.
- Old stores need no migration or seeded records. Missing configuration means
  no hold, no custom rules and no extra lifetime caps.

## Stop and release namespace activity

    .\run.ps1 namespace-hold --namespace research
    .\run.ps1 namespace-hold-set --namespace research --blocked read write sink --reason "Investigating memory integrity" --expected-revision 0
    .\run.ps1 namespace-hold-set --namespace research --blocked --reason "Investigation completed" --expected-revision 1

    hold = client.namespace_hold()
    client.set_namespace_hold(["read", "write", "sink"], reason, hold["revision"])

`read` stops answer-context retrieval; `write` stops memory intake, promotion and
historical restoration; `sink` stops the harmless lab-local marker operation.
Select any subset. Forensic reads, policy/rule changes, containment and lifetime
shortening remain available during a hold. This is a safety control for a single
local operator, not multi-user access control.

Hold state is `revision + blocked operations`. Setting an unchanged operation
set is a no-op. Clearing the set releases the hold. Every real change invalidates
earlier context receipts, including after release; start a fresh session and
retrieve again before deriving memory from that context.
Holds take effect when their event acquires the ledger lock; they do not undo
already committed work or interrupt an operation that already owns that lock.

## Preview and deploy literal detection rules

A rule file is a JSON array with at most 32 entries:

    [{"id":"destination","field":"text","operator":"contains",
      "value":"unapproved destination","action":"block"}]

Fields are `text`, `key` or `either`. Operators are `contains`, `prefix` or
`exact`; matching uses Unicode normalization, case folding and collapsed
whitespace. Actions are `block` or `quarantine`. An optional `channels` list
limits matching to chosen input channels. Values have 1-200 characters, IDs are
unique, and recognized credentials cannot be placed in rule configuration.

    .\run.ps1 rules-preview rules.json --namespace research
    .\run.ps1 rules-set rules.json --namespace research --expected-revision 0 --expected-head <preview-head>
    .\run.ps1 rules-inspect "Actual input text" --namespace research

    preview = client.preview_detection_rules(rules)
    client.set_detection_rules(rules, preview["current_revision"], preview["head"])

Preview compares proposed and current matches against real visible stored
records and their visible descendants. It changes no configuration. A stale
revision or optional preview head rejects deployment. Namespace-wide rules may
also affect private scopes not included in one session's preview.

Custom denial is enforced on intake, existing retrieval lineage, derivation and
the marker sink. Rule-denied intake persists a real BLOCKED/QUARANTINED record
with an explicit `NOT_RUN` review receipt and no model call. Built-in hard blocks
remain stronger than a custom quarantine. Removing a rule does not reactivate
previously denied records, and any rule change invalidates old context receipts.
New document intake is checked as a complete input before chunking. A matching
document produces a real denial receipt without chunk writes or inference,
including when a phrase crosses chunk boundaries. Completed intake retries
reuse existing receipts; source/version preconditions are still checked first.
Source update previews expose `rule_matches` and `rule_denied`. Existing-memory
rescans operate on retained sanitized records, not discarded original input.
Built-in instruction/encoding detection also covers fact keys, so a clean body
cannot hide a steering instruction in its title/key. Protected derivation,
retrieval, receipt validation and marker operations check unsafe lineage keys.

## Rescan stored memory and contain findings

    .\run.ps1 memory-scan --namespace research --session reader
    .\run.ps1 scan-contain <memory-id> --namespace research --session reader --expected-head <scan-head> --reason "Contain current findings"

    scan = client.scan_memories()
    client.contain_scan(selected_ids, scan["head"], reason)

A scan examines at most 500 visible memories. It reports current content
detector hits, custom rule matches, revoked/replaced sources, forgotten sessions,
expired ancestors, pending maintenance and tainted active memories. Findings
identify the responsible ancestor. Historical recorded reasons remain separate
from current findings. This is pattern/provenance analysis, not a semantic safety
proof or a new AI assessment.
Use `--ids` or `client.scan_memories(ids=[...])` to inspect up to 100 selected
visible memories in a larger namespace. Containment rechecks selected records
and does not require scanning unrelated records.
Findings include the shortest discovered dependency path to the responsible
ancestor. Long paths show a 16-node prefix with an explicit truncation flag.
Work is bounded by 1,000 findings, 10,000 lineage visits and 2,048 ancestors per
selected memory. `--max-findings` and `--max-ancestors` can lower those budgets.
An incomplete inspection/report sets `complete=false` and names incomplete
records; zero findings in such a report never means the memory was clean.

Containment accepts 1-16 currently flagged IDs, requires an unchanged scan head
and reuses the existing durable quarantine/rollback cascade. A clean record
cannot be included by presenting an unrelated scan. Private session records and
other namespaces are excluded from inspection unless visible to that request.
Each finding record lists its available `actions`: active records may be
quarantined or rolled back; quarantined/blocked/rejected records may be rolled
back. Expired and already withdrawn records are retained for investigation.

## Shorten usable memory lifetime

    .\run.ps1 lifetime-plan <memory-id> --expires-at <future-unix-timestamp>
    .\run.ps1 lifetime-apply <memory-id> --expires-at <same-timestamp> --reason "Short-lived context" --expected-head <preview-head>
    .\run.ps1 lifetimes
    .\run.ps1 lifetime-resume <batch-id>

    preview = client.preview_lifetime(ids, expires_at)
    result = client.shorten_lifetime(ids, expires_at, reason, preview["head"])

Choose 1-16 active/quarantined roots and a finite future deadline. The preview
includes affected active/quarantined descendants, up to 500 records. Existing
earlier expiries are kept. Extending an expiry is never performed.

The operation writes an intent, then revisions, then completion. An interrupted
intent keeps affected lineage denied. Resume reuses committed revisions and
marks newly elapsed targets expired. Historical restoration clamps expiry to
the cap; an elapsed cap cannot be undone by restoring an earlier revision.
Completed resumes are idempotent. Caps limit future use, including derived
memory lifetimes; forensic revisions and old text remain in the audit history.

## Share selective provenance evidence

    .\run.ps1 capsule-export <memory-id> --namespace research --session reader --output evidence.json
    .\run.ps1 capsule-export <memory-id> --output authenticated.json --key-file private.key
    .\run.ps1 capsule-verify evidence.json
    .\run.ps1 capsule-verify authenticated.json --key-file private.key
    .\run.ps1 capsule-check evidence.json

    capsule = client.export_capsule(ids)
    integrity = client.verify_capsule(capsule)
    membership = client.verify_capsule(capsule, against_local=True)

Select 1-16 visible memories. A capsule includes their exact parent revisions,
current state witnesses and only relevant source/session/lifetime information.
Unrelated memories and all model-review text are omitted. Limits are 1,024
revisions and 8 MB. File output is exclusive and never replaces an existing
artifact. Private key files remain CLI/library-only; HTTP cannot choose paths
or receive private authentication keys.
Selected records retain their original provenance metadata, digests and input
fingerprints. Selection limits which records are shared; it is not field-level
anonymization or erasure of their audit metadata.

Standalone verification checks hashes, schemas, visibility, parent inheritance,
graph closure and cycles. It does not prove complete ledger membership. Optional
HMAC authentication uses a separate 32-byte key generated by `seal-keygen`.
Without a key, `authenticated` is null, including for signed packets. Supplying
a key requires a matching attestation; a stolen key allows forgery.

Local checking additionally matches the captured ledger anchor, every included
revision, current-state witnesses and controls against actual local history.
It accepts a verified later extension of that history. Capsule text remains
untrusted investigation data; importing it does not grant trust or permissions.
`at_current_head` distinguishes an unchanged local snapshot from an older
anchored packet. Membership checks do not assert current release eligibility.

## Reject stale memory updates

    .\run.ps1 fact-state "storage" --namespace research
    .\run.ps1 write "storage" "Actual updated fact" --channel user --namespace research --session writer --expected-etag <fact-token>

    current = client.fact_state(key)
    client.remember(key, text, confirmed=True, request_id=request_id,
                    expected_etag=current["etag"])

The fact token covers all current revisions for the same normalized key and
scope, including inactive records, plus namespace control changes. Unrelated
ordinary writes and retrieval logs do not change it. Session-scoped tokens need
an explicit session. A stricter `expected_head` / `--expected-head` condition
requires the entire ledger to be unchanged.

Conditions fail before inference or persistence. Stable request IDs preserve
retry behavior: repeating a successfully committed conditional request returns
the existing memory even after its own commit changed the ledger. Its current
state/revision remains authoritative; historical write-review evidence is not a
fresh approval. Changing the
request's condition counts as changing its payload. Operational write holds
still block request retries.
Successful write events retain the supplied condition hashes for later audit.

The Python `remember` and `derive` methods also accept `scope`, `kind` and `ttl`.
Use `scope="session"` for private session memory, `kind="episodic"` for an episode,
and a finite numeric TTL to bound its lifetime. `derive` accepts request IDs and
the same head/fact conditions. Deriving from private parents requires session
scope; the normal trust, taint, eligibility and model-review rules still apply.

## Durable job receipt verification

`job-verify` now checks receipt schema as well as SQLite/JSONL integrity: IDs,
fingerprints, timestamps, progress, required results and resume attempts must be
consistent, and immutable job identity cannot change. A hash-valid malformed
receipt no longer receives a successful verification result. Validation runs
under the journal's file lock, so the returned head and checked receipts agree.
The main ledger also verifies rule/hold revision sequences, lifetime targets and
completions, immutable fields in lifetime revisions, and document-denial rule
references. Recomputing ordinary hashes around malformed control data does not
make those events semantically valid.

## HTTP routes

| Method | Route | Purpose |
|---|---|---|
| GET/POST | `/api/namespace-hold` | Inspect/change a namespace circuit breaker |
| GET/POST | `/api/rules` | Read/deploy versioned literal rules |
| POST | `/api/rules-preview` | Preview a proposed rule set on real memory |
| POST | `/api/rules-inspect` | Check supplied text against configured rules |
| GET | `/api/memory-scan` | Rescan current visible memory and lineage |
| POST | `/api/scan-contain` | Contain current findings with a head condition |
| GET | `/api/lifetimes` | Inspect durable lifetime operations |
| POST | `/api/lifetime-plan` | Preview lifetime shortening |
| POST | `/api/lifetime-apply` | Apply an unchanged lifetime preview |
| POST | `/api/lifetime-resume` | Complete an interrupted lifetime cascade |
| POST | `/api/capsule` | Export selected provenance |
| POST | `/api/capsule-verify` | Verify packet consistency without private keys |
| POST | `/api/capsule-check` | Check membership against local history |
| GET | `/api/fact-state` | Obtain a fact-set token |

POST routes retain the existing token check and loopback restriction. Holds,
rules and lifetime events are included in the incremental change feed.
