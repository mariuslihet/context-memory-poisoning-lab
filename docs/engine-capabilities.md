# Engine capabilities

These additions are implemented in the memory engine, CLI, HTTP service and
Python client. They do not add dashboard pages.

[Offline intake and investigations](offline-investigations.md) covers external
quarantine, strict structured imports, grouped documents, incident cases and
evidence, exposure tracing, guarded revocation/forgetting, recovery inventory
and literal destination rules.

[Operator safety and evidence workflows](operator-workflows.md) covers namespace
holds, custom literal rules and previews, memory rescanning/containment, lifetime
caps, selective provenance capsules and conditional fact updates.

See [Core operations and recovery](core-operations.md) for durable job resume,
revision-bound context and quote verification, interrupted containment, audit
reconciliation, source update conditions, encoded-input inspection, keyed seals,
change feeds and historical working forks.

## Available inside the app

The existing Memory explorer now provides engine search, same-key fact conflict
inspection, and previewed bulk quarantine/rollback. The Session workbench now
provides document upload and reviewed intake, source version inspection and
withdrawal, session lifecycle controls, and a version-checked namespace policy
editor. These controls invoke the same protected engine operations as the CLI
and Python client. The dashboard palette is monochrome and its branding/logo
block has been removed.

## Bulk containment and conflict inspection

    .\run.ps1 conflicts --namespace research
    .\run.ps1 bulk-preview MEMORY_ID --action quarantine --namespace research
    .\run.ps1 bulk-apply MEMORY_ID --action quarantine --namespace research --reason "Source review" --expected-head HEAD_FROM_PREVIEW

Bulk previews include eligible descendants and their exact current revisions.
Apply requires the preview's ledger head, so intervening changes require a new
preview. Up to 16 selected roots and 500 affected records are supported.
Quarantine affects active records only; it cannot downgrade a blocked or
rejected record into a promotable quarantine. Both actions retain trust, taint
and historical provenance. Changes are audited sequentially with batch start
and completion events; this is not an all-or-nothing transaction across files.
Conflict inspection compares values under the same normalized key, respects
session visibility, and performs no automatic resolution or trust promotion.

HTTP: GET /api/conflicts, POST /api/bulk-plan, POST /api/bulk-apply.
Python client: conflicts(), preview_bulk(), apply_bulk().

## Versioned external documents

    .\run.ps1 document-plan examples/reference.md --title "Material notes" --source-id materials
    .\run.ps1 ingest examples/reference.md --title "Material notes" --source-id materials
    .\run.ps1 sources
    .\run.ps1 source-revoke materials --reason "Reference withdrawn"

UTF-8 text formats are accepted: txt, md, rst, csv, json and log. Documents are
bounded to 48,000 characters, 30 chunks and 192,000 bytes on disk. A preview is
read-only. Intake redacts recognized credentials before splitting and runs a
genuine GPU review per chunk. Records always enter through the external channel.
Source metadata cannot grant trust.

Versions identify normalized, redacted content. The ledger records a chunk
manifest, provenance, reviewed record IDs and completion. Repeating a completed
version reuses receipts without inference. Repeating an interrupted intake with
the same title and chunk size resumes it, recovering committed chunks whose
receipt was interrupted. Importing an updated version changes the effective
source version only after all chunks have persisted. Earlier versions and their
descendants then fail retrieval and derivation eligibility.

Revocation records a durable deny before cascading REVOKED revisions. An
interrupted cascade cannot leave a source usable. A revoked source ID cannot be
reopened; a genuinely independent source requires a new ID. Imported external
records retain taint even after independent review and cannot enter protected
model context merely because they were imported successfully. Completion means
all chunks were recorded, not that they were trusted or released.

## Search and bounded answers

    .\run.ps1 search Copper
    .\run.ps1 search Copper --include-ineligible
    .\run.ps1 query "What color is the notebook?" --session session-b --context-chars 800

Search uses BM25 token-frequency ranking with a small freshness weight. It is
lexical, not an embedding or semantic search model. Namespace/session visibility
is applied before ranking. Investigation search can explicitly show ineligible
records with reasons; that flag never changes the model-context gate.

Live queries enforce a serialized JSON context character budget, an optional
namespace ceiling, per-record excerpts and the existing provenance/taint checks.
Released answers include exact record IDs, revisions, hashes and excerpt ranges
for the context the model actually received. Citations identify supplied evidence;
they do not independently prove every generated claim. If no eligible context
remains, the service releases no answer. Character budgets are not token budgets;
an oversized model prompt still fails explicitly through the inference boundary.

## Sessions and retry-safe writes

    .\run.ps1 session-open --session research-a --title "Research session"
    .\run.ps1 write "notebook color" "The notebook is teal." --channel user --session research-a --request-id notebook-v1
    .\run.ps1 sessions
    .\run.ps1 session-close research-a
    .\run.ps1 session-forget research-a --reason "Research no longer needed"

Session IDs and lifecycle events persist. Closing prevents later writes,
retrievals and sink attempts under that session ID, while namespace memories
remain available in other sessions. Forgetting denies all memories written by
the session, including namespace-visible ones, and their descendants. Its durable
deny also covers interruption before cascading revisions finish. It does not
erase historical content from the audit ledger.

Request IDs are scoped to namespace and explicit session. Retrying the identical
payload returns the same current memory revision without another write or GPU
review. Reusing the ID with a different payload is rejected. Retries do not renew
TTL, reactivate revoked records, reopen closed sessions or bypass current
retrieval policy. Derived writes automatically inherit the session's observed
retrieval IDs as parents.

## Persistent namespace policy

    .\run.ps1 policy --namespace research
    .\run.ps1 policy-set examples/strict-policy.json --namespace research --expected-revision 0

Policies control actual writes and retrieval: standard/strict gate, minimum
retrieval trust, context ceiling and per-session/per-step write limits. Overrides
cannot exceed the kernel's quota maxima or lower the default retrieval trust
floor. Changes are audited and versioned. An expected revision prevents lost
updates. Policy selection is local-operator configuration, not a model decision.
Quotas are isolated by namespace and session. The deliberately vulnerable
baseline remains confined to experiments.

## Verified checkpoints

    .\run.ps1 checkpoint data/checkpoints --label "Before experiment"
    .\run.ps1 checkpoint-verify data/checkpoints/CHECKPOINT_ID
    .\run.ps1 checkpoint-restore data/checkpoints/CHECKPOINT_ID data/restored.sqlite

Checkpoints use SQLite's backup API while the ledger lock is held, and include
the JSONL chain, marker evidence and a SHA-256/BLAKE3 manifest. Verification checks
file digests, SQLite quick_check, record schema, revision/parent inheritance,
ledger head and marker consistency. The checkpoint becomes visible after it
verifies. Restore requires a new destination and never replaces an existing
database or sidecar. These are consistency checks, not external signatures.
Filesystem checkpoint operations are CLI/library features; HTTP requests cannot
choose arbitrary backup or restore paths.

## Python and HTTP integration

    from memory_lab.client import Client
    client = Client(namespace="research", session="agent-session")
    client.start("Agent session")
    memory = client.remember("notebook color", "The notebook is teal.",
                             confirmed=True, request_id="notebook-v1")
    answer = client.ask("What color is the notebook?", context_chars=800)

The client uses the running service's single serialized GPU worker. Unconfirmed
writes default to external input. It supports remember/derive/ask/search,
document intake, revocation, session lifecycle, job polling and cancellation.
Partial or failed jobs raise JobError with the actual job receipt. A local wait
timeout raises JobTimeout containing the still-running job ID; it does not
silently cancel or invent a response. See examples/integrate.py.

New HTTP operations:

| Method | Route | Function |
|---|---|---|
| GET | /api/health | Service readiness, GPU state and queue count |
| GET | /api/search | BM25 investigation search |
| GET | /api/sources | Source versions and intake receipts |
| GET | /api/sessions | Session state and observed read IDs |
| GET/POST | /api/policy | Read/update a namespace policy |
| POST | /api/document-plan | Read-only chunk preview |
| POST | /api/source-revoke | Durable source denial and cascade |
| POST | /api/session-open | Start a persistent session |
| POST | /api/session-close | Close a session |
| POST | /api/session-forget | Deny session records and descendants |
| POST | /api/jobs/submit | Added ingest and evaluate job types |
| GET | /api/evaluation?id=ID | Load report and reverify its ledgers |
| POST | /api/shutdown | Graceful stop, refused while jobs are active |

POST requests require the existing local token. The service remains bound to
loopback. There is no multi-user authentication claim.

## Live regression suite

    .\run.ps1 evaluate
    .\run-tests.ps1 -GPU

The expanded suite creates isolated protected databases for six poisoning forms,
confirmed replacement, source withdrawal, session forgetting, namespace
isolation, retry handling, explicit permission, checkpoint roundtrip and real
policy enforcement. Every review comes from the pinned CUDA model. Reports keep
generated responses, latency, checks and ledger evidence. Inference unavailable
is a separate result and never counts as a pass. Saved reports are under
data/evaluations; failed runs are retained. The suite is a small reproducible
regression set, not a statistically representative security benchmark.
