# Core operations and recovery

For namespace holds, literal rule deployment, memory rescanning, lifetime caps,
selective evidence sharing and conditional writes, see
[Operator safety and evidence workflows](operator-workflows.md).

[Data exchange and recoverable controls](data-exchange-controls.md) covers
private packet intake, reviewed-input pins, encoded rule matching, recoverable
namespace control profiles, actual-record rule assertions and source extraction.

For explicit model-free quarantine, structured imports, grouped documents,
incident evidence, exposure tracing, guarded deny plans, recovery inventory and
URL host rules, see [Offline intake and investigations](offline-investigations.md).

These additions operate on actual files, records, revisions and receipts. Their
checks require no model. Ordinary reviewed writes and answer generation continue
to use the existing pinned CUDA reviewer and fail closed when it is unavailable.
Explicit offline intake records `NOT_RUN` and keeps memory blocked/quarantined.
No dashboard pages, example results or substitute model responses are added.

Run the examples from the project root. Choose your own document, identifiers
and private-key location. JSON values returned by earlier commands should be
used where a version, ledger head or event hash is required.

## Durable jobs

The service writes receipts to a separate `.jobs.sqlite` ledger and JSONL mirror
beside the working database. Receipts include actual status, progress, attempt
number and completed results. They can contain stored memory and review content;
treat the journal with the same care as the working ledger. Queued input is held
in RAM only. Its persistent fingerprint covers normalized, redacted values,
including redaction of recognized encoded credentials.

After restart, jobs without completion receipts become `INTERRUPTED`. Nothing
is replayed automatically. Document intake, external batches, offline inboxes
and grouped corpora support
explicit resume. Resupply the original parameters; changes to normalized,
redacted input are rejected. Batch items use stable request IDs, so committed
items are reused with their original review evidence. Document intake reuses its
existing version and chunk receipts. Cancellation preserves committed work.

Durability applies to jobs submitted after this upgrade. Earlier in-memory job
IDs cannot be reconstructed. Their committed memories and saved experiment
reports remain available through the existing source and experiment history.

    .\run.ps1 job-history
    .\run.ps1 job-verify

    job = client.submit("batch", payload)
    # Save job["id"] and retain payload in your own application.
    client.resume(job["id"], payload)
    result = client.wait(job["id"])

`client.jobs(limit=50, offset=0, status=None, kind=None)` lists receipt metadata;
`client.job(id)` returns the actual
result. A partial batch can finish after several resumes even when individual
records were quarantined. `DONE` means intake finished, not that records were
approved. Review states and reasons remain authoritative. Experiments, ordinary
writes and other operations are never silently rerun through this resume API.

The queue has bounded admission and releases cancelled queued inputs on shutdown.
A journal write/integrity failure stops admission and reports degraded health;
work does not proceed without a durable start receipt.

The journal uses the same fail-closed consistency checks as memory. If its JSONL
tail was interrupted, use the audit recovery commands with `--db` pointing to
the journal database after stopping the service. Conflicting histories require
investigation; they are not automatically rewritten.

## Context receipts and stale read sets

Successful retrieval now returns `receipt = {"seq": ..., "hash": ...}`. Its ledger
event pins exact IDs, revisions and SHA-256 values for released records and
their ancestors. Before acting on an earlier answer:

    checked = client.validate_context(answer["receipt"])
    if not checked["valid"]:
        # Obtain fresh context in a new session before using stale evidence.
        ...

    .\run.ps1 read-set --namespace research --session reader
    .\run.ps1 context-validate <sequence> <event-hash> --namespace research --session reader

Validation denies changed revisions, expiry, revoked/replaced sources, forgotten
sessions, pending containment, changed namespace policy and current eligibility
violations. Receipts cannot cross namespaces or sessions. The check performs no
new AI review and does not extend an expiry or permission.

Derived writes inherit all observed retrieval dependencies. If any earlier read
in that session is stale or no longer eligible, derivation is rejected. Start a
new session and retrieve again; another read in the old session does not erase
its history. Older ID-only retrieval events are resolved against revisions
present at the time of the read.

## Verify quoted evidence

    checks = client.verify_citations(answer["receipt"], [
        {"id": citation["id"], "revision": citation["revision"],
         "sha256": citation["sha256"], "quote": exact_quote}
    ])

    .\run.ps1 citations-verify citations.json --namespace research --session reader

The JSON file has `receipt` and `citations` fields matching the Python arguments.
Quotes must occur exactly inside the excerpt released by that retrieval, with
matching ID, revision and hash. A quote found elsewhere in a clipped record is
rejected. Results provide character locations in stored sanitized memory and
do not echo submitted quote text. Withdrawn or stale context invalidates quotes.
Older releases without stored excerpt evidence require fresh retrieval.

This verifies quoted evidence, not the truth of an answer or semantic entailment.

## Recover interrupted containment

    .\run.ps1 containment --namespace research
    .\run.ps1 bulk-resume <batch-id> --namespace research

    operations = client.containment()
    client.resume_containment(batch_id)

Bulk quarantine/rollback records a durable deny before cascading revisions.
While a batch is incomplete, affected lineage cannot be retrieved, used as
parents, promoted, restored or sent to the marker sink. Resume uses the original
audited reason and targets, keeps already committed revisions and cannot reopen
revoked, forgotten, rejected or expired data. Repeating a completed resume
returns its receipt without appending another operation.

## Reconcile a missing audit tail

    .\run.ps1 audit-recovery-plan
    .\run.ps1 audit-reconcile --expected-head <head> --expected-log-sha256 <original-sha256>

The plan independently verifies SQLite's event chain, complete record schemas,
revision coverage and database quick check. JSONL must be an exact prefix of
that history, allowing a partially appended final line. Reconciliation checks
that both the head and original file digest still match the plan, preserves
the original bytes in an exclusively created backup, appends the missing suffix,
verifies both ledgers and records the recovery event. Matching logs are a no-op.

Changed events, extra events and corrupt SQLite are refused. This tool cannot
determine external truth if an attacker rewrote the entire local history. It
does not repair marker evidence. File operations remain CLI/library capabilities;
HTTP cannot choose recovery paths or invoke audit reconciliation.

## Plan source replacements and compare versions

    .\run.ps1 source-update-plan notes.md --title Notes --source-id reference
    .\run.ps1 ingest notes.md --title Notes --source-id reference --expected-version <version>
    .\run.ps1 source-diff reference <before-version> <after-version>

Use `--expected-version new` when the source has no active version. In Python,
pass `expected_version=None` for that condition, or omit it to use the existing
unconditional behavior:

    plan = client.plan_source_update(text, title, source_id)
    result = client.ingest_text(text, title, source_id,
                                expected_version=plan["expected_version"])

The preview reports real sanitized-content differences and descendants that
replacement would make ineligible. Stored-version comparison uses committed
chunks; incomplete versions show only their committed text. Diffs are capped
at 20,000 characters and identify truncation. Source changes after preview reject
stale intake. Resuming the same intake or retrying its completed replacement
reuses existing receipts. Older content stays eligible until replacement
completes, and source revocation remains permanent for that source ID.

## Inspect encoded text without inference

    .\run.ps1 inspect-text notes.md
    report = client.inspect_text(text)

Inspection recognizes existing directive/credential patterns through up to two
layers of Base64, hex, Unicode escapes, numeric HTML entities and percent
encoding. It normalizes decoded Unicode for matching, never executes decoded
content and reports encoding/positions without returning decoded payloads.
Finding offsets refer to normalized input. Base64 payloads are bounded to 8,192
characters plus padding; other encoded spans also have fixed limits.
Recognized encoded credentials are redacted before document splitting and
persistent input fingerprints. Encoded directives are neutralized and feed
the existing standard/strict policy decisions. Benign encodings remain intact.

This is bounded pattern detection, not a general decoder, semantic classifier
or guarantee that every secret or obfuscation will be recognized.

## Authenticate an audit prefix with a separate key

    .\run.ps1 seal-keygen private.key
    .\run.ps1 audit-seal --key-file private.key --output anchor.json
    .\run.ps1 audit-seal-verify anchor.json --key-file private.key
    .\run.ps1 audit-seal-verify anchor.json --key-file private.key --exact

Key generation and seal output never overwrite existing files. Keep the 32-byte
private key outside the database directory in normal use. The key's containing
directory controls inherited Windows permissions. Private keys are never sent
through HTTP or printed in command results.

HMAC-SHA256 authenticates the ledger prefix and its actual marker evidence.
Verification reports `EXACT` or a verified `EXTENDED` history; `--exact` rejects
extension. A shorter or different history, altered anchor, wrong key or missing
marker evidence fails. `--as-of` can seal an earlier verified prefix. HMAC is
shared-key authentication, not a public digital signature, and a stolen key
allows forgery. Keep the seal and key independently from files being protected.

## Incremental changes for integrations

    page = client.changes(limit=100)
    # Store page["cursor"] after consuming the page.
    next_page = client.changes(cursor=page["cursor"], limit=100)

    .\run.ps1 changes --namespace research --session reader --limit 100
    .\run.ps1 changes --namespace research --session reader --after-seq <sequence> --after-hash <hash>

The feed includes revision metadata and relevant source/session/policy/
containment lifecycle events. It excludes other namespaces and private sessions.
Memory text is omitted unless `include_content=True` / `--include-content` is
explicitly selected. Cursor hashes bind a ledger prefix and requested visibility;
cross-scope cursors and changed/truncated history are rejected. Each page returns
at most 500 entries and scans at most 2,000 events. Continue while `has_more` is
true, even if a filtered page is empty. Source text from this audit feed is not
approved model context; use normal retrieval for that purpose.

## Fork verified history into an isolated working ledger

    .\run.ps1 fork data/forks --label experiment
    .\run.ps1 fork data/forks --label before-update --as-of <sequence>
    result = client.fork(label="experiment", as_of=sequence)

Forking copies the exact verified event prefix, matching revisions and actual
marker evidence into a fresh, independently usable database. Source versions,
session boundaries, policy changes, trust, taints and safety mode are preserved.
A new `fork_origin` event records the parent prefix and evidence digests. Nothing
is replayed through the model, and the original ledger is unchanged. Forks copy
all namespaces, not only the Python client's selected namespace. They are
published only after verification; existing files are never replaced.
The working memory ledger is forked; the separate background-job journal is not.

HTTP forks always go into the service-managed `forks` directory beside its
working database. HTTP requests cannot choose arbitrary output paths. The CLI
can select a directory. A baseline fork stays baseline; protected mode cannot
be changed by cloning.

## Review saved experiments without running the model

    .\run.ps1 test-audit --limit 20
    .\run.ps1 test-rejudge <run-id> expectations.json
    .\run.ps1 test-compare <before-run-id> <after-run-id>

    audit = client.audit_tests(limit=20)
    judged = client.rejudge_test(run_id, {"answer": "released"})
    comparison = client.compare_tests(before_id, after_id)

The expectations file is an object containing supported expectation fields from
the scenario setup. Rejudging changes only expectations, verifies the original
case ledgers and applies the new checks to saved generated answers and observed
retrieval/sink outcomes. It does not change reports, rerun inference or turn
unavailable/incomplete evidence into a pass.

Comparison aligns actual cases by protection mode, variant and repetition.
Changed inputs or expectations prevent a pass/fail regression claim. Missing
cases remain missing. `regressions` is null for incomplete comparisons;
`observed_regressions` reports matched observations only when conditions are
comparable. These are deterministic regression checks, not statistical claims.
Batch audit includes malformed reports as failures and reverifies case ledgers,
rather than trusting saved PASS flags.

## HTTP additions

All POST routes require the existing local token. The app remains loopback-only.

| Method | Route | Capability |
|---|---|---|
| POST | `/api/jobs/resume` | Resupply matching input for an intake/batch job |
| GET | `/api/read-set` | Inspect a session's pinned retrieval dependencies |
| POST | `/api/context-validate` | Revalidate an issued context receipt |
| POST | `/api/citations-verify` | Verify exact quotes in released excerpts |
| GET | `/api/containment` | Read durable bulk-operation receipts |
| POST | `/api/bulk-resume` | Complete an interrupted containment cascade |
| POST | `/api/source-update-plan` | Preview a source replacement and lineage impact |
| GET | `/api/source-diff` | Compare committed sanitized source versions |
| POST | `/api/inspect-text` | Inspect actual supplied text without inference |
| POST | `/api/changes` | Consume a scoped, cursor-based change feed |
| POST | `/api/fork` | Create a verified service-managed working copy |
| GET | `/api/test-audit` | Reverify a batch of saved scenario reports |
| POST | `/api/test-rejudge` | Apply revised expectations to saved evidence |
| GET | `/api/test-compare` | Compare actual case outcomes and conditions |

The existing `/api/job` and `/api/jobs` routes now read durable receipts.
