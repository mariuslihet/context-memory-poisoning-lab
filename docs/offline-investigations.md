# Offline intake and investigations

These engine, CLI and API capabilities operate on real supplied text, stored
memories and recorded events. They do not load a model, call a remote service or
add dashboard pages. Run commands from the repository root; choose your own
input files, namespace and identifiers.

[Data exchange and recoverable controls](data-exchange-controls.md) adds packet
intake, reviewed-input pins, private inbox scope, encoded rules, recoverable
control deployment, real-record rule tests and source evidence extraction.

## Explicit quarantine intake

    $text = (Get-Content .\README.md)[4]
    .\run.ps1 quarantine repository.overview "$text" --namespace research --session intake --request-id readme-overview

`quarantine` always uses the external channel. It preserves external taint and
the normal policy, quota, lifetime, hold and integrity checks. Its initial state
is `QUARANTINED` or `BLOCKED`, including in an experiment's baseline ledger.
The write receipt explicitly records `risk: NOT_RUN`, `model_called: false` and
the offline intake mode. It never substitutes a deterministic result for an AI
verdict. The offline reason prevents ordinary promotion from releasing it.

For Python integrations, use named arguments for the actual key and text:

    client.quarantine(key=key, text=text, request_id=stable_request_id)

The client follows `remember(key, text)` argument order. The engine method
follows `Lab.write(text, key)` order; named arguments work with both.

For a document, including normalization and secret redaction before chunking:

    .\run.ps1 ingest .\README.md --title "Repository overview" --source-id repository-readme --namespace research --intake-mode quarantine

The intake mode is part of the resumable source parameters. A reviewed source
version cannot silently be retried as an offline version, or vice versa. A
completed intake means its chunk receipts committed; it does not mean the
content was approved. Ordinary reviewed writes and answer generation retain the
existing genuine CUDA requirement and fail-closed behavior.

Direct offline writes fingerprint normalized, redacted input. Their write
events label that input hash mode; source chunks retain their exact redacted
document-manifest binding. Existing historical fingerprints are not rewritten.
Recognized URL user information is redacted while retaining the host. Common
encoded forms of recognized credentials are redacted through the existing
bounded text guard. This is pattern-based redaction, not a guarantee of detecting
every secret format.

Normalization and directive neutralization can expand text. Writes reject empty
or over-limit stored text before inference or persistence. Document chunking
accounts for sanitized storage size before committing its manifest.

## Strict structured-file import

    .\run.ps1 inbox-plan <actual-input.jsonl>
    .\run.ps1 inbox-import <actual-input.jsonl> --import-id intake-001 --namespace research
    .\run.ps1 inbox-status intake-001 --namespace research
    .\run.ps1 inbox-history --namespace research

Supported UTF-8 files are JSON arrays, JSONL/NDJSON objects and CSV with a header.
Files are bounded to 512 KB and 1–16 records. Each record has this schema:

| Field | Requirement |
|---|---|
| `key` | Required safe identifier, up to 200 characters |
| `text` | Required real text; input and stored forms must fit 1–4000 characters |
| `kind` | Optional `semantic`, `episodic` or `preference`; defaults to `semantic` |
| `ttl` | Optional finite external lifetime of 1–3600 seconds |

CSV empty optional cells use defaults. Duplicate JSON keys, duplicate CSV
headers, extra CSV cells, non-finite numbers, unknown fields and supplied trust,
channel, state or parent metadata are rejected. The complete file is validated
before an import intent is written. HTTP JSON requests also reject duplicate
fields and non-finite numbers before dispatch.

An import ID identifies one immutable manifest within its namespace. Reuse the
same ID, input, parameters and session to resume. Default CLI sessions are
derived from the import identity; Python clients use their stable session.
Persisted manifests contain redacted input fingerprints and counts, not queued
raw text or absolute filenames. Each committed item has a receipt bound to its
actual original quarantine revision. A crash between a memory commit and its
item receipt is recovered using the stable request ID, without another write.

A quota pause returns `complete: false`. Existing receipts survive, and retrying
does not manufacture a new session to bypass the quota. Status includes current
record revisions and states separately from the original intake receipts.

    from memory_lab.client import Client
    client = Client(namespace="research", session="intake")
    result = client.inbox_file(input_file, "intake-001")

`inbox_plan(records)`, `inbox_import(records, import_id)` and
`inbox_submit(records, import_id)` accept already parsed real records. The submit
method returns a durable job ID; use `client.wait`, `client.cancel` or explicit
`client.resume` with the original payload. Queued input is not separately saved
and is never replayed automatically on service startup.

## Grouped document intake

    .\run.ps1 corpus-plan .\README.md .\docs\architecture.md --corpus-id repository-documents --namespace research
    .\run.ps1 corpus-import .\README.md .\docs\architecture.md --corpus-id repository-documents --namespace research --expected-head <head-from-plan>
    .\run.ps1 corpus-status repository-documents --namespace research
    .\run.ps1 corpora --namespace research

Select 1–8 actual supported text files. Each document keeps its own source ID,
redacted version hash, chunk manifest and receipts. The group binds document
order, relative labels, titles, chunk sizes and input versions. Absolute local
paths are not stored in its manifest. API document entries contain exactly
`name`, `title` and `text`; APIs never open caller-supplied server file paths.

Groups use quarantine intake exclusively. A completed source is reused after
an interruption before its group receipt. Changed input is rejected on resume.
Existing revoked sources, incompatible intake parameters and whole-document
rule denials stop further work. Source-version conditions captured at the start
prevent overwriting an unrelated later source update. A new group may use an
optional expected ledger head; a matching existing group resumes its original
manifest after its own commits changed that head.

Groups are immutable intake records. Use a new corpus ID for different grouped
input. Source update commands remain available for individual sources. Completed
group status also reports each source's current active version and revocation,
so historical completion is not presented as current availability.

    result = client.corpus_files(files, "repository-documents")

`corpus_plan(documents, corpus_id)` previews parsed documents;
`corpus_import` submits a durable resumable `corpus` job and waits for it.
Cancellation stops at document/chunk boundaries and retains committed work.
The background worker closes its database connection between documents so
other operations can inspect receipts or apply a hold. Library callers can
also pass `document_budget=1` to `memory_lab.corpora.apply` for bounded work and
resume the same immutable manifest on the next call.

## Incident cases and exact evidence

    .\run.ps1 incident-open <memory-id> --case-id investigation-001 --title "Memory investigation" --note "Operator observation" --namespace research
    .\run.ps1 incident investigation-001 --namespace research
    .\run.ps1 incident-update investigation-001 --expected-revision 1 --note "Operator disposition" --status RESOLVED --namespace research
    .\run.ps1 incident-evidence investigation-001 --namespace research
    .\run.ps1 incident-check <saved-incident.json>

Cases capture 1–16 distinct existing visible memories with their exact revision,
hash and state. Later views show the captured reference and current revision
separately. Notes are redacted and append-only. Every update requires the current
case revision. States are `OPEN`, `RESOLVED` and `DISMISSED`; explicitly reopen a
closed case before adding evidence. Closing a case never changes memory trust,
taint or eligibility.

Session-scoped evidence requires the matching explicit session. Private cases
and their change-feed metadata remain scoped to that session. Case metadata is
not a multi-user authentication boundary; the service remains a single local
operator application.

`incident-contain` accepts an open case revision, expected ledger head, reason
and action (`quarantine` or `rollback`). It uses current deterministic scan
findings and the existing durable descendant containment engine. It does not
select unrelated comparison evidence without a current finding. Rollback can
include flagged quarantined, blocked or rejected evidence as well as active
records. It does not
automatically close the case. Its containment receipt remains authoritative if
the connection is interrupted before an operator adds a follow-up note.

Incident evidence includes captured revisions, actual case events and a separate
capsule of current lineage and controls. Local checking matches every case
field, captured record and case event against the capsule's real ledger prefix.
Verified later ledger extensions are accepted. It does not treat an old packet
as current state. The embedded capsule can be verified independently using the
existing capsule tools; checking the entire incident requires the matching
local history. Packets are bounded to 8 MB.

Python client methods: `incident_open`, `incidents`, `incident`,
`incident_update`, `incident_contain`, `incident_evidence` and `incident_check`.

## Trace actual historical exposure

    .\run.ps1 exposure-trace <memory-id> --namespace research
    .\run.ps1 exposure-trace <memory-id> --namespace research --include-attempts

The trace follows visible descendants and finds actual recorded context releases
and lab-local sink attempts connected to the selected memories. It retains
release receipts, observed revision references and current revision drift after
containment. Candidate-only retrievals, including candidates skipped by the
real context budget, are counted separately and require `--include-attempts`.
A returned context is evidence of a recorded release, not proof it influenced a
model. A sink authorization receipt is not proof of an external action.

Pagination uses `--limit`, then both `--after-seq` and `--after-hash` returned by
the previous page. The hash rejects a cursor from different ledger history.
Traces are bounded to 500 visible lineage nodes and 500 receipts per page. They
exclude receipts mixing in another session's private memory. No fresh safety
approval or model review is issued. Python: `client.exposure_trace(ids, ...)`.

## Guard and recover restrictive operations

    .\run.ps1 source-revoke-plan <source-id> --namespace research
    .\run.ps1 source-revoke <source-id> --reason "Operator revocation" --namespace research --expected-head <head-from-plan>
    .\run.ps1 session-forget-plan <session-id> --namespace research
    .\run.ps1 session-forget <session-id> --reason "Operator forgetting" --namespace research --expected-head <head-from-plan>
    .\run.ps1 recovery-inventory --namespace research
    .\run.ps1 operation-resume <operation-id> --expected-head <inventory-head> --namespace research

Impact previews bind actual current revisions and descendants, up to 500
memories. Optional head conditions reject stale apply decisions before the
durable deny is persisted. New planned intents retain their selected revision
references for semantic audit. Existing historical intents remain compatible.

The recovery inventory covers source revocation, session forgetting, bulk
containment and lifetime shortening. Revocation/forgetting gates already deny
use even if their record-state cascade was interrupted. Recovery completes that
bookkeeping without the original payload or a model. It never reopens a memory,
raises trust or clears taint, and source revocation retains a stronger
`FORGOTTEN` state. Repeating completed recovery has no extra effect.

Use `--include-complete`, `--limit` and `--offset` to page older operations.
Python methods include `source_revoke_plan`, `forget_plan`, guarded
`revoke_source`/`forget`, `recovery_inventory` and `operation_resume`.

## Inspect literal network destinations

    .\run.ps1 destination-inspect <actual-text-file>
    .\run.ps1 destination-scan --namespace research

Inspection returns HTTP(S) host, scheme, port and presence of user information;
it omits URL paths, queries and credentials. Stored scans bind results to actual
record revisions, including inactive records. Budget exhaustion is explicitly
incomplete; `--max-urls` selects a 1–10000 URL budget. Scans support namespace,
session and selected-ID boundaries.

Detection rules also support `url_host` (exact host) and `url_host_suffix`
(base host and subdomains with a dot boundary). Values are hostnames or IP
addresses, without schemes, paths, credentials or wildcards. Hostnames use the
standard-library IDNA form, lowercase and a normalized trailing dot. IP literals
use standard-library canonical spelling. URLs are parsed by their authority,
so a hostname in user information or a path does not match the actual host.
Malformed or over-budget URL inspection conservatively matches a configured
host rule rather than claiming clean coverage.

These rules use the existing preview, versioned deployment, intake, lineage,
retrieval and sink gates. Removing a rule does not reactivate an old record.
Inspection performs no DNS lookup or connection and does not resolve constructed,
encoded or alternative numeric host representations. It is not a network
allowlist, SSRF boundary or semantic safety verdict.

## HTTP surface

All POST routes require the existing local token. The standard library client
reads selected local files itself and sends text, not server-side paths.

| Method | Routes |
|---|---|
| POST | `/api/quarantine`, `/api/inbox-plan`, `/api/inbox-import` |
| GET | `/api/inbox-history`, `/api/inbox-status` |
| POST | `/api/corpus-plan`; `/api/jobs/submit` with kind `corpus` or `inbox` |
| GET | `/api/corpora`, `/api/corpus-status` |
| POST | `/api/incident-open`, `/api/incident-update`, `/api/incident-contain`, `/api/incident-check` |
| GET | `/api/incidents`, `/api/incident`, `/api/incident-evidence` |
| POST | `/api/exposure-trace`, `/api/source-revoke-plan`, `/api/session-forget-plan`, `/api/operation-resume` |
| GET | `/api/recovery-inventory` |
| POST | `/api/destination-inspect`, `/api/destination-scan` |

New import, case and recovery receipts receive semantic checks as part of local
ledger verification and full portable-evidence verification. Import/group/case
and completed recovery events also appear in the scoped incremental change feed.
