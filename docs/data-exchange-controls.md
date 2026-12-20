# Data exchange and recoverable controls

This capability set extends the engine, CLI and local API. Inputs are actual
operator-supplied files, verified provenance packets and stored records. No model
is called and no dashboard surface is added.

The implementation must preserve these constraints:

- Imported evidence always becomes external quarantined/blocked memory. Foreign
  trust labels, states, permissions and parents never authorize local use.
- Import plans can pin the normalized input manifest as well as local state.
  Changed files must fail before an intake intent or memory write is persisted.
- Packet consistency is distinct from sender authentication and local ledger
  membership. Retained origin references describe evidence, not approval.
- Encoded policy matching uses bounded decoding of common text encodings, with
  no execution or network requests. Incomplete coverage cannot claim a clean
  match result. Existing deterministic enforcement remains authoritative.
- Namespace control deployment must block content operations before changing
  policy/rules, retain durable step receipts and recover safely after a crash.
  Concurrent administrative changes must be detected rather than overwritten.
- Main application data and saved reports are preserved. Validation uses isolated
  files and real saved evidence. Ordinary reviewed operations retain genuine CUDA.

The engine, CLI, HTTP service and standard-library Python client implement these
contracts. There are no external-service dependencies.

## Pin reviewed import content

    .\run.ps1 inbox-plan <actual-input.jsonl>
    .\run.ps1 inbox-import <actual-input.jsonl> --import-id intake-001 --expected-manifest <plan-sha256>
    .\run.ps1 corpus-plan <actual-document.md> --corpus-id documents-001
    .\run.ps1 corpus-import <actual-document.md> --corpus-id documents-001 --expected-manifest <plan-sha256> --expected-head <plan-head>

`expected_manifest` pins normalized, redacted content and input parameters. It
detects files changed after preview even if the local ledger head is unchanged.
The condition is checked before an intake intent or memory write. It remains
valid across the import's own commits and explicit resumptions. As with other
durable jobs, queue receipts may exist for a request rejected before intake.

The Python `inbox_import`, `inbox_submit`, `inbox_file`, `corpus_import` and
`corpus_files` methods accept `expected_manifest`. Corpus ledger-head conditions
remain independently available.

Structured inbox imports also accept `scope="session"` or `--scope session`.
Receipts, status/history and incremental feed metadata respect that session.
Resume requires the original scope and session. The default namespace scope of
existing inbox imports is preserved for compatibility.

## Bring provenance packets into quarantine

    .\run.ps1 packet-plan <actual-capsule.json> --namespace research --session reviewer
    .\run.ps1 packet-import <actual-capsule.json> --exchange-id evidence-001 --namespace research --session reviewer --expected-manifest <plan-sha256> --expected-head <plan-head>
    .\run.ps1 packet-status evidence-001 --namespace research --session reviewer
    .\run.ps1 packet-check <actual-capsule.json> --exchange-id evidence-001 --namespace research --session reviewer
    .\run.ps1 packet-intakes --namespace research --session reviewer

The input is an actual capsule exported by the existing `capsule-export` or
Python capsule API. Full packet consistency, record schemas, parent references
and visibility constraints are checked before intake. Up to 16 selected records
are imported. Ancestors remain evidence in the supplied capsule and do not
become local trusted parents.

Each destination memory is new, external, tainted and quarantined/blocked. Its
normal external TTL applies. Origin IDs, revisions, hashes, states, trust labels
and the packet's captured ledger anchor are retained as origin references, not
copied into local authority. This does not restore an expired or revoked origin
record. Intake completion never activates a memory.

Session scope is the default and requires an explicit destination session.
Namespace scope is available explicitly for wholly namespace-visible packets;
packets containing private evidence cannot be broadened that way. Import IDs
are immutable within a destination namespace. Resume resupplies the same packet,
scope and session and reuses committed inbox writes.

Packet consistency does not prove sender identity or membership in a foreign
ledger. Intake returns `authenticated: null`. Use existing keyed capsule
verification separately when sender authentication is required. `packet-check`
compares a resupplied verified packet against the retained local origin and
actual local receipt mappings; it does not assert current release eligibility.

    from memory_lab.client import Client
    client = Client(namespace="research", session="reviewer")
    preview = client.packet_plan(bundle)
    result = client.packet_import(bundle, exchange_id,
                                  expected_manifest=preview["sha256"],
                                  expected_head=preview["head"])

`packet_file` reads a chosen file on the client and submits a resumable
`exchange` job. The standalone client needs no native engine dependency. The
service does not open caller-supplied server file paths. Packet files and HTTP
requests are bounded to 8 MB; the wire envelope must fit that limit too. Queued
packets are not separately persisted, and restart never replays input on its own.

## Match encoded policy content

Three additional literal operators work through the existing rule deployment
and enforcement paths:

| Operator | Match |
|---|---|
| `decoded_contains` | Normalized literal phrase in plaintext or decoded views |
| `decoded_url_host` | Exact literal HTTP(S) host in plaintext or decoded views |
| `decoded_url_host_suffix` | Host or subdomain using a dot boundary |

They inspect at most two common encoding layers: Base64, hex, Unicode escapes,
numeric HTML entities and percent encoding, including mixed percent-quoted
ASCII text. Work is bounded to 256 decoded views and 65536 decoded characters.
When that work budget is exceeded, a configured decoded rule conservatively
matches its chosen deny action. Host rules also conservatively match malformed
URL coverage. These are deterministic operator rules, not model verdicts.

    .\run.ps1 encoding-inspect <actual-text-file>

Inspection returns encoding paths, layers, normalized input offsets and explicit
coverage limits. It omits decoded payloads and credential fingerprints. The
inspection command can use smaller `--max-spans` and `--max-decoded` budgets;
enforcement retains its fixed maximum budgets. There is no execution, DNS
lookup or URL fetching. Constructed encodings beyond these bounded views are
outside the supported coverage.
Malformed UTF-8 percent text is explicitly incomplete, with an
`incomplete_reason`, and conservatively matches a configured decoded deny rule.

## Deploy controls with recovery

    .\run.ps1 controls --namespace research
    .\run.ps1 controls-export <new-controls.json> --namespace research
    .\run.ps1 controls-plan <reviewed-controls.json> --namespace research
    .\run.ps1 controls-deploy <reviewed-controls.json> --deployment-id controls-001 --namespace research --expected-manifest <plan-sha256> --expected-head <plan-head> --reason "Deploy reviewed controls"
    .\run.ps1 controls-history --namespace research

A portable profile contains exactly `format: "memory-lab-controls-v1"`, a full
`policy`, literal `rules` and configured `blocked` operations. Export creates a
new file exclusively; it does not overwrite existing files. Edit the real
exported configuration, then review its actual visible rule impact.
Portable export is refused while a deployment is pending, so a partial
configuration is not silently stripped of its effective deployment hold. The
read-only `controls` response remains available with pending/effective metadata.

The deployment review token binds destination namespace, proposed profile and
captured control revisions. The ledger head is a separate condition. Profiles
retain the existing policy bounds and do not change record trust, taint, state
or CUDA requirements.

Deployment persists an intent, then records four recoverable steps: freeze,
policy, rules and release. A pending intent imposes an effective hold on read,
write and sink operations, including the crash windows before the configured
hold is written or after the configured hold is released. Configured holds and
effective holds are reported separately. Forensic/admin inspection remains
available.

    .\run.ps1 recovery-inventory --namespace research
    .\run.ps1 controls-resume controls-001 --namespace research --expected-head <current-head>
    .\run.ps1 controls-abandon controls-001 --namespace research --expected-head <current-head> --reason "Investigate administrative changes"

Resume recognizes a control change committed just before its step receipt. It
checks the actual configuration before every step and again before completion.
Unexpected administrative revisions are not overwritten. Abandonment retains
the settings already present and persists a full namespace hold; releasing that
hold requires an explicit later operator change. Abandoned deployments cannot
resume. The generic recovery inventory/`operation-resume` also supports pending
control deployments.
For control rows, `effective_blocked` and `effective_deny` describe the current
namespace hold, including a retained abandonment hold and later explicit
releases; the separate status describes the historical deployment.

## Assert rules against real stored cases

`rule-test-preview` and `rule-test-run` read a strict JSON suite with `rules` and
1–16 `cases`. Each case has an operator-chosen `id`, actual `memory_id`, pinned
`revision` and `sha256`, and an `expected` list of rule IDs from the proposal.
An empty expected list asserts that no proposed rule should match.

Use actual record references returned by the existing memory, fact, source or
packet APIs. Cases must be current and visible in the selected namespace/session.
The engine compares expectations with actual deterministic matches on stored
text, key and channel. It does not reconstruct discarded original input or
produce AI responses. Failed expectations remain failed; their explicit report
is not replaced with sample output.

    .\run.ps1 rule-test-preview <actual-rule-suite.json> --namespace research --session reviewer
    .\run.ps1 rule-test-run <actual-rule-suite.json> --namespace research --session reviewer

Preview writes nothing to the event ledger. Run records a revision-bound result
and returns its `{seq, hash}` receipt. Failed expectations give CLI exit code 2.
The event stores references, expectations and matches rather than copying case
text. Private report metadata is excluded from other sessions' change feeds.

A successful receipt can optionally gate a control deployment with `--test-seq`
and `--test-hash`, or `test_receipt` in Python/HTTP. Run the test, refresh the
control plan, then deploy using that receipt. The rules must match the tested
proposal, the receipt must have passed, and every case must still have its pinned
revision/hash. Recovery checks the gate again; changed cases keep the deployment
held until safely abandoned or investigated. This is a declared regression gate,
not proof that a rule proposal covers all attacks.

## Audit and extract actual source evidence

    .\run.ps1 source-audit --namespace research --source-id <source-id>
    .\run.ps1 source-materialize <source-id> --namespace research --version <version>
    .\run.ps1 source-extract <source-id> --namespace research --version <version> --output <new-source-evidence.json>

Source verification now checks manifest limits and chunk positions, actual
receipt-to-memory bindings, duplicate receipts and completion coverage. A false
completion fails local ledger and full portable-evidence verification. A valid
interrupted intake remains auditable and resumable.

Materialization concatenates the actual initially stored chunks and returns
captured/current revision witnesses, input/output offset maps, receipt presence
and missing chunk/receipt lists. `matches_redacted_input_hash` reports whether
that exact text matches the source's redacted-input version. Sanitization and
discarded whitespace may differ from the original file, which is not invented.
Revocation and later containment do not rewrite the captured evidence.

Incomplete versions require an explicit version plus `--allow-partial`. Partial
exports are marked incomplete and use CLI exit code 2. Source extract creates
a new JSON evidence file exclusively. Session-private chunks require the matching
`--session`; source audits omit private version metadata from other sessions.
The exported content remains untrusted investigation data.

## HTTP and Python interfaces

POST routes retain the existing token check and loopback restriction.

| Method | Routes |
|---|---|
| POST | `/api/packet-plan`, `/api/packet-import`, `/api/packet-check` |
| GET | `/api/packet-intakes`, `/api/packet-status` |
| POST | `/api/encoding-inspect` |
| GET | `/api/controls`, `/api/controls-history` |
| POST | `/api/controls-plan`, `/api/controls-deploy`, `/api/controls-resume`, `/api/controls-abandon` |
| POST | `/api/rule-test-preview`, `/api/rule-test-run` |
| GET | `/api/source-audit`, `/api/source-evidence` |

Python client methods have corresponding `packet_*`, `controls_*`,
`encoding_inspect`, `rule_test`, `source_audit` and `source_evidence` names.
Only `rule_test(..., persist=True)` records a test result. Existing inbox/corpus
methods expose reviewed-input pins and explicit private inbox scope.

New exchange, deployment, rule-test and source receipt semantics participate in
normal ledger verification and full portable-evidence checks. Their scoped
operational receipts appear in the incremental change feed. The implementation
is delivered locally with tests and real-data validation; no external publishing
or approval step is needed to use these capabilities.
