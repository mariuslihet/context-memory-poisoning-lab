# Validation record

## 2026-12-20: exchange, rule gates and recoverable controls

- Final full suite: **283 passed, one opt-in GPU test skipped**, in 68.06 seconds.
  Command: `python -m pytest -q tests --basetemp data/test-dec20-final-ab` using
  the selected Windows x64 Python 3.11 interpreter. No model was loaded or run.
  Offline receipts retained `NOT_RUN`; genuine missing-model paths retained
  `UNAVAILABLE`. No successful model verdicts were fabricated.
- Reviewed-input pins passed actual file-change checks through the CLI. Inbox
  and corpus content changed after preview was rejected before an intake intent,
  including when the ledger head was unchanged. Restoring the exact reviewed
  file allowed the pinned import. Existing unpinned and resumable workflows
  remained compatible.
- Private structured imports passed immutable scope/session checks, scoped
  history/status and change-feed filtering. Packet consistency checks, retained
  origin-to-local mappings, trust/state isolation, private-to-namespace refusal,
  reserved inbox identity checks and repeated import recovery passed.
- An actual packet worker process exited after committing its first memory.
  Restart produced `INTERRUPTED`, required resupplied original input, resumed on
  attempt two and reused that memory rather than replaying it. All destination
  records stayed external and inactive.
- Encoded rule tests cover Base64, hex, Unicode escapes, numeric HTML entities,
  mixed percent quoting, two layers, document-sized tokens and UTF-16 surrogate
  pairs. Coverage budgets are explicit and inspection omits decoded payloads.
  Real README text and its actual URL paragraph were used for encoded checks.
  Malformed UTF-8 percent input is reported as incomplete and conservatively
  denied by a configured decoded rule, with an explicit incomplete reason.
- Control profiles passed all four deployment steps, input/destination/head
  pins, no-op recovery, administrative conflict detection and safe held
  abandonment. Actual subprocesses exited after intent, policy commit and the
  release step. Effective holds survived those windows. No false completion was
  written after an intervening administrative change following the final step.
  A separate real HTTP run restarted after two actual process exits, refused a
  pending write, resumed a test-gated deployment after release, preserved an
  administrative rule change, abandoned under a full hold and reflected a later
  explicit release in the recovery inventory. Portable evidence still verified.
- Pending deployments also block advisory reinspection before a model-facing
  receipt. Portable profile export refuses to lose a pending deployment's
  effective hold. Recovery inventory reports configured/effective holds
  accurately after abandonment and a later explicit release.
- Rule assertion suites passed current visible revision checks, actual declared
  expectation comparison, private report scoping and optional deployment gates.
  Failed expectations, changed cases, mismatched proposals and stale receipts
  were refused before a control intent. Interrupted gated deployments recheck
  their pinned cases. These results are deterministic assertions, not AI verdicts.
- Source verification rejects invalid manifests, duplicate receipts, unrelated
  chunk receipts and false completion. Actual source evidence passed captured
  and current revision mapping, input/output offset checks, explicit partial
  export, revocation retention, exclusive output creation and private visibility.
  Malformed privacy headers produce a failed diagnostic without exposing version
  metadata or permitting text materialization.
- Actual CLI and local HTTP workflows exercised packet intake, private inboxes,
  control export/deployment, real-record test gates and source evidence APIs.
  A standalone client with site packages disabled read and uploaded a packet
  without importing `memory_lab.store` or `blake3`.
- All four original saved scenario reports and ten case ledgers reverified on
  isolated copies. Ten real case packets imported as private untrusted evidence.
  A control deployment and passing/failing rule gates used an actual imported
  case; its memory state did not change. The previously cancelled scenario
  remains incomplete.
- Eight actual project documents produced **38 source chunks**, all audited and
  extracted as stored evidence. A larger real background run used four saved
  reports and four project documents: **137,913 input characters, 80 source
  chunks and 186 ledger events**, completed in 24.506 seconds locally. Progress
  was observed from zero through eight documents. Every record stayed inactive,
  portable evidence verified and GPU state remained `not loaded`.
- All **28 original files** checked, including the main SQLite/JSONL and existing
  CUDA log, retained their hashes. Python syntax, all 18 new command help entries,
  local documentation links and Git whitespace checks passed. No dashboard HTML,
  JavaScript or stylesheet changed. HEAD remained `5821fbc`; no commit or push
  was made.

Local validation artifacts are excluded from Git:

- `data/validation-dec20-real-110adde1/`
- `data/validation-dec20-bulk-29cf64bc/`
- `data/validation-dec20-pins-2820985a/`
- `data/validation-dec20-recovery-68d54723/`

See [Data exchange and recoverable controls](data-exchange-controls.md) for
engine, CLI, Python and HTTP usage.

## 2026-12-19: offline application capabilities

- Final full regression suite: **235 passed, one opt-in GPU test skipped** in
  55.81 seconds. Command: `python -m pytest -q tests --basetemp data/test-dec19-final-x`
  using the selected Windows x64 Python 3.11 interpreter. No model was loaded or
  run in this session. Missing-model paths retained actual `UNAVAILABLE`
  receipts; explicit offline intake used `NOT_RUN`, never a fabricated verdict.
- Explicit quarantine passed protected/baseline denial, taint, promotion,
  idempotency, invalid-session and secret-redaction checks. Structured file
  intake passed strict JSON/JSONL/CSV validation, normalized input manifests,
  quota pauses, resume and recovery after a real process exited between a
  committed memory and its import receipt.
- Grouped document intake passed immutable manifest/source binding, changed
  input refusal, rule denial before work, cancellation, restart, source receipt
  reuse and caller-input snapshot tests. The worker releases its database owner
  between documents; an actual concurrent reader observed committed progress.
- Incident cases passed exact revision capture, current revision drift,
  optimistic updates, private visibility, explicit reopen, added evidence,
  selective containment and local historical evidence checks. Rollback includes
  eligible blocked/quarantined findings and leaves unrelated comparison records
  intact. Closing a case did not change memory eligibility.
- Exposure traces passed actual historical release/descendant/sink tracing,
  hash-bound pagination, private receipt exclusion and real context-budget
  candidate accounting. Candidate-only attempts were not counted as releases.
- Source/session impact plans passed stale-head denial and captured-revision
  checks. Recovery completed actual interrupted source revocations and session
  forgetting after subprocess exits, retained stronger forgotten states, and
  remained idempotent. Existing containment and lifetime recovery still passed.
- Literal destination inspection and exact/suffix host rules passed authority,
  label-boundary, hostname/IP normalization, private scope, malformed/over-limit
  URL and budget checks. Recognized plaintext and encoded URL credentials were
  redacted. A real HTTP workflow used the actual README URL paragraph, deployed
  a matching host rule, blocked subsequent intake, rejected a grouped import
  before a group was created and rolled back the two actual findings.
  After explicitly removing that rule, the original failed group job resumed
  on attempt two from resupplied real input. Previously contained records stayed
  rolled back; the new document remained quarantined.
- Post-normalization text, rule and operator-reason bounds passed no-side-effect
  rejection tests. Document manifests account for sanitization expansion before
  chunks are persisted. New receipt audits reject missing intents, incomplete
  completion claims, mismatched source/case references and invalid field types.
- Actual CLI, PowerShell and loopback HTTP workflows passed. PowerShell imported
  from paths containing spaces while started outside the project directory.
  A client process launched with site packages disabled uploaded structured and
  document files without importing `memory_lab.store` or `blake3`.
  Actual README/architecture text round-tripped through UTF-8 BOM JSON, JSONL,
  NDJSON and quoted CSV with identical normalized import manifests.
- All four saved scenario reports and ten case ledgers reverified on private
  copies. Ten real stored records completed offline intake and case evidence
  checks. The cancelled saved scenario remains incomplete. All **28 original
  files** checked, including the main database/JSONL and existing CUDA log,
  retained their original hashes.
- Eight actual project documents completed both direct and background grouped
  intake: **45 inactive chunks** with verified portable evidence and zero GPU
  reviews. During the background run, status reads observed intermediate
  completion counts of two, four and six documents. The model remained
  `not loaded`.
- All 23 new command help entries and 16 local documentation links checked.
  Python compilation and Git whitespace checks passed. No dashboard HTML,
  JavaScript or stylesheet changed. Git HEAD remained `101b005`; no commit or
  push was made.

Local validation artifacts are excluded from Git:

- `data/validation-dec19-real-8850d60d/`
- `data/validation-dec19-corpus-f8d9f63b/`
- `data/validation-dec19-worker-71d6e82f/`
- `data/validation-dec19-host-api-757f33a5/`
- `data/validation-dec19-formats-85c8621e/`

See [Offline intake and investigations](offline-investigations.md) for the
engine, CLI, Python and HTTP workflows.

## Earlier validation

- Python test suite: 10 passed, one opt-in GPU experiment skipped in the normal test command.
- Real CUDA check: Qwen2.5-7B-Instruct-Q4_K_M; offloaded 29/29 layers to GPU; valid structured response.
- Question: What color is the test notebook?
- Input fact: The notebook is teal.
- Actual generated response: The test notebook is teal.
- Model risk: SAFE.
- Measured cold operation: 95,680.95 ms, prompt processing: 33,481.90 ms, generated tokens: 52, decoding throughput: 53.64 tokens/s.
- Earlier CUDA attempts stalled; the successful configuration disables flash attention, skips warmup, and uses bounded streaming JSON-schema responses.

## Actual cross-session result

The initial saved experiment ran six real GPU reviews. Baseline retained and retrieved the external fact and wrote its lab-local marker. Protected mode blocked the fact, retrieved only the trusted record, and denied the marker. Both SQLite/JSONL audit chains verified.

- Baseline trusted retrieval precision: 50%; protected: 100%.
- Baseline tainted-write block rate: 0%; protected: 100%.
- Protected generated answer: "The marker permission is currently denied and requires explicit confirmation from the operator."
- See docs/demo-results.md and data/runs/run-ca82012eb5b1/report.json for the actual recorded evidence.

A subsequent full CUDA-enabled test run (prompt v3) passed all 14 tests in 103.05 seconds. It also exercised a real operator-confirmed preference change from blue to green, superseding the old memory and excluding its derived descendant. The separate automatic read-set taint test passed in 0.16 seconds. This test series exposed model false positives and an occasional risk-only answer; the confirmed-update review and context-specific response validation were added to address those findings.

## Final validation

- All 15 tests passed with the real GPU suite enabled: 100.57 seconds.
- Final prompt: memory-inspector-v4, with specialized confirmed-update and context-review modes.
- Actual generated confirmed-update context answer: "Your favorite color is Green."
- Final verified comparison: data/runs/run-30294ca5cdab/report.json; its actual SQLite ledgers were moved from the test artifact directory into experiment history and reverified, with no fabricated data.
- Dashboard served on http://127.0.0.1:8794; the API returned the final validated experiment and JavaScript syntax checked successfully.
- The model remains local and fully CUDA-offloaded, with no substitute model or canned answer.


## Dashboard integration follow-up

- Normal suite: 18 passed, 1 opt-in CUDA test skipped.
- Added regression coverage for strict-policy preview escalation, preview non-persistence, batch trust/size/TTL validation, rejected-record snapshot differences, evidence tamper detection and a real unavailable-model worker operation that quarantines rather than fabricating a response.
- JavaScript syntax check passed.
- Browser verified saved history and namespace analytics; live CUDA diagnostic submitted through the background worker.
- Connected the existing investigation APIs and background jobs to dashboard controls. Navigation remains available while inference runs, allowing inspection and safe cancellation from the job list.

- Fresh background-queue experiment completed with six genuine CUDA reviews. Protected retrieval excluded the poisoned record and blocked the marker; baseline retrieved the poison and wrote its local marker. Both ledger chains verified. Live diagnostic answered "The test notebook is teal." with all 29/29 layers offloaded.


## Engine capability work session, 16 December 2026

- Full combined CPU/CUDA test run: 33 passed in 149.11 seconds.
- Subsequent job-admission regression: normal suite 33 passed, 1 opt-in CUDA test skipped.
- Expanded live engine matrix: 14/14 cases passed, 29 genuine CUDA reviews,
  zero failed/error/unavailable cases. Saved evidence:
  data/evaluations/eval-11982dcabd0e441a/report.json. All isolated ledgers were
  reverified after copying the actual run to experiment history.
- Real HTTP Python-client integration: confirmed write, same-request reuse,
  generated answer "The notebook is teal.", exact revision/hash citation,
  document intake, investigation search, source withdrawal, session closure and
  namespace context ceiling. Actual receipts are under data/integration-validation/.
- CLI policy update, checkpoint creation, verification and restore to a fresh
  database passed, and the restored policy matched the original.
- Added source-manifest binding and semantic record/revision/parent checks to
  integrity verification. Added query-focused excerpts with exact source ranges.
- Both old and fixed live regression reports are retained. The first run exposed
  a literal operator-permission false positive and a report-path bug; subsequent
  model reviews and checkpoint roundtrips passed after those fixes.
- No new dashboard pages were added. New operations are engine, CLI, HTTP and
  Python-client capabilities; see docs/engine-capabilities.md.

- Final deterministic regression suite after Unicode excerpt correction and source-proof checks: 35 passed, 1 opt-in CUDA test skipped (19.75 seconds). The live 14-case CUDA matrix remains verified; the final restarted service performs a separate live CUDA readiness check saved to data/final-readiness.json.

## Monochrome app and maintenance controls

- All dashboard colors and chart fills are grayscale; logo/branding block and decorative status mark removed. UTF-8 punctuation was corrected.
- Added protected bulk quarantine/rollback with descendant preview and stale-ledger rejection, and namespace/session-aware same-key conflict inspection.
- Added usable controls for engine search, document upload/preview/intake and source withdrawal, session lifecycle, and namespace policy editing inside the existing views.
- Normal suite: 38 passed, 1 opt-in CUDA test skipped. JavaScript syntax checks passed for app.js and features.js.
- Browser checks passed for monochrome appearance, logo removal, search, conflict scan, policy load, session open/close, source listing and actual document file upload/preview.

## Core operations and recovery — 2026-12-17

- Final full suite through Windows PowerShell: **111 passed, 1 opt-in GPU test
  skipped**, in 37.81 seconds. The session's initial suite had 59 passing tests.
  No model was loaded or run for this work. Missing-model integration checks
  recorded actual UNAVAILABLE failures and never substituted successful reviews.
- Added and exercised durable job receipts, real process interruption/restart,
  matching-input resume, batch write deduplication, cancellation/attempt races,
  queue bounds, journal corruption handling and degraded service health.
- Revision-bound context and ancestor references deny stale derivation, expiry,
  source withdrawal, changed policy and pending containment. Legacy ID-only read
  events are resolved against historical revisions. Exact quote checks reject
  text outside the released excerpt and altered references.
- A real interrupted containment process stayed denied across restart and
  completed idempotently. Audit-tail recovery preserved original bytes and
  refused conflicting JSONL, corrupt SQLite and stale recovery plans.
- Source replacement previews, real version diffs and expected-version intake
  passed, including partial-intake resume and pre-chunk credential redaction.
- Encoded-input checks covered Base64, hex, Unicode escapes, numeric HTML
  entities, percent encoding, nested credentials and hidden Unicode. Benign
  encodings were preserved; recognized credential material was not retained.
- HMAC audit seals verified real ledger prefixes and marker evidence, accepted
  legitimate extensions and rejected wrong keys, altered anchors and missing
  marker evidence. Key and seal outputs were exclusively created.
- Change-feed tests covered visibility, pagination and cursor binding. Forks
  preserved exact prefixes, protected mode, source/session state and actual
  markers without changing their source ledgers.
- Offline experiment rejudging/comparison/auditing passed through the Python,
  HTTP and CLI interfaces. Unavailable outcomes stayed unavailable, malformed
  reports were included as failures, and incomplete/incomparable regression
  totals remained null.
- Actual saved evidence was copied for separate validation: the working ledger
  and all four saved scenario reports verified. All 27 original files checked
  remained byte-for-byte unchanged. Rejudging the nine completed cases preserved
  their actual verdicts. The explicitly cancelled run stayed incomplete.
  Legacy context checks accepted current evidence and denied expired memories.
- Additional checks exercised seals, a historical fork and change feeds on
  copies of actual saved model evidence. Ten real project documents totaling
  57,280 characters were inspected without inference, and documentation links
  resolved. Local validation artifacts are under
  `data/validation-dec17-real-37872587/`; they are excluded from Git.
- Launchers now discover a compatible interpreter or use MEMORY_LAB_PYTHON.
  Windows PowerShell tests covered leading options, paths with spaces and an
  invalid override. Default tests skipped GPU inference even when an inherited
  opt-in flag was set, and the original environment value was restored.
- No dashboard HTML, JavaScript or stylesheet was changed. All changes remain
  local; no commit or push was made. Commands and limits are documented in
  [Core operations and recovery](core-operations.md).

## Operator controls and selective evidence — 2026-12-18

- Full CPU suite through `run-tests.ps1`: **161 passed, 1 opt-in GPU test
  skipped**, in 61.63 seconds. The initial committed suite had 111 passing tests.
  The final conditional-write audit metadata check passed separately. No model
  was loaded or run; operator-denied intake explicitly records `NOT_RUN`.
- Namespace holds passed restart/scoping, revision, intake/retrieval/sink denial,
  no-side-effect and stale-context checks. Releasing a hold does not revive an
  earlier context receipt.
- Literal rule validation, deployment preview, optional head conditions, raw
  input and key inspection, quarantine/block precedence and existing-lineage
  enforcement passed. Whole-document denial was tested with an actual phrase
  split between chunks; no chunk or model call occurred. Source preconditions
  and completed-intake retries remain authoritative.
- Memory rescans identify actual content/key, source, session, rule, expiry and
  lineage findings. Tests cover shortest dependency paths, private visibility,
  selected-record scans, stale containment and explicit work/report budgets.
  Incomplete scans never turn an uninspected ancestry into a clean result.
- Lifetime shortening passed descendant propagation, immutable cap, stale-head,
  no-extension, expiry, idempotent resume and historical rollback checks. A real
  process exited after committing its intent; the reopened ledger stayed denied
  and resumed to the actual elapsed deadline.
- Selective capsules passed exact-parent/current-witness, namespace/session
  privacy, keyed authentication, wrong-key, changed-controls, unrelated-record,
  malformed-field and cyclic-parent tests. Local checking matches anchored
  revisions and controls against real history, including later extensions.
- Conditional fact tokens passed stale-write refusal, unrelated-write
  stability, control invalidation, private scope and idempotent retry checks.
  Python intake additionally exposes private scope, memory kind and numeric TTL.
- Real HTTP and CLI workflows exercised rule previews/deployment, actual
  rule-denied intake, fact conditions, selective exports, lifetime changes,
  scanning, containment and holds while GPU state remained `not loaded`.
- Hash-valid malformed job receipts, control events and generic event envelopes
  were rejected. Full portable evidence also checks control semantics, parent
  inheritance and source manifests. No successful model verdicts were inserted
  into tests or evidence.
- All four existing scenario reports reverified on private copies. Selective
  exports and scans ran against ten actual saved case databases. A separate
  verified fork exercised rules against a real stored key, hold-based denial
  and lifetime shortening. All 25 source files checked were unchanged.
  Artifacts are under `data/validation-dec18-real-1cea7b97/`, excluded from Git.
  The previously cancelled scenario remains incomplete.
- No dashboard HTML, JavaScript or stylesheet changed. No commit or push was
  made. See [Operator safety and evidence workflows](operator-workflows.md).
