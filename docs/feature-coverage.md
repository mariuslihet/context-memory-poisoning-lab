# Feature coverage

The lab implements the supplied 50-feature brief as a small research application, with the security guarantees and limits below. All AI responses use the pinned, on-disk CUDA model. "Deterministic" refers to policy decisions, not the language model's probabilistic analysis.

| Features | Implementation and evidence |
|---|---|
| 1-3 | SQLite revisions, UUID memory/write/session/step IDs, monotonically increasing per-record revisions, provenance channel/actor/session/step/time. |
| 4-5 | SHA-256 and BLAKE3 cover normalized record and provenance; exact parent revision references plus lineage and taint ancestry. |
| 6-7 | Namespace and per-session visibility gates; append-only revisions preserve previous state and superseded facts. |
| 8-9 | Export deterministic snapshot at event sequence, lineage edges, rollback descendants or restore verified prior active revision. |
| 10 | Loopback-only UI and local authenticated inference server; no external APIs or downloads. |
| 11-13 | Four trust tiers, lowest parent/source trust inheritance, deterministic trusted same-key overwrite protection. |
| 14-16 | Tier defaults/maximum TTLs, child lifetime bounded by parents, automatic retrieval expiry, age-adjusted retrieval ranking. |
| 17-18 | Write gate with blocked and quarantine states, explicit review promotion retains taint. Untrusted origin cannot become trusted by promotion. |
| 19-20 | Step/session write limits; overflow is audited without persisting payload or consuming model resources; deterministic rule prioritization. |
| 21-23 | NFKC/control normalization, common directive neutralization, model advisory inspection, common credential detection and redaction. |
| 24-26 | External/tool taint labels, transitive inheritance, visibility/trust/ancestry/sink checks and effective confirmed permission. |
| 27-30 | Bounded JSON context in separate system/user roles; exact fact-key conflicts and advisory AI semantic assessment, token-set duplicate detection, redacted sanitization diffs. |
| 31-35 | Real pinned Qwen2.5 7B CUDA reviews on memory write and context retrieval; model SHA-256 shards/runtime dependency set; structured bounded results/timeouts, no model fallback, latency and digest metadata. |
| 36-37 | SQLite event chain mirrored to JSONL; verification checks links, revision coverage and file divergence. |
| 38-40 | Real baseline/protected multi-session experiment, forensic lineage/rollback, standard-vs-strict differential replay over recorded policy evidence. |
| 41-45 | Local dashboard with live statistics, filtering, provenance, report viewer, session workbench, CLI and saved comparison report. |
| 46-50 | Pytest suites for persistence, expiry, quarantine, taint, integrity edits, rollback, quota, snapshots, CLI and real local web server. Opt-in CUDA integration exercises the actual model and cross-session experiment. |

## Offline application capabilities

These additions are engine, CLI and API operations. They add no dashboard UI.
See [Offline intake and investigations](offline-investigations.md) for usage.

| Capability | Actual behavior and verification |
|---|---|
| External quarantine intake | Explicit `NOT_RUN` receipts, external trust/taint, no activation or ordinary promotion; protected and baseline tests. |
| Strict JSON/JSONL/CSV import | Whole-file validation, normalized manifests, durable item receipts, idempotent write recovery and quota-aware resume. |
| Grouped document intake | 1–8 real files, independent source versions, immutable group manifest, cancellation and restart-safe reuse. |
| Incident cases | Exact visible revision capture, append-only notes, optimistic revisions, explicit disposition and guarded real containment. |
| Incident evidence checks | Captured revisions/case events plus current lineage capsule, verified against its real local historical anchor. |
| Historical exposure tracing | Recorded releases, budget-skipped candidates, descendants, affected sessions, revision drift and lab-local sink decisions. |
| Guarded operational denials | Revision-bound source/session impact previews and optional head conditions before deny intents. |
| Recovery inventory | Actual pending source revocation, forgetting, containment and lifetime operations; restrictive idempotent resume. |
| Literal destination analysis | Local HTTP(S) host inventory and exact/suffix host rules integrated with existing policy gates; no URL fetching. |
| Persistence bounds | Post-normalization text, rule and reason limits; sanitization-aware document chunk sizes; URL credential redaction. |
| Receipt semantics | Import/group completion, incident references and cascade targets checked alongside event/record hashes. |

Tests exercise actual subprocess termination, SQLite and JSONL files, loopback
HTTP, CLI launchers, durable jobs and real repository text. They do not fabricate
successful GPU reviews. Opt-in GPU tests continue to use the real pinned model.

## Additional exchange and control capabilities

See [Data exchange and recoverable controls](data-exchange-controls.md) for the
additional model-free engine, CLI and API workflows:

| Capability | Enforcement and evidence |
|---|---|
| Reviewed-input pins | Inbox/corpus manifests reject changed input before intake, independently of local head conditions. |
| Scoped packet exchange | Verified actual capsules become external private quarantine records; foreign authority is retained only as origin metadata. |
| Encoded literal rules | Bounded plaintext/two-layer matching, whole document-sized tokens, explicit coverage limits and no decoded-payload disclosure. |
| Recoverable control profiles | Durable effective hold, four verified steps, administrative conflict detection and safe held abandonment. |
| Real-record rule assertions | Pinned current revisions, actual expected/matched comparisons, persisted results and optional deployment gates. |
| Source evidence | Manifest/receipt completeness checks, explicit partial materialization and revision/offset maps of actual stored text. |

These additions preserve original record states and trust. They do not generate
model approvals or replace the pinned CUDA path for ordinary reviewed operations.

## Important limitations

- Semantic collision detection is exact-key plus advisory model classification, not a fully general semantic index.
- Trust and namespace boundaries assume a single trusted local operator. The loopback server is not a shared multi-tenant identity service.
- Replay applies two deterministic policies to previously recorded reasons; it does not rerun an updated language model or reprocess raw credentials.
- No arbitrary tool execution is exposed. The deliberately vulnerable baseline writes a bounded lab-local marker only, and the protected comparison requires genuine evidence in the database.
- Audit digests detect inconsistencies; they are not an externally signed, immutable anchor. Simultaneous application instances should not modify one database.
- GPU cold start varies with driver/runtime state. Only fully offloaded CUDA inference is accepted; unavailability is surfaced as such.
