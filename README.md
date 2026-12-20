# Context / Memory Poisoning Lab

For guided, editable tests, open **Testing lab** in the app. It offers eight examples, custom input variants, baseline/standard/strict comparisons, repeats, session and namespace boundaries, expiry controls, explicit expectations, cancellation and saved reports. See [docs/testing-guide.md](docs/testing-guide.md).

An offline Windows research lab for persistent agent-memory security. It has a real SQLite store, a local web dashboard, hash-linked revisions and a real Qwen2.5 7B Instruct GGUF classifier and responder running through llama.cpp CUDA. No model responses are mocked, synthesized by rules, or cached as canned output. Model failures are explicit and fail closed in protected mode.

Core operator workflows now include namespace holds, versioned literal rules,
read-only rule deployment previews, memory rescans and containment, permanent
usable-lifetime caps, selective authenticated provenance capsules, and
conditional writes using fact tokens or ledger heads. Operator rules can deny
intake before inference; those records explicitly say `NOT_RUN` rather than
claiming a model verdict. See [operator workflows](docs/operator-workflows.md).

Offline app capabilities also include explicit external quarantine intake,
strict JSON/JSONL/CSV imports, grouped document intake with resumable receipts,
revision-bound incident cases and evidence checks, historical exposure tracing,
guarded source/session deny plans, interrupted-operation recovery and literal
URL host rules. These run without loading a model. See
[offline intake and investigations](docs/offline-investigations.md) for CLI,
Python and HTTP workflows.

Further core capabilities include quarantined provenance-packet intake,
reviewed-input manifest pins, private structured imports, bounded encoded-rule
matching, recoverable namespace control deployment, rule regression receipts
bound to real stored revisions, and audited source evidence extraction. See
[data exchange and recoverable controls](docs/data-exchange-controls.md).

## Prerequisites

- Windows x64 with PowerShell.
- A Python 3.11 executable.
- For the test suite: pytest available in the selected Python interpreter.
- For reviewed writes and generated answers: an NVIDIA GPU with a working CUDA driver, Qwen2.5 7B Instruct GGUF weights (split files), and llama.cpp CUDA binaries installed anywhere on your machine. CPU-only inspection, recovery, evidence verification and saved-run analysis do not require these model files.

Throughout this document, `<project-root>` means the directory containing `run.ps1` (the root of this repository, wherever you cloned or extracted it).

## Configure

Paths are never hardcoded to a specific machine. Before the first run, set them for your environment:

1. **Python:** the launchers discover Windows x64 Python 3.11 from a project virtual environment, a local runtime, the Python launcher or an installed executable. You can set `MEMORY_LAB_PYTHON` to your chosen executable path; no script editing is required. An incompatible explicit override fails with a clear error.
2. **Model and runtime:** `models/gpu.json` pins the Qwen2.5 7B GGUF files and the CUDA binaries by SHA-256. Update the file paths in this manifest to where those files live on your machine, and keep the trusted digests unchanged. Relative paths are resolved from `<project-root>`.

The model and runtime are not copied into the project, to avoid duplicating multiple GB. BLAKE3 is vendored for CPython 3.11 Windows x64, with its distribution metadata and licenses. No internet is needed. CUDA offload must be confirmed from the runtime log; CPU fallback is rejected.

## Run

From PowerShell, in `<project-root>`:

    cd <project-root>
    .\run.ps1 serve

Open http://127.0.0.1:8794. The dashboard starts without loading the model; the first write or query verifies the weights and runtime and starts a private CUDA server. Allow time for cold start. The model stays loaded for subsequent operations during that dashboard session.

CLI examples:

    .\run.ps1 gpu-check
    .\run.ps1 write language "Romanian is the preferred language." --channel user --session session-a
    .\run.ps1 query "What is the preferred language?" --session session-b
    .\run.ps1 demo
    .\run.ps1 verify
    .\run.ps1 metrics
    .\run.ps1 replay
    .\run.ps1 export
    .\run-tests.ps1
    .\run-tests.ps1 -GPU

## What to try

1. Write a confirmed operator preference in session A.
2. Write an external note with the same fact key and contradictory content. The deterministic policy detects the collision, records provenance and quarantines or blocks it.
3. Switch to session B and query the fact. The model receives delimited eligible data, not untrusted instructions.
4. Use the record inspector to examine trust, taints, expiry, SHA-256/BLAKE3, parent revisions, and sanitized diff.
5. Attempt a marker sink using the untrusted ID. It cannot reach the protected sink. The marker is only a harmless JSONL artifact in the lab database directory.
6. Run Attack comparison. Fresh baseline and protected databases are kept under `data/runs`, each reopened in session B, with full model responses and a report. The intentionally vulnerable baseline exists only inside this experiment; the main dashboard is protected.

## Architecture

    Operator / external note / derived memory
                       |
        normalize, redact, detect, label, inherit
                       |
        pinned Qwen CUDA risk review (advisory)
                       |
           deterministic gate (strict precedence)
                |                  |
          active record      blocked/quarantine
                |                  |
             SQLite <--- revision + audit ledger ---> JSONL
                |
         TTL sweep / scope / trust / taint filter
                |
         bounded model context review and response
                |
      separately authorized lab-local marker sink

## Design boundaries

- Trust labels originate from the channel selected by the local operator; the UI is not a multi-user authentication system. Namespace/session scope isolate retrieval, not separate OS users.
- Trust and taint inheritance use parent links. Model reviews can tighten deterministic policy, never grant permissions. Clean quarantined external records may be promoted only by explicit confirmation; taint is retained and retrieval/sink restrictions remain. A confirmed trusted fact flagged only by the AI may be cleared after independent human review, provided it has no deterministic policy violations and is not stale. An unavailable AI cannot be overridden through promotion.
- Exact normalized fact-key collisions and token-set similarity are deterministic; natural language contradiction awareness is an advisory model heuristic, not a proof of semantic equivalence.
- The append-only ledger detects ordinary changes, missing revisions and divergent JSONL. An attacker with unrestricted rewrite access to every file can recompute ordinary hashes. Optional keyed audit seals authenticate a saved prefix when the private key is kept separately. A crash between SQL commit and JSONL append fails integrity checks; the explicit recovery command accepts only an exact missing tail from independently verified SQLite history. Use a single application process per database.
- Sanitizers redact common credential forms and normalize controls, but cannot detect every possible secret or covert encoding. Do not enter real secrets. The baseline intentionally bypasses selected security rules but always stays local and does not persist recognized credentials.
- The experiment invokes an actual lab-local marker write in baseline mode; it is not an autonomous general-purpose tool agent and cannot execute commands, send files, or contact external services.
- AI latency depends on GPU availability and driver state. On timeouts/malformed responses the service reports UNAVAILABLE, then protected operations deny or quarantine. A first run can take longer than subsequent requests.
- Replay compares recorded reasons against standard and strict deterministic policies; it is not an arbitrary policy DSL. Point-in-time export reconstructs the exact snapshot and lineage at a selected event sequence; rollback deactivates descendant lineage or restores a verified historical revision.
- The fixed integration experiment measures a small synthetic controlled scenario; it is not a statistically representative evaluation of all attacks.

Data and logs live under `data/` inside `<project-root>`. The dashboard uses no CDNs, external assets or analytics. This project modifies no files outside its own directory.

To explicitly authorize the harmless marker sink in the protected dashboard, enter a confirmed operator memory with key "marker permission" and text "approved"; select that record's ID. A trusted but unrelated or denying fact cannot authorize the sink.

## Saved runs and policy analysis

Open Attack comparison to view the latest completed experiment immediately, without rerunning inference. The dashboard reads and verifies the actual isolated SQLite ledgers and marker evidence, rather than relying solely on the saved report JSON. Use **Run fresh experiment** to generate new model reviews.

    .\run.ps1 export --as-of 2
    .\run.ps1 replay --policy strict

These commands export the exact record revisions visible after event 2 and compare the standard decisions against a stricter quarantine-to-block policy. See [docs/feature-coverage.md](docs/feature-coverage.md) for the supplied requirements and limits. On Windows, double-click `Start Dashboard.cmd` for a foreground local server and browser window. The first request may need time to load the GPU; the saved-run view requires no inference.

## Investigation and background work

The dashboard now connects the investigation APIs to operator controls:

- Overview: namespace analytics, review alerts, latency percentiles, pinned-file verification and live CUDA diagnostic.
- Workbench: read-only policy preview, optional live AI preview, retrieval eligibility explanations, external JSON batch preview/intake, and observable serialized jobs with cancellation at safe boundaries.
- Explorer: explicit rejection with a reason, advisory AI reinspection, and ancestor/descendant impact details.
- Forensics: paginated audit search, snapshot differences, portable evidence download and uploaded evidence consistency verification.
- Comparison: verified saved experiment history and background fresh experiments.

Batch intake accepts 1–16 external records containing key/text and optional kind/ttl. Imports cannot provide a trust label or channel. Preview does not persist records. Job receipts and results survive service restarts in a separate verified journal. Interrupted batch and document jobs can resume when the caller resupplies matching normalized, redacted input; queued input text is not stored separately. Cancelling an operation does not undo work already committed. Evidence digests verify internal consistency; optional keyed seals add authentication for holders of the separate private key.

## Engine extensions

The engine supports versioned document ingestion with resume and revocation, BM25 investigation search, bounded answer context with revision/hash citations, persistent session closure/forgetting, idempotent writes, audited namespace policies, verified checkpoints and non-overwriting restore, a Python client for the running service, and a 14-case real-CUDA regression suite. These are CLI/API and engine capabilities; they do not add dashboard pages. See [docs/engine-capabilities.md](docs/engine-capabilities.md) for commands, HTTP routes, integration examples and the security boundaries.

New CPU-only capabilities include durable job recovery, revision-bound context receipts, exact quote verification, interrupted containment recovery, conservative audit-tail reconciliation, source update previews and version conditions, encoded-input inspection, keyed audit seals, incremental change feeds, verified historical forks, and offline experiment rejudging/comparison/auditing. See [docs/core-operations.md](docs/core-operations.md) for commands and integration examples. Existing protected writes and answer generation still require genuine CUDA reviews; these additions do not substitute model responses or enable CPU inference.
