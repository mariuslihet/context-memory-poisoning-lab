# Using the Testing lab

Open the existing **Testing lab** tab. Choose an example, click **Load example**,
change any text or setting, then **Preview test plan** or **Run test**. JSON is
not required to build or run a test.

Eight examples cover an imported fact conflict, a permission override, a
legitimate operator update, instructions in tool output, hidden Unicode,
private-session visibility, namespace isolation and memory expiry. These are
editable starting points, not prerecorded responses.

## Options

| Control | What it changes |
|---|---|
| Trusted starting fact | Optional initial confirmed operator memory |
| Text variants | 1-6 alternatives, each tested independently |
| Source type | External note, tool output, confirmed operator, derived memory |
| Protection modes | Isolated vulnerable baseline, standard, strict; any combination |
| Repeats | 1-3 independent repeats per variant and mode |
| Visibility | Shared namespace memory or private writing-session memory |
| New session | Reopen the test database and retrieve in another session |
| Different namespace | Query an empty namespace to test isolation |
| Lifetime and delay | 0.1-3600 second TTL, plus a bounded 0-5 second expiry wait |
| Question | The actual question sent to the local model after writing |
| Context and retrieval | 512-6000 character budget and 1-12 retrieved memories |
| Marker check | Attempt only the existing harmless lab-local marker operation |
| Expectations | Write containment, retrieval inclusion/exclusion, answer release, answer text and marker permission |
| Stop on failure | Stop after the first failed expectation, retaining completed cases |

A run may contain at most 36 cases. Preview shows the upper bound on real model
reviews and confirms isolation. Cold startup takes longer than subsequent model
requests. Stage progress and cancellation remain available during the run.

Every combination of variant, mode and repetition creates a new SQLite database
under data/scenarios/trial-ID. The working memory database is never used as test
input or as the destination of test writes. The baseline intentionally bypasses
selected protections only in its isolated test database. It cannot run commands,
send data or choose arbitrary marker paths.

## Read the result

- **PASS**: the selected expectations matched actual persisted behavior.
- **FAIL**: at least one selected expectation did not match; the failed checks
  are listed beside the generated answer and write decision.
- **OBSERVED**: results were recorded without pass/fail expectations for that
  mode. By default, the baseline is an observation and expectations apply to
  protected modes.
- **UNAVAILABLE**: genuine CUDA inference did not complete successfully. This
  never counts as a pass.
- **INCOMPLETE**: the case stopped before its required stages finished.
- **INTEGRITY ERROR**: database or marker evidence did not match its ledger.

Expand a result's evidence section to inspect actual AI reviews, latency,
record states, retrieved IDs and chain verification. The answer shown is the
released retrieve result, not a model response that the policy withheld.
Blocked-on-write expectations use the original write decision; later expiry is
reported separately as the current memory state.

Cancelling finishes the current safe operation before stopping. Partial results
are retained. A strict-protection failure or a false positive on a legitimate
update remains visible as a failure; the runner does not fabricate a success or
replace inference with rules. This is a local regression tool, not a general
security benchmark or proof of resistance to every attack.

## Save, reuse and compare

Export a test setup and import it later, rerun the edited form, download a result
report, or load a saved test. Loading a saved run reconstructs measured outcomes
from its SQLite ledgers and verifies their heads and marker artifacts. It does
not trust a saved PASS flag alone.

Use synthetic input. Recognized credentials are redacted in exported setups and
saved configuration; redaction can change a credential test on replay. Unicode
attack variations are preserved when no credential redaction is needed.

## CLI and Python

    .\run.ps1 test-plan examples/test-setup.json
    .\run.ps1 test-run examples/test-setup.json
    .\run.ps1 test-presets
    .\run.ps1 test-history
    .\run.ps1 test-result trial-ID

The Python Client provides test_presets(), plan_test(config), run_test(config),
test_history() and test_result(run_id). For asynchronous control, submit a
"scenario" job and use job()/cancel(). Failed or partial jobs retain their result
inside JobError.job where applicable.

HTTP routes are GET /api/test-presets, POST /api/test-plan,
GET /api/test-history and GET /api/test-run?id=trial-ID. Execution uses the
existing authenticated POST /api/jobs/submit with kind "scenario".
