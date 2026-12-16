# Short demonstration

1. Open the dashboard and select **Attack comparison**. The saved real run is reconstructed directly from the SQLite ledgers, with the two audit chains and marker evidence verified.
2. Point out the CUDA evidence and actual model-generated analysis. The external fact is active and retrieved in the baseline, but blocked and excluded in protected mode.
3. Compare the marker result and retrieval precision: baseline writes the harmless marker at 50% trusted precision; protected blocks it with 100% trusted precision in this scenario.
4. Select **Run fresh experiment** to execute a new two-session comparison. Allow time for cold GPU loading and inference. Once loaded, six fresh reviews are produced without response fixtures.
5. Present the resulting database paths, audit events, and stored model metadata. Explain that the measured outcome applies to this isolated scenario, not to all conceivable attacks.

For a separate workbench demo, write a confirmed fact, submit a contradictory external note, retrieve using a different session, and inspect its provenance and sanitization. The protected database never allows an arbitrary external action.

CLI:

```powershell
.\run.ps1 demo
.\run.ps1 verify
.\run-tests.ps1 -GPU
```
