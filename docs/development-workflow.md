# Development workflow

1. Describe the requirement. V5 Lite exposes requirements and proposal preview for admitted tasks. A preview does not dispatch inference.
2. Explicitly progress the proposal. Gemma authors functional changes and, in a separate linked stage, a regression. Deterministic software checks scope, hashes and candidate reconstruction, then runs the exact regression on the original and accepted snapshot.
3. Read the result via `lite_status` for `demo`. For the successful no-repair path, run these from the WindKnot-SDLC source root:

   ```powershell
   python -B scripts/Invoke-LiteMission.py --resume v5-tests
   python -B scripts/Invoke-LiteMission.py --report v5-tests
   python -B scripts/Invoke-LiteMission.py --metrics v5-tests --compact-metrics
   ```

   Use `v5-repair` instead if that is the terminal run. Inspect the sealed `candidate.patch` and verified receipt under `.local/lite/<run-id>/`; inspect the linked implementation run for source provenance and the tests run for test authorship. Baseline and candidate evaluation receipts are under `.local/v5-opencode/`. These are sensitive local artifacts.
4. Read `lite_telemetry` for `demo`. It reports engineering separately from planning. Planning is unknown until exporting the completed V2 session; set `$session` to the exact demo session ID and run from the source root:

   ```powershell
   $OutputEncoding = New-Object System.Text.UTF8Encoding
   & $v2 session export $session --sanitize |
     python -B -X utf8 scripts/Measure-LiteOpenCode.py --session $session --scope local_qualification `
       --output .local/v5-opencode/planning-usage.json
   ```

   Return to the dedicated workspace for the telemetry operation. A sanitized session export can still contain sensitive information; keep it local.
5. Report executable acceptance (`pass`, `fail`, or `not run`), independent review (`pending` until separately performed), and integration (`not applied` in the demo). `lite_prepare_escalation` prepares a local handoff; it does not dispatch a reviewer. No step automatically writes changes to the source project or integrates them.

For contract and receipt details see the [V4.1 contract](../config/lite/contract.md). An interrupted dispatch requires checking persisted state and reservations before proceeding.
