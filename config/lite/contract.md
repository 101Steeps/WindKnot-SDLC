# V4.1 Lite mission contract

The coordinator prepares private inputs from the owner's request and calls
`scripts/Invoke-LiteMission.py`. Keep contracts, provider responses and evidence
under ignored `.local/`. Public configuration contains no private paths or data.

## Version and scope

Unversioned and schema 1 contracts use the existing diagnostic-only function
validator. Legacy `deterministic` inputs are exact replacements. Their execution
mechanism does not establish content origin. Previously persisted receipts
remain readable and their bytes are preserved.

Schema 2 requires `mission_id`, stable `change_id`, an approved absolute
`consumer_root`, `local_inference`, exact `inputs` and up to eight `tasks` per run.
`inputs` maps a Python path to its SHA-256 and `role`. Use null SHA-256 for a
preapproved absent path whose parent directory exists. The `test` role requires
an exact path under `test/` or `tests/` and explicit `synthetic_vetted: true`
following content review.

Each task includes `id`, `route`, `profile`, `stage`, `requirement`,
`required_checks` and an `allowed_edits` map. Provide short `invariants`,
requirement IDs, named test selectors, policy and budget references, effort
class C0–C5, risk and a rationale where applicable. For each edit specify its
`role`, `operation` and `base_sha256` at the start of that task. Specify
top-level function `symbols` for existing production modules. `allowed_imports`
limits new imports. The prompt must describe behaviour without supplying the
complete implementation or test to echo.

| Profile | Scope |
| --- | --- |
| `bounded_functional` | Named top-level Python functions in existing files, or an explicitly approved new module |
| `test_only` | Exact approved synthetic test files, with production inputs admitted for context |
| `bounded_multi_file` | Exact production and test scopes for a small coherent change |

For existing production functions, the runner preserves the signature and
unapproved source. Existing tests can gain new tests while retaining prior
source and assertion ASTs. An independently justified repair can replace one
exact preapproved assertion anchor using `correction.anchor_sha256` and
`correction.justification`. Static validation is followed by executable checks
for the required behaviour and regression adequacy.

`local_model` uses the installed non-thinking Gemma tag. Redirects, remote
endpoints, commands embedded in output and automatic cloud fallbacks are
unavailable. One generation and one bounded repair are allowed by default
within the shared twelve-call, 24,000 reserved-token and 900-second bounds.
Interrupted dispatch consumes its reservation and requires reconciliation.

An explicitly owner-authorised `registered_proposal` applies an existing JSON
proposal from `.local/lite/_registered/<sha256>.json`. Supply `registration`
with the proposal digest, actual origin and approval reference. For a cloud
exception also supply cloud authorisation, scope-specific reason, budget
reference, model and a prior local failure or an approved architectural
exception. For exact reuse, register the original origin and the digest of
the one pre-existing file to be copied to an approved absent path.
Registration applies bytes and never contacts a provider or grants disclosure.

## Lifecycle and reporting

1. Start with `--mission <private-json> --run-id <unique-id>`.
2. Use `--resume <id>` or `--report <id>` for verified compact state. Schema 2
   reconstructs the candidate from the admitted baseline and accepted response
   digests, compares the patch and checks the full scratch file inventory.
3. For a revised task, link `parent.run_id` and `parent.candidate_sha256`.
   Keep the approved original inventory, mission and change identity. Use a new
   task ID and carry prior call reservations. A review or executable repair
   also includes `parent_task_id`, sanitised `failure` and `evidence`
   containing the candidate hash, registered evidence digest, and finding
   identifiers or test selector and failing exit code. Admit and bind the
   external evidence with `--register-evidence <private-receipt>`.
4. Run approved checks against the sealed snapshot in the existing offline
   Docker environment. Bind vetted results with
   `--record-execution <run> <private-receipt>`. Verify the tested inventory,
   evaluator and image. Include an `execution_inputs` map of approved
   root-relative dependency and configuration files to their tested digests
   when the selector depends on them. Resume rechecks those exact bytes.
   Keep executable acceptance, independent review and
   owner-authorised integration separate.
5. Use `--observe-scope <usage-scope>` to capture an observed interval for the
   currently bound Codex thread. Use `--observe-change <id>` only for intervals
   exclusive to that change. `--observe-stage <stage>` identifies an interval
   with one verified purpose. Refresh the same scope on a later invocation
   when the turn closes. An unavailable source or unobserved interval remains
   unknown.
6. Use `--metrics <run> [<run> ...]` to aggregate an explicit set of runs and
   their ancestry. `--include-observation <usage-scope>` adds an existing
   coordinator interval once. `--compact-metrics` keeps routine summaries
   bounded. Full numeric JSON remains private. Reviewer receipts only contribute
   when provider stream independence is known.

These checks enforce the runner's contract. They cannot establish the
authorship of work performed outside the runner or certify an unreviewed
acceptance receipt. There is no automatic integration or publication path.
