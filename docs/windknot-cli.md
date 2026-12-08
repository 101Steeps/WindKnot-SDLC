# WindKnot CLI on Windows

The CLI manages installed release snapshots separately from the development checkout. Stable startup selects the approved snapshot in the local manifest. A newer Git commit stays pending until the owner explicitly promotes it.

## Install and migrate

Use Git for Windows, Python 3.14 registered with the Windows `py` launcher, and the OpenCode Desktop distribution's matching `opencode-cli.exe` **2.4.2**. Follow the [quick start](quickstart.md) to prepare local Ollama models. The installer leaves existing OpenCode installations, legacy launchers, worktrees, sessions and evidence in place.

Run the installer in PowerShell from a checkout that contains it.

```powershell
& .\scripts\Install-WindKnot.ps1
windknot status
```

If policy permits local scripts but your shell is restricted, use `Set-ExecutionPolicy -Scope Process RemoteSigned` in that shell before installing. Organisation-managed execution policy still applies. The installed command is a Windows command shim and runs from ordinary PowerShell sessions. Its default location is `%LOCALAPPDATA%\WindKnot`; use `-NoUserPath` to scope the PATH addition to the current shell. Use `-Source` to register a persistent checkout of the same repository when installing from a short-lived worktree. Install outside any Git checkout. The installer requires a fresh directory. To stage a newer launcher bundle, install into a separate directory and retain the prior installation and its local state.

Check `Get-Command windknot` if a legacy alias or function still takes precedence. Remove or rename the legacy command in your own profile after verifying the new one. Existing OpenCode data stays in its previous location. The managed CLI starts new, per-channel, per-commit sessions. Existing local evidence remains in the originating checkout or the managed release that created it.

## Commands

| Command | Effect |
| --- | --- |
| `windknot` | Start the selected stable release after live preflight. |
| `windknot status` | Show the selected and previous approved commits, running sessions, pending local tips and blockers. |
| `windknot doctor` | Check the selected stable release in a disposable profile. Use `--candidate COMMIT` or `--dev COMMIT` to check an explicit local tip. |
| `windknot candidate COMMIT` | Open an isolated candidate session for an explicit commit. |
| `windknot dev COMMIT` | Open a separate development session for an explicit commit. Commit intended changes first. |
| `windknot test COMMIT` | Validate the candidate through the trusted qualification and startup adapters. |
| `windknot update COMMIT` | Explicit owner action to verify evidence and promote that exact candidate locally. |
| `windknot rollback` | Select the previous approved release for the next stable launch. |
| `windknot logs` | Show recent sanitized lifecycle events and blocker codes. |

Use a full commit ID for candidate operations. Status groups local branch and worktree tips by commit and omits branch names, checkout paths and raw diagnostics. A dirty or unavailable checkout at the selected candidate commit blocks qualification and launch of that candidate. Stable launch checks the installed snapshot against its approved identity. Its selection is independent of any dirt in source worktrees.

Promotion archives committed files and checks each archived blob against Git. The runtime manifest records source, backend and configuration digests, schema version, the owner policy digest, gate evidence digests and the previous approved release. Promotion and rollback replace the stable manifest atomically. An interrupted update leaves either the old manifest or the complete new manifest. A staged snapshot or qualification record alone never selects stable. The launcher holds a per-channel OS lock for the session lifetime. An already running session retains its verified release and private state until exit. If the next launch fails, `windknot doctor` reports the blocker and `windknot rollback` can reselect the prior approved release. A policy change requires requalification under the new policy.

## Owner policy and integration contracts

The repository has the Lite stdio adapter, a shared OpenCode profile and candidate-bound mission evidence. The [OpenCode 2.4.2 startup adapter](opencode-live-startup.md) implements live registration, the seven-tool catalogue check and planner admission. Repository-wide qualification and authoritative independent-review and provenance checks depend on #5 and #8. #7 governs execution lifecycle within Lite sessions. The CLI reports missing capabilities as blockers. It does not interpret a copied profile, a direct stdio probe, a focused mission pass or an editable pass flag as sufficient proof.

The owner keeps `policy.json` in the install directory with schema integer `1`, a nonempty `required_checks` list of approved check IDs, and `opencode_sha256` for the approved 2.4.2 executable. Optionally specify an absolute `opencode_path` if the matching Desktop executable is installed outside the default location. When the qualified adapters become available, the owner installs them under `integrations` and pins their exact SHA-256 digests in `startup_sha256` and `qualification_sha256`. Keep the policy, adapters and runtime state writable only by trusted local operators. Adapter code runs with the operator's authority. Neither candidate code, issue text nor a model may supply the adapters or grant approval.

- `integrations/qualification.py` exposes `verify(request)`. The request supplies schema, mode (`test` or `update`), snapshot identity and path, the policy digest and required check IDs. Reuse authoritative evidence for the exact snapshot and policy, including each required repository check, security, provenance and independent review. In update mode the adapter may revalidate existing trusted evidence. Return `schema`, `identity`, `policy_sha256` and a `checks` mapping with `outcome` and `evidence_sha256` per check. For independent review, `reviewer` and `implementer` are coordinator-observed operational context handles, not authenticated human or model identities; they must bind to separate invocations and exact prompt/response evidence. The adapter validates authority, independence, blocking findings and receipt authenticity before it returns. The CLI requires every gate to pass and persists only evidence digests.
- `integrations/startup.py` exposes `open_session(request)` as a context manager. It receives the schema, mode (`doctor` or `launch`), channel, snapshot identity, resolved paths for the backend, source, template, workspace, Python and OpenCode, the approved OpenCode SHA-256, and an isolated process environment. Use the existing Lite profile and #9 registration mechanism to establish a private OpenCode session. Verify the configured agent, model and local-only provider restrictions, and measure backend identity, connection and effective tool catalogue from the actual OpenCode location. Yield `(observation, run)` only after verification. The observation must contain `identity`, `backend_path`, `agent`, `model`, `opencode_version`, the sorted `tools` list, `provider`, `local_only` and `mcp_connected`. In launch mode `run()` enters that same verified session and returns its exit code. Doctor mode performs the probe without inference and can yield `None` for `run`. Close owned processes when the context exits and preserve session data. Reject broader inherited policy, another backend, missing or extra tools, or a hosted provider.

The coordinator checks the OpenCode executable hash and version, and probes loopback Ollama for both required local models before starting the adapter. Startup and status do not request model generation. Cloud escalation and remote publication require separate owner approval.

## Verify locally

Run `python -B -m unittest discover -s tests` from the source checkout. The synthetic runtime tests use real Git snapshots and OS locks, with test-only stand-ins at the integration boundaries. They exercise qualification, promotion, selection, session isolation, rollback, recovery and rejection. The [live startup check](opencode-live-startup.md) verifies the startup adapter separately. Stable promotion also requires the qualification adapter.


## Governed issue delivery candidate

For the minimal Linux/WSL headless installation, scripted verification and
separately authorized live qualification commands, see [Linux headless](linux-headless.md).

The vertical slice adds deterministic run, run-status and resume operations.
They use the direct engineer runner and a fresh independent reviewer context.
Both roles use the existing Gemma model with approved digests. This headless
workflow makes zero planner calls.

After an owner-approved launcher refresh, use these candidate commands.

~~~powershell
windknot run https://github.com/OWNER/REPO/issues/NUMBER --candidate FULL_COMMIT
windknot run-status https://github.com/OWNER/REPO/issues/NUMBER --candidate FULL_COMMIT
windknot resume https://github.com/OWNER/REPO/issues/NUMBER --candidate FULL_COMMIT
~~~

Before that refresh, the committed source entry point can use the existing
managed installation explicitly.

~~~powershell
& "$CandidateSource\scripts\windknot.cmd" run $ApprovedIssueUrl --candidate $CandidateCommit --install-root "$env:LOCALAPPDATA\WindKnot"
~~~

CandidateSource identifies the committed implementation checkout. CandidateCommit
is its full commit ID. Explicit install-root requires candidate selection.
The command prepares a verified immutable snapshot. Missing consumer capability
blocks dispatch. Existing installed launcher files require a separately approved
refresh before the global command exposes these operations.

The exact canonical issue URL, complete requirements fingerprint, root, full
baseline, source function, new regression and compatibility cases must already
be approved. The slice supports one root-level Python module and an ordinary
new unittest module. Its repository profile uses the pinned Python 3.11 Linux
image, unittest discovery, an exact expected count and zero required skips.
Repositories requiring Windows checks remain blocked pending a suitable verifier.

The coordinator renders the regression deterministically, runs focused and
ordinary baseline-red/candidate-green checks, verifies the repository, obtains
independent review and creates an exact local commit on an owned issue branch.
Focused and repository failures share one executable repair budget. One review
repair and fresh re-review are permitted within inherited engineering ceilings.

READY_FOR_INTEGRATION requires current test, review, security and exact commit
evidence. BLOCKED includes a stable reason. Status checks local evidence and
dispatches zero model or test calls. Repeat starts reuse the run. Unknown
in-flight completion blocks replay. Resume reconciles a prepared Git commit
against its exact baseline, index, tree and branch.

Private state, original model artifacts, container receipts and reports live
under the managed installation's state directory. Successful delivery includes
a private PR-description draft. Integration and stable activation require
separate owner decisions.

Scripted Docker/Git tests provide provisional offline evidence. Live local-model
quality, reviewer qualification and required Windows checks remain separate gates.
