# Configuration

The [OpenCode template](../config/lite/opencode/opencode.example.jsonc) is inert until copied to a dedicated workspace as `opencode.jsonc`. The generated workspace file binds the installed Python interpreter and shared harness by absolute paths specific to the machine. Keep it local. The MCP server resolves its own source root, and its runtime receipts live in that checkout's ignored `.local/`.

The public catalog is empty and consumer progression is disabled in the example launcher. Legacy tracked admissions and the synthetic recipe remain available. For policy-backed work, the owner maps repository IDs to absolute target checkout paths in `.local/lite-input/opencode-consumers.json` and supplies approved scopes in `.local/lite-input/opencode-policies.json`. Keep these files, admissions under `.local/v5-admissions/`, receipts and telemetry private. Use a trusted engine checkout separate from each target.

The version 1 policy contains `repositories`, keyed by registry ID. Each repository has an `approval` ID and named `scopes`. Each scope defines `source`, `symbol`, `test`, read-only inputs as `context` (an empty array when unused), `selector`, owner-written `requirement` and `test_requirement`, and `attempts_per_task` (one or two). `literal_unittest` additionally requires `import_root`, `module`, `regression` (`args`, `baseline`, `expected`) and `compatibility` cases (`args`, `expected`). `git_patch_bytes` is limited to the Git patch helper and has fixed evaluator expectations.

`lite_requirements` lists approved scopes. `lite_propose` accepts a repository ID, a scope ID and bounded requirement text. The text helps select the scope and cannot replace trusted acceptance or implementation instructions. The adapter computes the hashes and binds the approved policy and evaluator. It rejects stale inputs before progression. If no scope fits, propose with scope `outside-policy`, then use the rejection ID with `lite_prepare_escalation`. Escalation cannot grant approval or dispatch review. Enable `LITE_CONSUMER_ENABLED` only in the local launcher after the policies are approved.

## GitHub issues

In a Lite session, a bare GitHub issue URL requests read-only discovery. Say `Implement this issue: https://github.com/OWNER/REPO/issues/NUMBER` to start the existing proposal and admission flow. In the same conversation, “go on” can continue the last unambiguous issue. An admitted implementation reports the receipt. Review and integration remain independent.

Create the **local-only** `.local/lite-input/opencode-github.json`. Its version is `1`; `repositories` maps lowercase `owner/repo` identities to `{"repository": "<local registry ID>", "issues": {...}}`. `issues` maps decimal issue numbers (as string keys) to `{"scopes": ["<approved scope ID>"], "requirements_sha256": "<64 lowercase hex digits>"}`. If an existing proposal is intended, add `"proposal": "<local proposal ID>"` to pin it. For each issue, review its public title and body against the existing owner-written development policy before recording the fingerprint. From the trusted engine root, calculate the fingerprint with:

```sh
python -B -c "import sys; sys.path.insert(0, 'scripts'); import lite_opencode_github as g; print(g.lite.sha(g.encode(g.fetch_issue(sys.argv[1]))))" "https://github.com/OWNER/REPO/issues/NUMBER"
```

The registration maps the GitHub identity to the same local repository ID used by the root map and policy. The GitHub issue number is never a legacy task ID, policy scope, proposal ID, or rejection ID. The engine uses the approved scope to find or create the content-addressed proposal. Its local issue binding prevents silent replacement after input changes. Changes to the issue, a missing or invalid pin, and stale proposals require owner review; multiple scope choices result in a targeted rejection and no dispatch. Any decision to supersede a binding should preserve the previous mission and its evidence.

Retrieval uses an anonymous HTTPS GET to the fixed GitHub issue API. The reader excludes redirects, comments, private credentials, proxy configuration, and GitHub writes. Proposal resolution fingerprints the open issue's title and description and uses the trusted policy's requirement and checks for engineering. Standalone discovery exposes scanned title and body excerpts as untrusted data to the local planner. Keep the registry and issue bindings local with the other admission state.

## Read-only discovery

`lite_discover` accepts an `operation` and the identifiers listed below. The owner policy and root map must both register the repository. Issue reads also require its exact GitHub identity to be registered. An issue's read eligibility is independent of the owner approval and fingerprint required to implement it.

| Operation | Arguments | Result |
| --- | --- | --- |
| `issue` | `issue_url` | Issue state and paged title and body text, with explicit body availability. |
| `scopes` | `repository` | Approved scope IDs. |
| `scope` | `repository`, `scope` | Owner-written implementation requirement. |
| `verification` | `repository`, `scope` | Owner-written test requirement, selector, attempts and verification steps. |
| `tree` | `repository`, `scope` | Exact policy paths and their availability, including the planned regression test. |
| `source` | `repository`, `scope`, `path`, optional `line` as a decimal string | The approved symbol or an explicit read-only context file, starting at the requested line when supplied. |
| `validate` | `repository`, `scope`, optional `requirement` | Current admission preflight result. A passing check creates no proposal and grants no execution authority. |

Each discovery result is at most 1,536 serialized bytes. Pass `next_cursor` back as `cursor` with the same arguments to continue when needed. A null cursor marks the end. A stale cursor requires restarting the read. The issue text begins with the title, whose length is supplied separately. Source offsets are relative to the excerpt. The tool emits outcome and request and response fingerprints on stderr. Retain the local launcher diagnostics for audit evidence.

Use `complete(issue_url, optional scope)` to retain a whole issue revision in order. Use `state(issue_url, optional scope)` to recover completion, outstanding progress and approved requirement digests. Use `replay(issue_url, cursor)` with the returned revision and one-based page ordinal to retrieve a saved page. Keep `.local/v5-discovery/` private.

OpenCode carries its own schemas and conversation history. Fetch only the excerpts required for the current decision and start a fresh session when a long conversation leaves little context. The separate engineering request budgets its prompt against the configured context, generation and chat-template reserves. It can use exact approved-symbol excerpts for oversized implementation prompts and blocks before inference if the required prompt still exceeds the budget.

## Verify effective restrictions

From the dedicated workspace with the matching V2 CLI, use `& $v2 debug config`, `& $v2 debug agents`, `& $v2 models` and `& $v2 mcp list`. For an isolated CLI check use `--standalone` before the subcommand and a clean OpenCode data/config home. Inspect the actual location and configuration sources, verify that every offered model has provider `ollama`, and confirm the `lite` MCP connection and seven tools in the live session or its local diagnostic log. A one-shot standalone `mcp list` can show no connected servers before the session initializes its location; a config document alone does not prove a connection.

The only allowed tool actions are `lite_discover`, `lite_status`, `lite_requirements`, `lite_propose`, `lite_progress`, `lite_telemetry` and `lite_prepare_escalation`. Shell, file modification, subagent, external web and other MCP operations should be unavailable. Stop if any is offered. Title and summary use the locally configured Qwen model where invoked. The profile denies cloud providers. Before using any real data, check inherited global, managed and connected-account policy. Broader policy can override a project profile. OpenCode policy is an additional interface constraint. Harness admission policy and Docker execution controls are separate.

## Alpha limitations and trust boundaries

- GitHub issue execution requires owner-approved repository registration,
  issue fingerprints, development scopes and acceptance criteria.
- Executable acceptance is not independent code review or permission
  to integrate a candidate.
- Literal acceptance relies on candidate subprocess output and is not
  designed to establish correctness against deliberately adversarial code.
- Use trusted repositories and reviewed inputs. Offline execution controls
  are defence in depth, not a guarantee against hostile code.
- Generated regression tests may depend on the acceptance environment.
  Qualify standalone tests against the target repository before integration.
- Larger or dependency-heavy tasks may require escalation when the required
  exact edit context exceeds the model's budget.
- Restart the MCP backend after engine updates to avoid stale imports.
- Failed missions may require owner-controlled, evidence-preserving recovery.
- Acceptance requires the configured, locally available container images.
- Fresh-install qualification remains outstanding.


## Vertical-slice consumer capability

The managed owner policy pins the exact bytes of consumer.json through
consumer_sha256. Keep capability, registry and qualification files in private
owner-controlled storage. The runtime performs no automatic enrollment.

| Field | Required value |
| --- | --- |
| version, runtime | 1 and the immutable candidate's source_sha256 |
| baseline | Full 40-character target commit |
| engineer_digest | Approved local Gemma digest |
| registries | Existing github, roots and policies records, each with absolute path and exact-byte sha256 |
| baseline_inventory_sha256 | SHA-256 of consumer.encode of the complete baseline path-to-blob-digest mapping |
| verification | kind python311-unittest, pinned image, driver_sha256 of REPOSITORY_DRIVER, mandatory expected_tests |
| tools | docker and gitleaks, each with trusted absolute executable path and exact-byte sha256 |
| tools.docker.endpoint | Local Docker Desktop Linux named pipe or local /var/run/docker.sock Unix socket |
| review | Approved digest, fresh_context true, qualification record path and qualification_sha256 |
| author | Explicit commit name and approved noreply email |
| allow_local_commit | true, authorizing the scoped isolated local commit |

The reviewer qualification record has digest, role, seeded_defects and
false_positives fields. Role is independent-review. The latter two fields may
record pass only after actual qualification. Synthetic integration-test records
apply exclusively to scripted fixtures. Missing or changed qualification blocks
delivery.

The existing GitHub registry binds exactly one scope to the complete issue
fingerprint. Existing policy supplies the requirement, source symbol, new test
path, literal regression and compatibility cases. New slice checks compare exact
JSON types recursively. Older receipt equality semantics remain readable.

Docker uses an empty private configuration and an explicit local socket.
Inherited proxy credentials and remote Docker contexts cannot authorize
disclosure. The image, environment, network, mounts, user, capabilities, memory
and PID limits are inspected before execution. Failed container cleanup blocks
acceptance and leaves an owned-container receipt.

Gitleaks uses the pinned executable, embedded default rules, an empty ignore
file and disabled inline allow comments. Candidate-provided commands remain
outside the execution contract. Final staged paths, bytes, parent, tree and
author metadata are checked.

Windows Sandbox needs a supported Windows edition and its feature enabled.
A dedicated isolated Windows VM can provide the approved Python 3.14 host,
registered launcher, PowerShell 5.1 and Git toolchain. Qualification requires
network-disabled execution, credential-free snapshots, bounded resources and
independently bound results. Linux evidence does not satisfy Windows checks.
CPython issue #134587 describes the observed AppContainer private-directory
compatibility defect. This implementation makes no Python security patch.
