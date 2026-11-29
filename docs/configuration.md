# Configuration

The [OpenCode template](../config/lite/opencode/opencode.example.jsonc) is inert until copied to a dedicated workspace as `opencode.jsonc`. The generated workspace file binds the installed Python interpreter and shared harness by absolute paths specific to the machine. Keep it local. The MCP server resolves its own source root, and its runtime receipts live in that checkout's ignored `.local/`.

The public catalog is empty and consumer progression is disabled in the example launcher. Legacy tracked admissions and the synthetic recipe remain available. For policy-backed work, the owner maps repository IDs to absolute target checkout paths in `.local/lite-input/opencode-consumers.json` and supplies approved scopes in `.local/lite-input/opencode-policies.json`. Keep these files, admissions under `.local/v5-admissions/`, receipts and telemetry private. Use a trusted engine checkout separate from each target.

The version 1 policy contains `repositories`, keyed by registry ID. Each repository has an `approval` ID and named `scopes`. Each scope defines `source`, `symbol`, `test`, read-only inputs as `context` (an empty array when unused), `selector`, owner-written `requirement` and `test_requirement`, and `attempts_per_task` (one or two). `literal_unittest` additionally requires `import_root`, `module`, `regression` (`args`, `baseline`, `expected`) and `compatibility` cases (`args`, `expected`). `git_patch_bytes` is limited to the Git patch helper and has fixed evaluator expectations.

`lite_requirements` lists approved scopes. `lite_propose` accepts a repository ID, a scope ID and bounded requirement text. The text helps select the scope and cannot replace trusted acceptance or implementation instructions. The adapter computes the hashes and binds the approved policy and evaluator. It rejects stale inputs before progression. If no scope fits, propose with scope `outside-policy`, then use the rejection ID with `lite_prepare_escalation`. Escalation cannot grant approval or dispatch review. Enable `LITE_CONSUMER_ENABLED` only in the local launcher after the policies are approved.

## GitHub issues

In a Lite session, say `Implement this issue: https://github.com/OWNER/REPO/issues/NUMBER`. A bare URL or an explicit preview displays the approved requirement, checks and current state. In the same conversation, “go on” can continue the last unambiguous issue. An implementation request starts or resumes the bounded workflow and reports the receipt; review and integration remain independent.

Create the **local-only** `.local/lite-input/opencode-github.json`. Its version is `1`; `repositories` maps lowercase `owner/repo` identities to `{"repository": "<local registry ID>", "issues": {...}}`. `issues` maps decimal issue numbers (as string keys) to `{"scopes": ["<approved scope ID>"], "requirements_sha256": "<64 lowercase hex digits>"}`. If an existing proposal is intended, add `"proposal": "<local proposal ID>"` to pin it. For each issue, review its public title and body against the existing owner-written development policy before recording the fingerprint. From the trusted engine root, calculate the fingerprint with:

```sh
python -B -c "import sys; sys.path.insert(0, 'scripts'); import lite_opencode_github as g; print(g.lite.sha(g.encode(g.fetch_issue(sys.argv[1]))))" "https://github.com/OWNER/REPO/issues/NUMBER"
```

The registration maps the GitHub identity to the same local repository ID used by the root map and policy. The GitHub issue number is never a legacy task ID, policy scope, proposal ID, or rejection ID. The engine uses the approved scope to find or create the content-addressed proposal. Its local issue binding prevents silent replacement after input changes. Changes to the issue, a missing or invalid pin, and stale proposals require owner review; multiple scope choices result in a targeted rejection and no dispatch. Any decision to supersede a binding should preserve the previous mission and its evidence.

Retrieval is an anonymous HTTPS GET to the fixed GitHub issue API; no redirects, comments, private credentials, proxy configuration, or GitHub writes are used. The engine fingerprints the returned title and description (including any acceptance criteria). It uses the trusted policy's requirement and checks for both orchestration and implementation; raw GitHub text is never passed to either model. Keep the registry and issue bindings local with the other admission state.

## Verify effective restrictions

From the dedicated workspace with the matching V2 CLI, use `& $v2 debug config`, `& $v2 debug agents`, `& $v2 models` and `& $v2 mcp list`. For an isolated CLI check use `--standalone` before the subcommand and a clean OpenCode data/config home. Inspect the actual location and configuration sources, verify that every offered model has provider `ollama`, and confirm the `lite` MCP connection and six operations in the live session or its local diagnostic log. A one-shot standalone `mcp list` can show no connected servers before the session initializes its location; a config document alone does not prove a connection.

The only allowed tool actions are `lite_status`, `lite_requirements`, `lite_propose`, `lite_progress`, `lite_telemetry` and `lite_prepare_escalation`. Shell, file modification, subagent, external web and other MCP operations should be unavailable. Stop if any is offered. Title and summary use the locally configured Qwen model where invoked; cloud providers are denied. Before using any real data, check inherited global, managed and connected-account policy. Broader policy can override a project profile. OpenCode policy is an additional interface constraint; the harness admission policy and Docker execution controls are separate.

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
- Scoped prompt context currently applies to the Git patch selector.
  Larger or dependency-heavy tasks may require escalation.
- Restart the MCP backend after engine updates to avoid stale imports.
- Failed missions may require owner-controlled, evidence-preserving recovery.
- Acceptance requires the configured, locally available container images.
- Fresh-install qualification remains outstanding.
