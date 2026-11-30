# Live OpenCode startup on Windows

This startup adapter uses the public OpenAPI contract exposed by the installed **OpenCode 2.4.2** binary. It starts a private, authenticated loopback server with isolated config, data, state and temporary directories. It verifies the server version and process, checks the effective workspace configuration, and waits for the Lite MCP registration before connecting it. OpenCode can initially return an empty registration list or built-in agent and model defaults while loading the location.

The connected status only indicates a connection. The backend records its own path, content hash, server identity and the tool names it returned to OpenCode's real `tools/list` request, bound to a fresh per-start challenge. The adapter requires both the OpenCode connection and the matching observation. It verifies the effective Lite agent, permitted tool rules, the sole Ollama provider and its loopback endpoint, and the local default model before allowing the CLI to use that same server. It passes no prompt during these checks.

The adapter requires the seven-tool catalogue from the original read-only discovery qualification. It includes `lite_discover` alongside `lite_status`, `lite_requirements`, `lite_propose`, `lite_progress`, `lite_telemetry` and `lite_prepare_escalation`.

## Run the managed check

1. Install the [Windows CLI](windknot-cli.md) and start Ollama on loopback with the two documented models available.
2. Review `scripts/windknot_opencode_v2.py`, then install a copy as `integrations/startup.py` in the managed install directory. Record its SHA-256 as `startup_sha256` in your owner policy. Keep the existing pinned OpenCode executable hash and required checks. Candidate startup uses only the startup integration.
3. Run `windknot doctor --candidate COMMIT` for a clean local commit that includes the startup observation in the backend. Success prints the candidate identity, OpenCode version and active model, and confirms the MCP connection. A clean and separately approved snapshot can also be checked with `windknot doctor`.
4. Run `windknot candidate COMMIT` to attach the interactive CLI to a verified candidate. Candidate diagnostics and sessions have isolated state. Stable promotion still requires the authoritative qualification integration and explicit owner action.

The doctor command starts and closes its own server. A Windows job owns the processes the adapter starts so they release the private workspace on exit. The existing OpenCode service, other sessions and the Ollama process stay available. Retain only the observed version, approved agent/model/provider, catalogue and blocker codes in shareable evidence.

## Run the opt-in live regression

With OpenCode and Ollama available, set `WINDKNOT_LIVE_OPENCODE` to `1` for the test process and run the startup tests.

```powershell
python -B -m unittest discover -s tests -p test_windknot_opencode_v2.py
```

The opt-in test makes real loopback requests and verifies a live OpenCode-to-Lite handshake without inference. The ordinary suite exercises profile and catalogue rejection without requiring an installed CLI or models.

## Planner budget and discovery evidence

The managed profile passes planner requests through an authenticated loopback gate before Ollama inference. It accepts the approved text model and Lite tool schemas. The gate accounts for the full request history, including tool results, tool schemas and the supported Qwen renderer's template expansion. It reserves 1,024 generation tokens and caps the forwarded request at that reserve. The gate rejects unsupported or oversized requests before forwarding them. Local usage records contain numeric bounds, elapsed time, observed prompt and completion tokens when supplied, and blocker codes.

Planner inference requires Ollama 0.40.18 and an owner-configured local `qwen3.5:4b` tag with an explicit `num_ctx` between 16,384 and 65,536 in its Modelfile. Configure it in an isolated Ollama store when preserving an existing tag. The OpenAI-compatible API does not set the window on each request, so the gate checks the model's reported configuration before forwarding. [Ollama context configuration](https://github.com/ollama/ollama/blob/v0.40.18/docs/api/openai-compatibility.mdx) · [Qwen renderer](https://github.com/ollama/ollama/blob/v0.40.18/model/renderers/qwen35.go)

From an approved candidate session, ask Lite to retrieve a registered issue in full. The tool's `complete` operation reads one upstream snapshot, follows and retains every bounded page, and returns completion metadata. Use `state` with the exact issue URL after compaction. For requirements, include the owner-approved scope and use `scope` to read the authoritative text. The state response binds the requirement digests to the same policy. Use `replay` with the retained revision and page ordinal to inspect exact stored text without refetching. Retrieved issue text remains untrusted. Keep saved pages and local usage records private.

Use OpenCode's native session compaction before the history reaches the hard budget. Automatic compaction remains disabled in the managed profile. After manual compaction, give the original issue URL again if needed and recover the saved state from the tool. The same recovery operations work from a fresh session in that workspace if the current session cannot fit another request.

## Live qualification evidence

The Windows run used candidate `dc7dda3`, OpenCode 2.4.2 and local Ollama 0.40.18 with `qwen3.5:4b`. The active runner reported a 32,768-token window. Installed `windknot doctor --candidate` verified all seven tools. The qualification drove the same managed candidate session through OpenCode's local API.

- The tool retained five pages of public issue #11. The first page had no incoming cursor, all four continuation cursors matched exactly, and the final cursor was null. Concatenating retained text matched the fetched title and body byte for byte. [Issue #11](https://github.com/101Steeps/WindKnot-SDLC/issues/11)
- Native manual compaction reached `completed` after adding synthetic conversation history. The retained ledger was identical before and after compaction. Later live tool results recovered the exact issue ID, scope ID, revision, completion state and approved requirement digest, then returned the exact requirement from the separate synthetic owner policy.
- The ten completed planner requests recorded 31,629 prompt tokens, 4,175 completion tokens and 65.6 seconds of summed local request time. Every request reserved 1,024 generation tokens. The largest admitted bound was 22,506 tokens, including tool schemas, history, template expansion and generation. These totals cover the measured 32,768-token workflow and exclude separate diagnostics that did not produce a complete usage record.
- A separate oversized request at the same window returned HTTP 400 with `planner_context_budget_exceeded_start_fresh_or_compact`. Ollama reported no runner started by that probe. At 16,384 tokens compaction preserved the ledger, but subsequent requests hit the budget. One earlier 24,576-token probe returned a failed native compaction. The 32,768-token result qualifies the tested manual path.
- The disposable installation rejected `windknot update` without the qualification adapter and left stable unselected. Production promotion still requires authoritative repository verification, provenance and independent review.
