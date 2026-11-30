# Live OpenCode startup on Windows

This startup adapter uses the public OpenAPI contract exposed by the installed **OpenCode 2.4.2** binary. It starts a private, authenticated loopback server with isolated config, data, state and temporary directories. It verifies the server version and process, checks the effective workspace configuration, and waits for the Lite MCP registration before connecting it. OpenCode can initially return an empty registration list or built-in agent and model defaults while loading the location.

The connected status only indicates a connection. The backend records its own path, content hash, server identity and the tool names it returned to OpenCode's real `tools/list` request, bound to a fresh per-start challenge. The adapter requires both the OpenCode connection and the matching observation. It verifies the effective Lite agent, permitted tool rules, the sole Ollama provider and its loopback endpoint, and the local default model before allowing the CLI to use that same server. It passes no prompt during these checks.

The current backend exposes six tools. The adapter requires that exact catalogue. Issue #9's seven-tool acceptance remains open until the seventh operation is available and reviewed.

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

The opt-in test makes real loopback requests and verifies a live OpenCode-to-Lite handshake without inference. The ordinary suite exercises profile and catalogue rejection without requiring an installed CLI or models. This check covers registration, backend identity and tool visibility. Five-page discovery, response and generation budgets, and long-session compaction with evidence retention require separate qualification.
