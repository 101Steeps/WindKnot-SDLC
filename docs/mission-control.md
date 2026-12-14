# Mission Control (#45) and the `windknot` launcher (#11)

Mission Control is a local, owner-facing view of WindKnot's authoritative state: the runtime and channel, models, missions, evidence, and the decisions waiting for the owner. It is a presentation layer and a trusted owner-interaction layer, not an orchestrator. The engine, the CLI and Mission Control read the same files, and Mission Control keeps no workflow state of its own.

## Phase 0 compatibility spikes (14 December 2026)

All observations were made read-only against the installed software on the owner's Windows 11 machine with WSL 2.

### S1. OpenCode Desktop 2.4.2 panel surface

| Surface | Status in 2.4.2 | Use |
|---|---|---|
| Built-in browser pane | Supported. It is a sandboxed Electron `WebContentsView` with `contextIsolation`, `sandbox`, no node integration and no devtools. It loads pages through the connected server's proxy ("localhost means that server, not the desktop"). | **Primary surface.** Mission Control is served on loopback and opened in the pane. |
| Desktop GUI plugins (`./gui-experimental`, `@opencode/plugin/gui`: `Plugin.define`, `PluginEmbed`, `createTab`) | Experimental | Optional convenience only. Issue #45 forbids depending on experimental APIs for core behaviour. |
| `opencode://` deep links | Registered, but the routes are renderer-internal with no documented browser route | Not used |
| MCP and the authenticated OpenAPI server | Supported (see `docs/opencode-live-startup.md`) | Coordinator read and proposal tools, plus a `windknot_open` tool that returns the Mission Control URL |

**Decision.** Mission Control is a standard-library loopback web application. In OpenCode it opens in the built-in browser pane. Outside OpenCode, or as a fallback, it opens as an Edge app window (`msedge --app=…`).

**Security consequence.** OpenCode lets the agent operate the browser pane, as its "the agent used it" passkey notices show. Mission Control must therefore assume an agent can read its pages and click its buttons. The pane therefore only ever receives the read token. State-changing actions require the owner token, which exists only in the separate `windknot` window (S2).

### S2. Owner consent

Windows Hello is available (`UserConsentVerifier` and `KeyCredentialManager` are both supported), but the owner chose not to use it on 14 December 2026. Being logged in to Windows counts as owner presence. Agent-originated approvals are prevented by separating capabilities:

- **Read token.** Used by the OpenCode browser pane and MCP tools. It allows reads and proposal preparation only.
- **Owner token.** Exists only in the Mission Control desktop window launched by `windknot` (an Edge `--app` window that agents cannot drive). It is passed once through a one-time bootstrap code exchanged for an `HttpOnly`, `SameSite=Strict` cookie, and never appears in URLs, MCP output or OpenCode.
- **Owner actions** send the exact displayed digest and a one-time nonce. The server recomputes the canonical digest, and the engine records `approval_provenance.kind = owner_gui`.

### S3. Windows ↔ WSL bridge

- WSL runs in `networkingMode=mirrored`. A server bound to `127.0.0.1` inside WSL was reached from Windows PowerShell at the same address and port.
- A service started with `Start-Process -WindowStyle Hidden wsl.exe -d Ubuntu --exec …` kept serving after the launching PowerShell exited, and was stopped cleanly.

**Consequence.** On Windows, loopback is reachable by every local process and user. Mission Control therefore binds only to `127.0.0.1` and requires a per-launch 256-bit token. It pins the `Host` and `Origin` headers, sends no CORS headers, and uses double-submit CSRF protection on every POST. Owner authority additionally requires the owner cookie, which only the `windknot` window holds.

## Threat model summary

| Threat | Control |
|---|---|
| Agent reads Mission Control (browser pane or MCP) | Allowed. All reads are side-effect free and redact private paths. |
| Agent clicks or POSTs an action through the OpenCode pane or MCP | Rejected: they hold only the read token. Owner actions need the owner cookie from the `windknot` window |
| Replay of an earlier approval | One-time server nonce, `issued_at` window, and the engine records consumed nonces |
| Stale or edited proposal | The server recomputes the canonical digest; a mismatch is rejected and edits invalidate earlier approvals |
| Cross-origin page targets the loopback port | `Host`/`Origin` pinning, no CORS, CSRF token and a cookie set with `SameSite=Strict` |
| A same-user process with shell access | Out of scope, as for the existing terminal route; local agents get no shell or file write outside admitted scope |
| Server or engine interrupted mid-approval | Fails closed and grants nothing; the terminal route stays available |

## Using Mission Control (read-only, Phase 2)

```sh
<install>/bin/windknot gui            # prints a one-time link; open it in a browser
<install>/bin/windknot api missions   # the same projections as JSON
```

`windknot gui` serves Mission Control on `127.0.0.1` with a random port and prints a one-time bootstrap link. The link is exchanged for an `HttpOnly`, `SameSite=Strict` session cookie and can't be reused. With WSL mirrored networking, the same link opens from a Windows browser or from OpenCode's built-in browser pane.

The read-only release shows:

- **Overview:** pending decisions, missions in progress, local token use, configured models by role (engineer, fallback engineer, reviewer, OpenCode planner) with their installed and loaded state, runtime channel, and blockers with plain-language explanations.
- **Approvals:** every decision the engine is waiting on, derived only from recorded state. The buttons stay disabled until the owner-action phase.
- **Missions:** each issue with its scope, status, stage, models and tokens. Opening one shows the run timeline (model, tokens and time per call), gates and evidence, review findings with their executable-check outcome, trusted integration results and the candidate diff.
- **Activity:** runtime lifecycle events.

The view refreshes when recorded state changes. Projections take no locks, write nothing, start no inference, and redact the installation and home paths.
