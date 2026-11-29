# Configuration

The [OpenCode template](../config/lite/opencode/opencode.example.jsonc) is inert until copied to a dedicated workspace as `opencode.jsonc`. The generated workspace file binds the installed Python interpreter and shared harness by absolute paths specific to the machine. Keep it local. The MCP server resolves its own source root, and its runtime receipts live in that checkout's ignored `.local/`.

The public catalog is empty and consumer progression is disabled in the launcher. The synthetic recipe is built into the adapter. Other projects require a reviewed exact admission and an explicitly enabled launcher. The catalog defines SHA-256-bound inputs and the task; the ignored `.local/lite-input/opencode-consumers.json` maps the admitted repository identifier to a local absolute checkout path. Do not commit these root mappings or the underlying data.

## Verify effective restrictions

From the dedicated workspace with the matching V2 CLI, use `& $v2 debug config`, `& $v2 debug agents`, `& $v2 models` and `& $v2 mcp list`. For an isolated CLI check use `--standalone` before the subcommand and a clean OpenCode data/config home. Inspect the actual location and configuration sources, verify that every offered model has provider `ollama`, and confirm the `lite` MCP connection and six operations in the live session or its local diagnostic log. A one-shot standalone `mcp list` can show no connected servers before the session initializes its location; a config document alone does not prove a connection.

The only allowed tool actions are `lite_status`, `lite_requirements`, `lite_propose`, `lite_progress`, `lite_telemetry` and `lite_prepare_escalation`. Shell, file modification, subagent, external web and other MCP operations should be unavailable. Stop if any is offered. Title and summary use the locally configured Qwen model where invoked; cloud providers are denied. Before using any real data, check inherited global, managed and connected-account policy. Broader policy can override a project profile. OpenCode policy is an additional interface constraint; the harness admission policy and Docker execution controls are separate.
