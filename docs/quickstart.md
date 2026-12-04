# Windows quick start

For the managed PowerShell command, local runtime selection and rollback, see the [WindKnot CLI](windknot-cli.md). The manual workspace procedure below covers the original Lite qualification setup.

## 1. Prepare dependencies (network access may be needed)

Use Windows x64 with Windows PowerShell 5.1, Python 3.14 (checked with 3.14.7), Git for Windows on `PATH`, [OpenCode Desktop](https://opencode.ai/) **2.4.2**, [Ollama for Windows](https://ollama.com/download/windows), and [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) using Linux containers and its containerd image store. The harness has no PyPI dependencies. Python 3.11 is the interpreter *inside the acceptance image*, not a supported host version for this alpha.

Start Ollama locally per its Windows instructions; use the loopback default and local tags. These downloads do not require cloud inference authentication:

```powershell
ollama pull qwen3.5:4b
ollama pull gemma4:12b-it-qat
ollama list
```

The tested tags occupied about 3.3 GB and 7.2 GB on disk, before Docker and workspace data. Gemma is dispatched with an 8,192-token context and a 2,048-token output limit. The validation Qwen instance reported a 16,384-token allocated context in `ollama ps`; use a fresh session for the bounded recipe. Context allocations add memory beyond the weight files. Other hardware and hosted model variants are unqualified.

Prepare the official Linux/amd64 Python image while online, then verify the content-addressed value the acceptance code checks:

```powershell
$image = 'sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34'
docker pull --platform linux/amd64 "docker.io/library/python@$image"
docker image inspect $image --format '{{.Id}} {{.Os}}/{{.Architecture}}'
```

Require the exact ID printed above and `linux/amd64`. If the Docker store reports a different ID, stop; that store configuration is unqualified. The acceptance run uses `--pull never`, `--network none`, no host mounts and an unprivileged user. Model inference runs on the local host via Ollama, separate from acceptance.

From the source root, run:

```powershell
python -B -m unittest discover -s tests
```

## 2. Open the dedicated workspace

Choose an empty location outside the repository and all enclosing Git checkouts. Use a sibling workspace so its OpenCode profile is resolved independently. Earlier V5 qualification encountered configuration resolution against a Git root when the run location was nested inside a checkout.

From the WindKnot-SDLC source root:

```powershell
$source = (Get-Location).Path
$workspace = Join-Path (Split-Path $source) 'WindKnot-workspace'
New-Item -ItemType Directory -Path $workspace -ErrorAction Stop | Out-Null
$profile = Get-Content 'config/lite/opencode/opencode.example.jsonc' -Raw | ConvertFrom-Json
$profile.mcp.servers.lite.command[0] = (Get-Command python -CommandType Application | Select-Object -First 1).Source
$profile.mcp.servers.lite.command[5] = Join-Path $source $profile.mcp.servers.lite.command[5]
$profile | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $workspace 'opencode.jsonc') -Encoding ascii
```

Open that location in OpenCode Desktop and use the `lite` agent and `ollama/qwen3.5:4b`. Follow the [effective configuration checks](configuration.md) before asking it to progress. If also using the CLI, set `$v2` to the path of the Desktop service-matched `opencode-cli.exe` for your install; `& $v2 --version` must say 2.4.2. The historical `opencode` on `PATH` was 1.18.31 and is unsuitable.

## 3. Submit the synthetic requirement

In a fresh session ask:

> For the admitted synthetic demo, omit missing measurements in select_values while preserving order and duplicates. Use the actual MCP tool lite_propose with no arguments and then call lite_progress with its returned proposal ID. Report execution, review and integration separately.

The fixed recipe proposes `omit-missing-measurements`. On explicit progress, Gemma authors a bounded source change and a separate regression. The harness seals the candidate, checks that the regression fails by assertion on the original source, and runs the regression and trusted compatibility checks on the changed source in Docker. A less explicit validation prompt produced tool-call text without dispatch. Inspect the real tool result and verified receipt. Never restart a partially completed attempt blindly.

See the [development workflow](development-workflow.md) for local receipt inspection and token usage. Independent review remains pending unless separately performed, and the demo does not integrate the patch.
