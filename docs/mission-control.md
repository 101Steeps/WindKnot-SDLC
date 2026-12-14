# WindKnot in the terminal (#45 Mission Control, #11 launcher)

Type `windknot` in PowerShell and WindKnot opens full-screen in that terminal. It shows:
- what is running;
- which model fills each role;
- what each mission did, call by call;
- what is waiting for you.

From there you act on decisions directly. The terminal UI is a presentation layer and an owner-interaction layer, not an orchestrator: it reads the files the engine writes and runs the installation's own engine commands for actions.

## Start it

On Windows, once:

```powershell
# From a WindKnot checkout on Windows, or via \\wsl.localhost\Ubuntu\…:
.\scripts\Install-WindKnotTerminal.ps1 -InstallRoot /home/<you>/<windknot-install>
```

Then, in any new PowerShell window:

```powershell
windknot                     # opens the terminal UI
windknot run-status <url> …  # any other argument goes to the WSL installation's windknot command
```

The script adds a `windknot` function between marker lines in your PowerShell profile, after backing up the profile. Run it again to update the function, or pass `-Remove` to delete it. Inside PowerShell the function takes precedence over an older Windows `windknot.cmd`, which remains available under that name.

On Linux or inside WSL, `<install>/bin/windknot` with no arguments opens the same UI. `windknot api runtime|models|missions|mission <id>|decisions|events` prints the same data as JSON.

## What you see

The top line says in plain words what is going on: *WindKnot is working on #45*, *1 decision needs you*, or *Idle — add a GitHub issue to start*. A spinner shows while the engine is running, detected from the process table.

On terminals at least 110 columns wide, a **side panel** on the left is always visible (`s` hides it). It shows:
- **Active mission:** the issue and title, then its journey: Scope approved → Test written → Fix written → Focused checks pass → Independent review → Full test suite → Your decision. Each step is marked `✓` done, `◉` in progress, `◆` waiting for you, `✗` blocked (with the reason in plain language) or `○` still to come.
- **Next:** the keys that act on the mission now.
- **Queue:** issues you have added, and whether each has a scope ready.
- **Recent:** recently accepted or abandoned missions.

| View (key) | Contents |
|---|---|
| **1 Overview** | The active mission's journey on one line, what is stuck or waiting and what you can do; with no mission, a five-step guide to how a change gets made. Also the models in each role and recent missions |
| **2 Approvals** | Every decision the engine is waiting on, with the keys that act on it |
| **3 Missions** | Every issue with status, stage, models, tokens and age. `●` marks the active mission. **Enter** opens the journey, the run timeline (model, tokens and time per call), gates and evidence, review findings with their executable-check outcome, trusted integration results and the coloured diff |
| **4 Issues** | GitHub issue links you have queued, with title, state, scope draft and mission status. `n` adds a link, `o` sets its local repository folder, `d` has Claude draft the scope (Claude may read the repository but not change it), `e` edits the draft, `p` checks it against the repository, `a` approves it as the next mission |
| **5 Models** | Per role (engineer, fallback engineer, reviewer): what is approved now and your choice for the next mission (`←→` to change). Reviewer choices include *cloud · Claude* and *cloud · Codex*. Below that is a matrix of your own benchmark results, read from `<install>/owner/benchmarks.json`, which never leaves your machine |
| **6 Activity** | Runtime notes (such as why nothing is promoted to stable) and lifecycle events |

`?` opens a help screen with the flow, the views and every key.

The screen refreshes when recorded state changes, and every few seconds while the engine is running. Reading takes no locks, starts no inference and redacts private paths. Only your own working files under `<install>/owner/` are written: model choices, the issue list and scope drafts. None of them grants anything. The approval binds model digests and the exact scope.

## Acting on decisions

The engine acts only on the **active mission**, the one whose capability the owner policy currently pins. Earlier missions are history and offer no actions.

| Key | Action | Engine command |
|---|---|---|
| `g` | start the approved mission | `run` |
| `i` | run the trusted integration check | `integrate --execute-trusted-integration` |
| `a` | accept the verified change | `resolve --resolution accepted` |
| `x` | abandon the mission | `resolve --resolution abandoned` |
| `c` | run the approved Claude review | `claude-review`, then `review-submit` |

An action leaves the full-screen view and runs the installation's own `windknot` command in the same terminal, with the mission's recorded runtime commit. The engine prints the exact decision and its digest and asks: *Approve this decision? Type y*. Starting a run or integration check asks for `y` in the UI first. Press **Enter** afterwards to return.

## Why the terminal is the owner channel

The owner decided on 14 December 2026 that being logged in counts as owner presence: no Windows Hello and no typed hashes. Authority still rests on two properties the engine already enforces:

1. **Digest binding.** The engine recomputes the decision, binds the confirmation to its digest, and rechecks state before writing. A stale or changed decision is rejected.
2. **The owner's terminal.** Confirmation is read from the controlling terminal (`/dev/tty`) and refused without one. Agents run through non-interactive tool calls and cannot type into it.

Typing the full 64-character hash added attention, not binding, so it was replaced with `y`.

## Earlier compatibility spikes (14 December 2026)

- **OpenCode Desktop 2.4.2.** Real GUI plugin panels exist only as an experimental API, which #45 forbids depending on. The built-in browser pane is stable but agent-drivable. The owner chose the terminal instead.
- **Windows Hello.** Available, but declined by the owner as unnecessary.
- **WSL bridge.** `wsl.exe -d Ubuntu --exec …` from PowerShell reaches the WSL installation. Mirrored networking also shares loopback, although the terminal design no longer needs it.
