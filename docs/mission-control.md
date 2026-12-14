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

| View (key) | Contents |
|---|---|
| **1 Overview** | Decisions waiting; each model role (engineer, fallback engineer, reviewer, OpenCode planner) with whether it is installed or loaded; Ollama version; runtime channel; blockers in plain language; recent missions |
| **2 Approvals** | Every decision the engine is waiting on, with the keys that act on it |
| **3 Missions** | Every issue with status, stage, models, tokens and age. `●` marks the active mission. **Enter** opens the run timeline (model, tokens and time per call), gates and evidence, review findings with their executable-check outcome, trusted integration results and the coloured diff |
| **4 Activity** | Runtime lifecycle events |

The screen refreshes when recorded state changes. Reading takes no locks, writes nothing, starts no inference and redacts private paths.

## Acting on decisions

The engine acts only on the **active mission**, the one whose capability the owner policy currently pins. Earlier missions are history and offer no actions.

| Key | Action | Engine command |
|---|---|---|
| `g` | start the approved mission | `run` |
| `i` | run the trusted integration check | `integrate --execute-trusted-integration` |
| `a` | accept the verified change | `resolve --resolution accepted` |
| `x` | abandon the mission | `resolve --resolution abandoned` |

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
