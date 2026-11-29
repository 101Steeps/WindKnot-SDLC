# Architecture

| Component | Responsibility |
| --- | --- |
| OpenCode | Conversation, session state and controlled tool integration. |
| Qwen 3.5 4B via Ollama | Local orchestration: match intent, invoke typed operations and interpret concise state. |
| V5 Lite | Admitted repository/task discovery, proposal preview, deterministic progression, receipt-backed status, telemetry and escalation preparation. |
| V4.1 Lite | Bounded Python contracts, Gemma dispatch, candidate reconstruction, provenance, persisted mission state and token accounting. |
| Gemma 4 12B IT QAT | Authors proposed functional changes, separate regression tests and bounded repairs. |
| Docker and deterministic tools | Verify exact bytes and run approved focused checks offline; compare baseline and candidate evidence. |
| Ornith | Experimental local analysis specialist investigated separately. Its role is unqualified and it is not a default dependency. |
| Sol and Luna | Optional cloud architecture, escalation or independent review roles; local preparation and review-evidence handling exist. Automatic specialist dispatch remains incomplete. |

A natural-language request cannot create a new admission. Each allowed task fixes exact inputs, permitted edits and the relevant acceptance checks. Model output is treated as a proposal. Evidence binds snapshots and candidate hashes to the executable result; the runner persists it for inspection. Independent review and integration require distinct decisions. The [workflow](development-workflow.md) describes their observable states.
