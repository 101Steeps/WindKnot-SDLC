# Qualification observations

These are small, scoped observations. There is no controlled comparison with ordinary Codex, no measured savings claim, and no observed independently accepted change in these runs.

| Scope | Executable evidence | Independent review | Integration |
| --- | --- | --- | --- |
| Exported Windows regression suite | 60 passed; standard library and Git | Outside suite scope | Outside suite scope |
| Exported synthetic recipe, OpenCode 2.4.2 | One expected assertion failure on the original; four checks passed on the candidate | Pending | Not applied |
| Historical internal synthetic recipe | One expected assertion failure and four candidate checks passed | Pending | Not applied |
| Historical internal Python pilot | One expected assertion failure and eight focused candidate checks passed | Pending | Not applied |

The successful exported recipe used Qwen 3.5 4B for the two MCP decisions and final response, and Gemma 4 12B IT QAT for separate source and regression stages. The Docker evaluator used Python 3.11.18 and checked child-process egress. An initial Qwen attempt produced text instead of a tool call; it did not dispatch engineering. The historical pilot report recorded 106 harness regression passes and an unchanged 784-file evidence inventory. Those are reported historical observations; the export includes 60 regression cases and none of the private evidence inventory.

## Provider-reported token fields

| Scope | Input field | Output field | Cache read | Reasoning subset |
| --- | ---: | ---: | ---: | ---: |
| Exported recipe, Qwen planning (3 completed messages) | 3,214 | 323 | 1,368 | 0 |
| Exported recipe, Gemma source | 458 | 288 | Unknown | Unknown |
| Exported recipe, Gemma regression | 523 | 217 | Unknown | Unknown |
| Historical synthetic, Qwen planning | 3,910 | 735 | 8,548 | 0 |
| Historical synthetic, Gemma source and regression | 981 | 505 | Unknown | Unknown |
| Historical pilot, Qwen planning | 2,581 | 965 | 6,388 | 0 |
| Historical pilot, Gemma source | 1,993 | 247 | Unknown | Unknown |
| Historical pilot, Gemma regression | 2,119 | 144 | Unknown | Unknown |
| Historical V5 local bootstrap, Gemma | 1,608 | 1,076 | Unknown | Unknown |
| Historical V5 cloud bootstrap and inspection snapshot, Sol | 138,404 | 18,394 | 3,694,592 | 5,831 |
| Historical pilot cloud bootstrap snapshot, Sol | 121,994 | 18,665 | 3,254,784 | 4,804 |

Ollama engineering counts are the runner's observed prompt/evaluation fields; separate cached and uncached breakdowns are unavailable. OpenCode reports input and cache-read/write fields separately; the table preserves those fields as reported without inferring missing uncached totals. Cache-write was zero in the exported Qwen run. Reasoning is a subset where reported. Do not add cache reads to an input field that already includes them, add reasoning to output again, or equate gross tokens across providers to financial cost. Cloud snapshots exclude unobserved closing activity.

There was no engineering repair in the successful synthetic or pilot runs and no independent cloud reviewer dispatch. The successful synthetic workflow used local inference for Qwen orchestration and Gemma engineering. That claim excludes cloud bootstrap, operator session launch, subsequent evidence inspection and any independent review. The initial orchestration miss and a later profile check are separate preparation observations.
