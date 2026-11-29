# Case study: moving orchestration local

V3 established isolation, explicit software engineering gates and runtime controls. Its infrastructure cost made small changes expensive to deliver. V4 Lite simplified the flow and made direct local implementation possible. V4.1 extended that to functional code, separate regression tests and repairs, with better provenance and usage tracking.

Those improvements exposed the next bottleneck: routine coordination still used substantial cloud inference. V5 Lite moved routine conversational control into OpenCode with Qwen and six typed operations. The adapter progressed predictable stages deterministically; Gemma remained responsible for proposing the code and regression. The historic synthetic run reached focused executable acceptance using local inference for the mission itself.

A subsequent internal pilot used a registered Python application. Two local stages produced source and test changes, the regression failed on the original, and eight focused checks passed. Scope was limited to an admitted function. The model initially overstated integration readiness despite pending review. The pilot also exposed stale integration state and adapter setup issues. None of this evidence establishes independent acceptance or whole-application compatibility.

The main lessons:

- Local implementation helps little if the coordinator still uses cloud inference at every stage. Separate bootstrap investment from recurring mission costs.
- Small models benefit from typed operations, bounded inputs and short state summaries. Prefer deterministic execution for known transitions and checks.
- Record who authored each artifact separately from how it was applied or tested. Passing tests and finding an independently acceptable change are separate outcomes.

See [measurements](benchmarks.md) for the observation boundaries and accounting semantics.
