# Roadmap

The harness feature freeze remains in force except for the approved operational
maturity work. Prioritize demonstrated friction, preserve historical evidence,
and avoid speculative changes that invalidate approvals.

The second genuine backlog delivery, a partial Issue #13 telemetry correction,
was integrated locally with the first genuine cloud-first review qualification.
Its initial integration failed because the pinned scanner was missing from PATH;
one authorized environment-only retry passed. See [Linux headless](docs/linux-headless.md).

**Operational priority — sequential missions.** Reuse the existing installation
while retaining immutable previous approvals and evidence; derive integration
tool discovery from already-pinned dependencies; reduce manual registry, path
and capability assembly. Assess each bounded task against the existing mission
contract and use local engineering where it fits. Preserve the owner's mission
approval and final integration decision. Do not add infrastructure or another
orchestration layer.

1. **P1 — Build on the partial Issue #7 qualification.** The first genuine
   self-development slice was accepted and integrated locally; see
   [Linux headless](docs/linux-headless.md). The broader issue remains open.
   For future slices, use explicit algorithmic guidance, bounded compatibility
   cases and owner-approved missions. If local engineering fails the required
   behavior, evaluate another local model rather than repeatedly modifying the
   harness. Preserve disputed reviews for separately authorized adjudication.
2. **P2 — Standardize cloud planning.** Define the minimum planning contract
   using existing mission and scope formats: model suitability, algorithmic
   guidance, bounded context, runtime dependencies, regression and compatibility
   cases. Initially Codex is the planner; do not build a planning service.
3. **P3 — Evaluate local model suitability.** Use retained engineering and
   review evidence; identify locally available alternatives and compare them
   with small repeatable qualification exercises rather than a benchmark platform.
4. **P4 — Simplify WindKnot.** Identify and remove redundant paths, duplicated
   configuration and operator steps where compatibility permits. Defer broad
   migration until further self-development experience justifies it.

Native Windows qualification and other platforms remain outstanding. These
priorities do not authorize remote publication or stable promotion.
