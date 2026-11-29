# WindKnot-SDLC

WindKnot-SDLC is an experimental local-first software engineering harness. It uses OpenCode and local language models to work on explicitly admitted tasks, with deterministic workflow progression and offline executable checks. Its research goal is to reduce cloud inference expenditure per independently accepted software change without relaxing engineering controls.

```mermaid
flowchart LR
    A[Developer in OpenCode] --> B[Qwen via local Ollama]
    B --> C[V5 Lite: six typed MCP operations]
    C --> D[V4.1 Lite: bounded contracts and receipts]
    D --> E[Gemma: source, regression and bounded repair]
    D --> F[Offline Docker: baseline and candidate checks]
    D --> G[Sealed patch, provenance and usage]
    G -. owner-approved handoff .-> H[Independent review]
    H -. explicit owner decision .-> I[Integration]
```

V5 Lite maps intent to admitted tasks and progresses the workflow. V4.1 Lite constrains edits, reconstructs exact candidates, and persists evidence. The initial public example is a synthetic Python defect. Cloud specialists are optional; the harness prepares evidence for escalation and handles review evidence, while automatic cloud dispatch is incomplete. See [architecture](docs/architecture.md).

## Try it

Follow the [Windows quick start](docs/quickstart.md) to prepare Python, Git, OpenCode 2.4.2, Ollama models and Docker Desktop. The pinned models are Qwen 3.5 4B and Gemma 4 12B IT QAT. A development run used a Radeon RX 6700 XT with 12 GB VRAM; that observation is neither a minimum requirement nor a performance promise. Model storage, context and system RAM all matter.

In the restricted workspace, try:

> Preview the admitted synthetic change to omit missing measurements, preserving order and duplicates.

> Run that admitted synthetic demo. Preview the proposal, verify a separate regression on the original and candidate, and report executable acceptance, independent review and integration separately.

Implementation provenance records admitted inputs, response and candidate hashes, and the route used to create a change. Usage separates orchestrator observations and engineering attempts. See the [workflow](docs/development-workflow.md) and [benchmark evidence](docs/benchmarks.md).

## Scope, security and contributions

`v0.1.0-alpha.1` is a proposed experimental release. Repository tasks require explicit admission. The supported workflow is Python-first and does not establish general-purpose task execution, production readiness or economic superiority. See [limitations](docs/limitations.md) and the [engineering case study](docs/case-study.md).

OpenCode policy restricts the interface. Admission constrains model inputs and changes. Docker runs focused executable checks without network or host mounts; this is a limited execution boundary. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

Licence: [MIT](LICENSE). Public release is pending confirmation of ownership and publication rights.
