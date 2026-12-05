# Architecture

WindKnot is a single-user, local-first autonomous SDLC harness. Cloud reasoning
is the primary planning mechanism; implementation and routine verification use
the existing local environment. Codex can prepare a structured scope using the
existing mission and enrollment formats. A general-purpose local planner, new
planning service and automatic cloud dispatch are not dependencies.

| Role | Responsibility |
| --- | --- |
| Cloud planner | Interpret requirements, analyze dependencies and local-model suitability, decompose work, select bounded context, provide algorithmic guidance and specify edge cases and deterministic checks. |
| Local engineer | Gemma or another qualified local model proposes a bounded implementation and any authorized repairs. It does not grant itself scope or decide architecture. |
| Deterministic harness | Bind approved source and runtime identities, construct patches, enforce scope, run tests and security checks, and retain provenance. |
| Reviewer | Cloud review is preferred; qualified local review is optional. A separately owner-approved external review can adjudicate the retained Issue #7 candidate. Automatic cloud dispatch is not implemented. |
| Trusted integration | Run all required checks against the exact reviewed candidate using existing infrastructure. Host execution and Docker access have the authority and risks documented in [Linux headless](linux-headless.md). |
| Owner | Approve the complete mission and make the final integration decision. No automatic remote publication or stable promotion. |

An explicitly approved cloud-review profile pauses after deterministic checks
with an exact candidate-bound review request; an independent Codex context can
return a bound review without first invoking the local reviewer. This path has
scripted qualification; live qualification remains mission-specific. The
separate Issue #7 adjudication continuation remains available for its original
historical evidence.

The headless path reuses the existing V4.1 mission, admission, Docker and Git
mechanisms. OpenCode, Qwen and V5 remain historical or optional interfaces;
they are not prerequisites for the direct Linux headless path. Their existence
does not justify developing a general-purpose local planning subsystem.
Ornith remains experimental and unqualified. Sol and Luna are optional cloud
roles, not automatic dispatch dependencies.

Each task must fit the chosen local model's demonstrated reasoning, context,
structured-output reliability and implementation scope. The planner resolves
architectural ambiguity before dispatch and binds dependencies, regression and
compatibility criteria. A natural-language request alone grants no admission.
Model output remains a proposal; deterministic and review evidence must bind
the exact candidate. Scoped engineering verification is distinct from trusted
full integration qualification. See [Linux headless](linux-headless.md) for
current qualification evidence and limitations.
