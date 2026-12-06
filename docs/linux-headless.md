# Linux headless candidate

## Second genuine backlog delivery — 4 December 2026

The owner accepted a partial Issue #13 telemetry correction. Local Gemma
produced candidate `a3f18c745bbbb35f0c6ff3fb03b4b303d2e408f579b1e5a5a82d6472004f43e7`
on its first engineering attempt; commit `33a647e6c2c85ee5289277cb541560918c4d8a4b`
reports the model recorded in an Ollama call or null when its name is absent
or invalid. The focused regression and eight compatibility cases passed. This
was the first genuine use of the owner-approved cloud-first review profile: a
fresh-context Codex reviewer accepted the candidate without a local review.
The reviewer's exact model identifier and token consumption were unavailable.
Both candidate and baseline-history security scans passed.

The first trusted integration attempt failed: Gitleaks was absent from the
operator's PATH, causing 29 test setup errors. One separately authorized retry
used the capability-pinned scanner and passed all 163 inventory entries: 161
passed and the Windows installer and opt-in live OpenCode tests were skipped
under the approved exclusions. The mission was a first-attempt engineering
success, not a first-pass operational success. No corrective harness changes
were needed during delivery. Local engineering used one call, 1,195 input and
855 output tokens. Cloud planning consumption is unknown.

The accepted commit was cherry-picked unchanged onto the development branch at
`397dea6c3a4f2a81aea3c84bd21623cbd94e11ea`. Both changed blobs match the
accepted commit, its integrated diff passed Gitleaks, and the combined suite
ran 163 tests successfully with the same two exclusions. A first combined
suite attempt placed fixture evidence inside the repository and failed the
repository-isolation checks; its retry used an external evidence directory.
These operator failures and both successful retries are retained in separate
private evidence archives. The broader Issue #13 remains open.

This is the second genuine backlog delivery and the first genuine cloud-first
review qualification, separate from the earlier synthetic qualification and
the first Issue #7 partial delivery. It is not a stable promotion or publication.

## First genuine self-development delivery — 4 December 2026

The owner accepted the partial Issue #7 `valid_argument` delivery and its
disclosed behavior change: a non-enum specification without `maxLength` can
accept a valid string where the baseline raised `KeyError`. WindKnot's local
Gemma engineer produced candidate
`5ab49674bd440dfe344c527fbe75a5f93b39bd0cff57636c26a88318803c457a`
and local delivery commit `804409e748ea432325503bfe96729c1e3e5a1e11` from
consumer baseline `f9d45805f24f5d9a23e0953424b4e9fdf08ad47a`. The scoped
regression and all 16 compatibility cases passed. The local review rejected;
that rejection remains preserved. A separately authorized independent cloud
review accepted the exact candidate, and an owner-approved continuation ran
the existing security, local commit and trusted integration gates.

Trusted integration ran the approved 158-test inventory: 156 passed and two
were skipped under the named Linux exclusions (Windows installer and opt-in
live OpenCode). All 25 real-Docker delivery tests passed. Candidate diff and
baseline-history Gitleaks scans passed. The owner accepted this partial scope;
the full Issue #7 remains open and broader self-development is not qualified.

The accepted commit was cherry-picked without conflict or candidate changes
onto the local development branch at combined code commit
`4f09eb2e21381cedd2ff7e93e69fa19286fb2971`, preserving the newer
external-review continuation. Both changed file blobs exactly match the
accepted commit. The combined tree passed 158 scripted tests with the same
two exclusions, including the real-Docker delivery fixtures. Gitleaks found
no secrets in the integrated commit. No stable promotion or remote publication
is implied. Integration logs and Docker fixture evidence are retained privately
in a private archive; the original mission, rejection, cloud review, approvals
and trusted integration evidence remain in a separate private archive.

This is WindKnot's first genuine partial self-development delivery. The earlier
synthetic delivery described below remains a distinct, narrower qualification.

## 2 December 2026 session handover

At that handover, the verified implementation checkpoint was
`8a28cb2a39ae07e83fad5eef24e780625cb5bf9e`. The complete scripted suite ran
157 tests successfully with the two named Linux exclusions below. Gitleaks
8.30.0 found no secrets in that correction commit. This is a development
checkpoint, not a stable promotion or an Issue #7 delivery at that time.

The narrow live-qualified reference remains runtime
`717c9bba8a5eb618b31fa889e2052d1cb668081e`, synthetic consumer commit
`90eef7f032171eb036bb5efe8ffe73feb9e95259`; see its evidence below. It
demonstrated local engineering, separate local review, regression, repository
checks, secret scans and a local Git commit, not general self-development.

Implemented and scripted-verified capabilities include local requirements and
GitHub issue admission, interactive owner approval, nested Python modules,
baseline-bound execution-only dependencies, bounded model context, Python 3.14
profiles, scoped engineering versus trusted integration, deterministic
single-function replacement and terminal-newline handling. New scoped profiles
preserve candidates and stop after a rejected review. Cloud-generated planning
uses the existing structured scope; no planning service or automatic cloud
review existed at that point. The split integration path and replacement behavior
had scripted synthetic coverage. The later partial Issue #7 delivery and narrow
external adjudication continuation are described above; Windows qualification
remains outstanding.

The previous proposed VM and separate Docker daemon are **superseded**. Isolated
engineering remains offline without a host socket. The authorized trusted
integration step uses the existing host daemon and operator authority, with
the host-access risk described in the next section. Required Docker tests are
deferred to that integration step, not silently omitted.

### Issue #7 evidence and lessons

All three executed partial missions used `gemma4:12b-it-qat`, digest
`38044be4f923e5a55264ed7df4eaac2676651a905f735197c504045140c02bd3`,
for local engineering; the first also used it in fresh review contexts.
All scopes targeted `scripts/lite_opencode.py:valid_argument`, a new standalone
regression rejecting an enumerated value exceeding `maxLength`, and bounded
compatibility checks. Each mission's exact requirement, cases, approval,
responses, runtime, configuration and receipts are retained in its archive.

| Attempt | Runtime and consumer baseline | Failure and attribution | Correction and remaining limitation | Private evidence |
| --- | --- | --- | --- | --- |
| Earlier preflight | `126c674b899be00b503528d6187a801eca263e3d` for both | Before inference, the strict preflight blocked on 23 Docker-dependent and two Windows/OpenCode skips. This was an overly restrictive verification architecture, not a model failure. | Scoped verification and separate trusted integration are implemented; required Docker checks still need to pass at integration. | `<private-evidence-archive>` |
| First live slice | `a65990249be7883b56e6b63241ec74945c09bda0` for both; runtime source `60c026bf0c38193ab622102c88fcf47d6c82a5f22ab331621156c3c70b7ac742` | Focused regression and four compatibility cases passed; two local reviews rejected the candidate, exhausting review repair. Both recorded findings were contradicted by the code and test evidence. The planner's coverage also missed empty and whitespace-only enum members, which both candidates rejected contrary to baseline behavior. | Revised planning adds those cases and 16 total compatibility cases. New scoped missions stop on rejection for adjudication. The old rejections remain authoritative records, not acceptances; no commit or integration occurred. | `<private-evidence-archive>` |
| Expanded criteria | Same `a659902` runtime and baseline | Two local responses failed `symbol_scope`: exact-anchor replacement introduced a blank line outside the function. This was a fragile model/patch boundary, not executable evidence of a logic failure. | The harness resolves the approved function deterministically and preserves surrounding bytes; independent scope validation remains. The model was not independently shown correct by these rejected artifacts. | `<private-evidence-archive>` |
| Deterministic replacement | `739614cf45363a7137dfef90d87409ec72dc917a` for both; runtime source `15ae9da119f74ed8c5368711b88f499e9bf652222a6c5311c4a3bc18eb49269b` | Both local responses were rejected at `symbol_scope` because they ended in two newlines. Separately, inspection shows both retained the original early enum return, so they would fail the combined-constraint regression; neither was executed. The boundary failure was mechanical, and the retained control flow was an engineer reasoning failure. | `8a28cb2` discards terminal response newlines while preserving source boundaries; the scripted suite passed. Gemma's ability to follow expanded behavior remains unqualified. | `<private-evidence-archive>` |

The approved but undispatched capability `43b2d0362a359e53d2746cc9bd0952dcde9fbd1c9751a1862867ac387bbefb57`
binds the older `e5d53e9` runtime. Capability
`10d98318b4eafc1ac64b80179106a841a4b0e2fc092e500be3aa1f00f2c2b433`
was executed and blocked as above. The later capability
`9e370e0e9366d1ca20ab39fb175e4c605f79d0c88fa40b7854faf08e83e621e8`
binds `8a28cb2` but is **unapproved and undispatched**; it predates tomorrow's
requested algorithmic guidance and must be revalidated or replaced, not silently
approved. The older undispatched approval and this proposal are archived in
`<private-evidence-archive>`. Original `/tmp` paths may expire;
archives preserve evidence, not permission to restore over existing state.

### Tomorrow: first planning task

Under the feature freeze in [Roadmap](../ROADMAP.md), first prepare a fresh
structured Issue #7 scope with the existing regression and 16 compatibility
cases. Give the local engineer explicit algorithmic guidance, without supplying
final implementation code:

1. Reject a non-string input. If an enum is specified and the value is absent,
   reject it; otherwise continue evaluating the other explicitly supplied
   constraints instead of returning immediately.
2. Apply a supplied maximum to the original string length and a supplied minimum
   to the stripped string length. If no minimum is supplied, keep the baseline
   default for non-enum input; do not impose that default on enum-only values.
3. Apply a supplied pattern as a full match. Accept only if all applicable
   constraints pass. Preserve the signature and all unapproved source.

Validate the scope, issue revision, baseline, runtime, model identity and test
inventory before requesting one new interactive mission approval. If local
engineering again fails the required behavior, investigate another locally
available model with small repeatable qualification exercises rather than
repeatedly changing the harness. A disputed review requires separate cloud
adjudication authorization; do not retry merely to obtain acceptance. Full
trusted integration must pass before the owner's final integration decision.

## Scoped self-development and trusted integration (candidate implementation)

New missions may select `--cloud-review` during `enroll-propose` and
`enroll-approve` instead of `--review-qualification`. Owner approval binds a
fresh Codex review context and disclosure of the approved issue, scope,
candidate patch and deterministic verification. It does not automatically
contact a cloud provider. After local engineering and checks, `run` reports
`AWAITING_CLOUD_REVIEW` and a private `cloud_review_request` path. An
independent reviewer reads that exact request and returns a JSON report with
schema `1`; `request_sha256`, `candidate_sha256`, `capability_sha256`,
`requirements_sha256`, and `verification_sha256` must bind the request and
its canonical encoded verification object. The report includes `reviewer`
(`provider: codex`, a fresh-context agent `identity`, `model_identifier` or
null, and `fresh_context: true`), `usage` (`input_tokens` and `output_tokens`,
each nonnegative or null), `verdict`, `summary` and `findings` (objects with
`id` and `detail`). An accept has no findings; a reject has at least one.
Null usage is unknown, not zero. The request and report are private records.

Submit the report with `windknot resume ISSUE_URL --candidate COMMIT
--review-file /absolute/path/to/report.json` (the existing `review-submit`
command also remains available). Resume without a review file continues the
existing deterministic progression; supplying one uses the same validated
review-submission path. For an approved scoped profile, resume also runs the
authorized trusted integration after delivery, stopping at the final owner
acceptance. A failed integration is not retried automatically; an interrupted
attempt requires the existing reconciliation process. The existing owner-approved
capability authorizes this review; no second routine approval is needed. The
harness revalidates admission, baseline, candidate, scoped evidence and request
before accepting a report. Rejection stops without delivery; acceptance passes
through the existing secret-scan, local-commit and integration gates. `resume`
can finish a previously accepted review after an interrupted delivery. This is
a trusted local-operator boundary, not authentication against other processes
running as the same user. Local review remains available under its existing
profile and historical records are unchanged.

The proposed `python314-unittest-scoped` profile runs the focused checks and
the standalone regression against baseline and candidate inside the existing
offline Docker containers. It does not run the repository suite there. A local
commit that passes scoped checks, independent review and security scans is
reported as `SCOPED_VERIFIED`; the complete approved test inventory remains
pending. Earlier profiles and their evidence retain their existing semantics.
New scoped proposals bind `symbol_replacement: true` for single-function
engineering. The model supplies the complete replacement function; the
runner finds the approved function in the hash-bound source and preserves the
surrounding bytes and newline convention. Its independent source-scope check
still rejects changed signatures, additional symbols and outside edits. Older
missions without this flag retain their original exact-anchor protocol.
New scoped proposals also bind `review_on_reject: stop`: a rejected local
review retains the exact candidate and verification evidence for adjudication,
without automatically attempting a review repair. Existing profiles retain
their original review behavior.

For the retained Issue #7 cloud adjudication, the delivery component has a
separate owner-approved external continuation. It revalidates the original
capability, issue and scope, baseline, local rejection, candidate provenance,
focused evaluator and standalone logs before presenting the owner with a
content-bound proposal. The proposal includes the original full test inventory,
named exclusions, report hash, actual reviewer identity and unavailable model
identifier. Manual review is recorded as manual, not executable verification.
The old rejection and original run are not overwritten. The verified new
delivery runtime continues in a separate state directory through the existing
secret scans, local commit and trusted integration gates. It does not dispatch
engineering or review models. This narrow continuation is for the recorded
adjudication, not an automatic cloud API or a general review framework.

Use the verified new runtime snapshot's `scripts/windknot_verification.py` with
`external-propose` or `external-approve`, the original `--home`, `--runtime`,
issue URL, `--delivery-commit` and absolute `--review-report`. The approve
operation requires the owner to type the displayed proposal hash in the
controlling terminal. `external-resume`, `external-status` and
`external-integrate` use the resulting `--proposal-sha256`; integration also
requires `--execute-trusted-integration`. Run the new snapshot directly with
Python 3.14 `-I -B`. Never fabricate or copy an approval. The owner trusts the
local OS operator and approved report; these files are not tamper-resistant
against arbitrary processes under that identity. Each resume checks the bound
runtime, original evidence and report again.

For an enrollment proposal, provide the baseline Python 3.14 inventory and
both `--allow-linux-windows-test-skips` and `--scoped-verification`. The
proposal binds the inventory, named exclusions and the authority
`trusted-local-operator-host-docker`. Approval of this mission authorizes
trusted integration of its resulting candidate as well as the scoped work.
The explicit execution command is:

```sh
windknot integrate ISSUE_URL --candidate FULL_RUNTIME_COMMIT \
  --execute-trusted-integration
```

Run it from the trusted operator's environment with Python 3.14 and the approved
Docker service. The integration runtime checks the approved Docker and Gitleaks
executable hashes, adds their parent directories to the process PATH, and
rejects an ambiguous name resolution. This command executes candidate tests
directly with the operator's host privileges and enables the real-Docker slice.
Those tests can access host resources and the Docker daemon, which can confer
broad host control. A disposable Git checkout does not sandbox them. Use only
an owner-approved candidate and inspect its scope and changes first. The
engineering containers never receive the host Docker socket.

The integration driver checks the exact approved test identities and rejects
failures, errors, expected failures, unexpected skips, missing tests and extra
tests. Only the two explicitly bound Linux exclusions are allowed; the result
does not qualify Windows or the live OpenCode check. It records the commit,
tree, capability, profile, driver, Python identity and output hashes. Changed
candidate or evidence blocks status validation. Passing produces
`READY_FOR_INTEGRATION`, which still requires the owner's final integration
decision and does not publish or promote anything. A failed or interrupted
integration is not a pass and can be rerun explicitly.

The trusted integration driver resolves the checkout root before comparing it
with the resolved import root. The original qualified Issue #13 run retains
driver SHA-256 `058555837e5d67e6713c45bfe04c0c793db37fd9781d9d1b64f9aecbdfded9f8`;
the corrected driver's SHA-256 is
`bd7bb154c77ac6096154a296f72d3f5bbaeac776966c2bdb78ce6e43a534165e`.
Historical receipts are not rewritten and do not qualify the corrected driver.
The Linux CI suite uses an independently pinned public Python 3.14 image for
synthetic Docker fixtures because the Git-equipped qualified image is local-only.
That test-only substitution does not change a production capability's image pin.

This is a candidate implementation awaiting verification. The older
continuation instructions below describe the checkpoint's previous blocker;
they do not authorize a VM, another daemon or an Issue #7 mission.

## Synthetic live-delivery reference

On 2 December 2026, runtime candidate
`717c9bba8a5eb618b31fa889e2052d1cb668081e` (source identity
`ef00a90cba3378135806d005479cc0b1e73b598d5f7f3525c371bb47038cb9c9`)
delivered synthetic consumer commit `90eef7f032171eb036bb5efe8ffe73feb9e95259`
from baseline `ddf6bff03dfb9075fa7c604ef6b62622421b5a6d`. This is the
known-good local reference for this narrow qualification, not a stable
promotion or evidence of resolving an upstream issue. The candidate remains
subject to the existing separate integration and activation gates.

The deliberately defective sensor fixture dropped zero readings. Its generated
standalone regression failed on the baseline (`[1]` versus `[0, 1]`) and
passed on the candidate; the repository verifier passed three tests. The
persisted state records one local engineering call, one independent review
call, zero cloud calls, an accepting review without findings, passing diff and
history secret scans, and `READY_FOR_INTEGRATION`. Both local roles used
`gemma4:12b-it-qat` with digest
`38044be4f923e5a55264ed7df4eaac2676651a905f735197c504045140c02bd3`.
These observations qualify only this synthetic, single-function task and its
approved verification profile; they do not qualify arbitrary repositories or
WindKnot self-development.

The original approval-bound paths and files remain in place. A private archive
of the complete synthetic installation, consumer repository and reviewer
qualification is retained in `<private-evidence-archive>` (ignored
by Git). Its manifest records original paths and an archive checksum. `/tmp`
may be cleaned by the host; the archive is a backup, not a relocation or a new
approval. Do not restore over existing evidence or repin its paths.

Prepared from `8c07e97e4eaef1fce7c0b1271fdd6a087941c266` on Ubuntu 26.04
under WSL 2, Python 3.14.4 and Git 2.53.0. This is a candidate, not a
published or promoted runtime. Native Windows qualification remains outstanding.
The later synthetic live-delivery qualification is recorded above.

The path is `windknot_runtime.py run|resume|run-status` → verified Git snapshot
→ `windknot_verification.py` → existing admission, direct Gemma engineering,
offline verification, independent review and scoped Git delivery. It does not
invoke OpenCode, Qwen or the PowerShell qualification wrapper. The Linux change
allows a headless owner policy pinned to `consumer.json` without requiring an
OpenCode executable hash. UI startup and promotion still require their original
policy and adapters. Locks, archive validation and Docker isolation are reused.

## Minimum installation

No pip dependencies, OpenCode installation, shell profile edits or system-wide
launcher are required. Use Linux-native paths outside `/mnt/c`. From the engine
checkout, install into a **fresh directory outside every Git repository**. Replace
`/absolute/path/to/windknot-installation` in the examples with that directory:

```sh
python3 -B -E -s scripts/install_headless.py \
  --install-root /absolute/path/to/windknot-installation
python3 -B -E -s /absolute/path/to/windknot-installation/bin/windknot_runtime.py --help
```

For a fresh installation from a commit containing the Linux launcher, add its
`bin` directory to your shell's PATH and invoke `windknot status` from any
directory. `windknot doctor --candidate FULL_COMMIT` verifies the selected
candidate snapshot and checks the approved capability, review and verification
profile, pinned executable hashes, Docker image and loopback Ollama model
identity. It makes no inference calls. A fresh install has an empty capability,
so doctor reports an approval blocker until the owner separately approves one.
Use `windknot run`, `run-status` and `resume` with the existing issue URL and
candidate arguments below. This launcher does not update an existing install or
promote a runtime; preserve the existing installation and use a fresh directory.

Allowance telemetry backlog: the existing Codex log reader requires a trusted
`USERPROFILE` and reports token counters, not five-hour or weekly allowance
percentages. Until a trusted percentage source is available, record fresh
owner-observed allowance readings at the agreed checkpoints.

This installation was created during preparation. Do not rerun installation on
that path: it intentionally refuses replacement. It contains four coordinator
modules, `install.json`, a private owner policy and an empty consumer capability.
The root is mode 0700. The empty capability grants no delivery authority and no
review qualification. No stable selection or startup/qualification adapter is
installed. Invoke the coordinator with `-B -E -s`; its sibling imports require
the script directory (the snapshot helper uses its existing `-I -B` invocation).

Commit reviewed engine changes before selecting the resulting full candidate
commit. A dirty candidate checkout is intentionally rejected. A fresh install
is needed if the installed coordinator itself changes later; preserve old state.

## Approved tools and identities

The owner authorized upstream [Gitleaks v8.30.0](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0).
Its [source flags](https://github.com/gitleaks/gitleaks/blob/v8.30.0/cmd/root.go)
support the existing configuration, redaction and ignore-control contract.
The archive was checked against the release's published checksum list before
extraction. Provisioning commands, from this checkout:

```sh
mkdir -p .local/tools/gitleaks-8.30.0
cd .local/tools/gitleaks-8.30.0
curl -fL --proto '=https' --tlsv1.2 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_checksums.txt -o checksums.txt
curl -fL --proto '=https' --tlsv1.2 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.0/gitleaks_8.30.0_linux_x64.tar.gz \
  -o gitleaks_8.30.0_linux_x64.tar.gz
sha256sum --check --ignore-missing checksums.txt
tar -xzf gitleaks_8.30.0_linux_x64.tar.gz gitleaks
./gitleaks version
sha256sum gitleaks
```

Do not silently overwrite these files on subsequent runs; use a new private
directory for a separately approved tool change. Observed SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Gitleaks archive | `79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e` |
| Gitleaks executable | `8b6fd684fcd5b4ebe39b68abb072ce59e1063ce7ed4abd556157697845f1f088` |
| `/usr/bin/docker` | `dbf7fd0c0ae54d208314ee5c19a97a12d966dab039b7d94872ca91cbe490373c` |
| Existing `gemma4:12b-it-qat` | `38044be4f923e5a55264ed7df4eaac2676651a905f735197c504045140c02bd3` |

Ollama metadata was read with GET `/api/tags` only. Both engineering and review
must pin that approved Gemma digest, not a similarly named custom model.
The endpoint remains `http://127.0.0.1:11434`. No generation was requested.

Use `/usr/bin/docker` and `unix:///var/run/docker.sock`. Both existing image IDs
were found; no pull or rebuild was performed:

- Python verifier: `sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`.
- Existing Git evaluator image: `sha256:acb7243cabea678dc927ec9020c633d3d82b37b86b1bbcd49dd3f95f6b77ba89`.

The literal Python delivery slice uses the first image. Availability of the
second is not evidence of running its evaluator. Docker keeps the existing
empty private config, no-network/no-mount contract, unprivileged user, dropped
capabilities, resource limits, inspection and owned-container cleanup receipts.

## Scripted verification

Run from the engine checkout. Keep fixture repositories outside the engine:

```sh
python3 -B -m unittest discover -s tests
WK_EVIDENCE=$(mktemp -d /tmp/windknot-linux-evidence-XXXXXXXX)
export PATH="$PWD/.local/tools/gitleaks-8.30.0:$PATH"
WINDKNOT_DOCKER_SLICE=1 WINDKNOT_SLICE_EVIDENCE="$WK_EVIDENCE" \
  python3 -B -m unittest discover -s tests -v
```

Do not enable `WINDKNOT_LIVE_OPENCODE`. These tests inject scripted providers.
Their synthetic review qualification records authorize only their temporary
fixtures; never copy those records into a real capability.

The initial baseline suite ran 128 tests with 18 skips. The isolated Docker
verification module ran 20 tests successfully. Its evidence, and the subsequent
full-suite run (131 tests, passing with two Windows/OpenCode skips), are retained
in private archives. `/tmp` is not durable archival storage: preserve evidence
before host cleanup. An earlier mislocated attempt is retained separately;
it failed the engine/target overlap control and is not passing evidence.

## Separately authorized live reviewer qualification

Do not run this during a no-inference session. After owner authorization, run
the bounded probe using the existing `review_candidate` contract:

```sh
python3 -B -E -s scripts/qualify_headless_reviewer.py \
  --authorize-local-inference \
  --digest 38044be4f923e5a55264ed7df4eaac2676651a905f735197c504045140c02bd3 \
  --output /absolute/path/to/windknot-installation/reviewer-qualification-001
```

The output directory must be new. Five fresh single-message reviewer contexts
cover lost zeros, truncation, reordering and two correct implementations. No
engineer calls or issue delivery occur. Prompts, responses, observed identity,
token counts and case outcomes are retained. A qualification record is emitted
only if all three defects are rejected and both controls accepted. Failures or
transport errors leave evidence and no passing qualification. Owner review must
also assess finding quality and the adequacy of these cases for the intended
scope; a five-case pass is not broad model qualification. The retained
`reviewer-qualification-005` record was used in the synthetic delivery above.

## Private admission and real issue delivery

On a fresh installation containing `enroll-propose`, discover the inputs for a
clean, separate public GitHub consumer without granting authority:

```sh
windknot enroll-propose https://github.com/owner/repo/issues/NUMBER \
  --repository-root /absolute/path/to/consumer --candidate FULL_ENGINE_COMMIT
```

The command checks the origin against the issue identity, retrieves the open
issue, inventories tracked baseline blobs and observes the local model digest.
It lists bounded root-level function candidates as scope options; these are
untrusted suggestions and do not establish that the issue fits a candidate.
Optionally pass `--scope-file /absolute/path/to/scope.json` with a proposed
existing literal-scope policy object. The command validates its schema, paths,
source bytes and symbol and returns a scope hash. A planner may prepare this
file, but a validated proposal is still not an approval or proof that the
proposed requirements and cases reflect the issue.
To assemble a capability proposal, also pass `--expected-tests NUMBER`,
`--review-qualification /absolute/path/to/review-qualified.json`,
`--docker /absolute/path/to/docker`, `--gitleaks /absolute/path/to/gitleaks`,
`--author-name NAME` and `--author-email EMAIL`. The output contains the
proposed registry documents, capability and exact hashes. This is inspection
data only; no registry, capability or owner policy is written by this command.
Instead of a scope file, supply `--scope-source example.py`, `--scope-symbol f`,
`--scope-test tests/test_regression.py`, `--requirement '...'`,
`--test-requirement '...'`, `--regression-args '[]'`,
`--regression-baseline '1'`, `--regression-expected '2'`, and
`--compatibility '[]'`. The regression and compatibility values are JSON
literals. Replace the examples with the actual, reviewed issue contract.
For nested scopes, repeat `--runtime-dependency scripts/name.py` for each
approved execution-only dependency; alternatively include a
`runtime_dependencies` list in the scope file. These dependencies are not
available for model edits or included in model prompts.

An owner may establish a narrow standing policy once, using a reviewed JSON
file and an explicit terminal approval:

```json
{
  "schema": 1,
  "repositories": ["owner/repo"],
  "engineering_scope": [{"source": "module.py", "symbol": "function"}],
  "model_roles": {"planner": "none", "engineer": "<64-char model digest>", "reviewer": "<64-char model digest>"},
  "execution_privileges": ["approved_verification", "local_commit"],
  "review_disclosure": "local_only",
  "resource_limits": {
    "max_expected_tests": 100,
    "max_inference_calls": 12,
    "max_generated_tokens": 24000,
    "max_elapsed_seconds": 780,
    "max_prompt_bytes": 14000
  }
}
```

Approve it with `windknot standing-policy-approve --candidate FULL_ENGINE_COMMIT
--standing-policy /absolute/path/policy.json`. The command displays and hashes
the policy, requires the existing exact interactive owner confirmation, and
pins the policy and its approval receipt. Subsequent `enroll-approve` commands
still rediscover and display their proposal, but skip the enrollment prompt only
when Python confirms the repository, exact source and symbol, engineer and
reviewer identities, local review disclosure, execution privileges and resource
limits fit the pinned policy. The mission receipt records the policy hash,
standing-policy approval receipt hash and mission-specific capability hash; it
does not claim an interactive mission approval. Policy evidence is copied into
the mission's hash-verified enrollment record.

New policies may opt into `verification_profiles` and `review_profiles`, with
the corresponding `trusted_host_docker_integration` and
`independent_cloud_review` entries in `execution_privileges`. A verification
entry is the complete approved verification object, including its inventory,
driver and image hashes, and must match the mission byte-for-byte after JSON
canonicalization. The supported Linux profiles bind the exact named
`LINUX_WINDOWS_SKIPS`; scoped verification also binds the existing trusted
host/Docker marker, symbol replacement control and stop-on-reject behavior.
Additional skips, changed inventories, drivers or profile fields do not match.
The only cloud review entry is the existing fresh Codex handoff with disclosure
of the approved issue, scope, candidate and verification. Cloud engineering,
planner authority, arbitrary shell, publication and integration beyond the
existing trusted host/Docker verifier remain unavailable. Policies without
these optional allowlists retain their previous behavior and grant none of
these additional permissions.

An exception to any bound uses the existing interactive enrollment approval.
Changing or replacing the standing policy requires its own explicit terminal
approval. Independent review, complete verification, final owner acceptance
and publication controls remain separate.

Without a matching standing policy, run `enroll-approve` from the trusted
operator's terminal as before. It displays the complete issue, scope, cases,
capability and hashes. Enter the exact requested approval phrase only after
inspection; an absent terminal or any other response denies. The command
rechecks the snapshot, issue, scope, baseline, tools and model before writing
the registry files, owner receipt and capability and updating the policy pin.
It refuses to replace a nonempty consumer capability or an existing enrolment
directory. A failure during installation can leave an inert partial enrolment;
preserve its files and inspect the policy and receipt before recovery. Do not
manually repin a partial proposal.

Approval trusts the local operating-system operator and terminal. It is not a
tamper-resistant boundary against arbitrary processes running under the same OS
identity. Planning and engineering agents are not given this command or a
terminal. Approval grants only the displayed implementation and local commit
permissions; integration, stable promotion and cloud escalation remain separate
owner actions.

The separate `python311-unittest-nested` verifier profile binds the import
root, module and source path as well as its driver and image hashes. Its
trusted driver checks the module's resolved origin before ordinary test
discovery. The existing `python311-unittest` driver remains unchanged.
Nested scope inputs still require explicit owner approval and the existing
source, test and path gates. For nested implementation and repair requests,
the model prompt contains the approved function and its module imports; other
approved inputs remain hash-checked but are not included in that prompt.
Nested literal scopes may explicitly list `runtime_dependencies` for focused
evaluation. Those files are not model inputs or editable scope: their paths and
hashes are bound to the approved clean Git baseline, checked again before the
isolated evaluator runs, and included in its snapshot evidence. They are
limited to 16 files, 4 MiB each and 16 MiB total, matching the repository
inventory bounds. The existing 32 KiB limit still applies to source and prompt
context. A changed or untracked dependency blocks admission.

The earlier Python 3.14 self-verification investigation downloaded an unapproved
Linux/amd64 Python 3.14.10 image by digest
`sha256:080b4f1282edb604b21e61dfca35d1d215ed6cd1c17ccfc34e6fadc4ee49`;
its presence is not verifier qualification or owner approval. The existing
Python 3.11 consumer profile remains unchanged.

The separate `python314-unittest-nested` candidate profile uses the pinned
Python 3.14 + Git image described below for ordinary repository verification;
focused literal evaluation continues to use the approved Python 3.11 image.
For a proposal, `--python314-inventory /absolute/path/to/inventory.json` accepts
an object with exactly `baseline` (the full consumer commit) and `test_ids`
(the sorted unique baseline unittest IDs). The generated regression ID is
added to the proposed inventory, and `--expected-tests` must equal the final
count. The approved profile binds the complete inventory, driver and both
images. Any missing, extra or skipped test blocks readiness by default. The
explicit `--allow-linux-windows-test-skips` proposal option selects a separate
profile that binds only the exact two Windows/OpenCode test identities and
their expected skip reasons on Linux. Owner approval remains required; no
Docker-dependent skip is permitted. The option requires both identities to be
in the supplied inventory. Before inference, an isolated inventory probe
checks the approved baseline test IDs and skips; its driver hash is part of the
proposed and approved profile. These Linux exclusions do not qualify Windows.

At source commit `3ffccde264ada643aed48bf276316c26fb3303e9`, an isolated
Python 3.14.10 discovery probe found 141 distinct tests, including 18 tests
conditionally skipped without the Docker slice, one Windows installer test and
one opt-in Windows/OpenCode test. Discovery did not run test methods and does
not constitute a passing suite. Exact identities and reasons are retained in
`<private-evidence-archive>`. The pinned base image has `timeout` but
no Git, Docker CLI or Gitleaks; repository verification needs a separately
pinned, qualified environment with the required trusted tools. Docker-dependent
tests could not run in that container without host access. No exclusion is
approved by this observation; the later trusted integration path is described above.

An exploratory local Python 3.14.10 and Git 2.47.3 image has ID
`sha256:f0280f6299789bf8b54c1917011c2fc408531897e58d1fddca3bcd08eb1e1699`.
In an unprivileged container with no network or mounts, a tree-matched checkout
of `e37c8d6746ade9b018aef1408d00a98613a0d0b6` ran 141 tests without failures,
with the same 20 tests skipped. The private `<private-evidence-archive>`
records setup failures and the exploratory run. The Dockerfile uses an
unfrozen Debian package repository, so rebuilding can produce different bytes.
This image and run do not approve exclusions or qualify the verifier profile.

### Historical preflight and superseded continuation

The following records the earlier preflight. Its instruction to require every
Docker test inside an isolated verifier is superseded by the scoped engineering
and trusted integration architecture above. Never mount the host Docker socket
into an engineering container; keep the executing runtime separate from the
development checkout, and retain separate delivery and integration decisions.

For the potential issue #7 argument-validation slice, inspect the current
issue and obtain explicit approval for one bounded scope and regression before
execution. `scripts/lite_opencode.py` imports nine other local modules in the
observed baseline; `scripts/lite_profiles.py` exceeds the 32 KiB prompt-input
limit. The approved execution-only dependency mechanism can bind such files
without adding them to the model prompt; the 32 KiB source/context limit remains
in force. Exact-candidate required integration evidence is still required before
a self-development delivery can be qualified.

At candidate `126c674b899be00b503528d6187a801eca263e3d`, a separate clean
consumer checkout and unapproved issue #7 proposal select only
`scripts/lite_opencode.py:valid_argument` and a new standalone regression. The
proposed capability hash is
`c3ed7fe6c977f6838eea4ab957c41f9d5e0a5f555b36dce64026e40fe06d8eea`.
It covers a partial argument-validation improvement, not all of issue #7.
The no-inference preflight observed 25 skips: 23 Docker-dependent tests and
the two explicitly proposed Linux/Windows exclusions. It blocked before any
engineering call because the Docker-dependent tests remain mandatory. No
capability was approved or installed. Private proposal and preflight evidence
are backed up under `<private-evidence-archive>`; its manifest preserves
the original paths and distinguishes the proposal from an approval.

The former recommendation to provision a VM or a separate Docker service is
withdrawn. Do not treat a preflight skip, a previous candidate's evidence, or
a Linux Windows-test exclusion as proof that the Docker tests passed.

For a local, explicitly synthetic requirement, omit the GitHub URL and pass
`--local-requirement /absolute/path/to/requirement.json` to `enroll-propose`
and `enroll-approve`. The file is a JSON object with exactly `title` and `body`.
The resulting `local:sha256:...` identity binds its exact bytes. Use that
identity as the issue argument to `run`, `run-status` and `resume`. The
approved capability pins the file path and hash, and changed bytes block
admission and execution. The local contract and synthetic qualification do not
claim to resolve an upstream issue.
Its JSON is a proposal, not an approved capability: review the complete issue,
scope, literal examples, test count, tool and reviewer identities, and author
before using the existing owner-controlled admission process. It does not write
registries, alter policy or grant commit authority. The proposed snapshot is
prepared in the managed candidate store; consumer files are not changed.

Use the existing schemas in [configuration](configuration.md). The owner must
provide the actual isolated target checkout, full target baseline, canonical
issue URL, exact requirements fingerprint, single approved scope and expected
repository test count. None was supplied or invented during Linux preparation.
Keep `github.json`, `roots.json`, `policies.json` and the reviewed qualification
under the private installation. Do not enroll an issue implicitly.

After the reviewed engine changes have a clean local commit:

```sh
WK_COMMIT=$(git rev-parse HEAD)
python3 -B - "$WK_COMMIT" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, 'scripts')
from windknot_store import Store
home = Path('/absolute/path/to/windknot-installation')
identity, snapshot = Store(home).prepare(Path.cwd(), 'candidate', sys.argv[1])
print('runtime:', identity['source_sha256'])
print('snapshot:', snapshot)
PY
```

Construct owner-reviewed `consumer.json` with version 1, that runtime hash, the
target baseline, approved engineer digest, the three absolute registry paths
and their exact-byte hashes, baseline inventory hash, verification profile,
tool paths/hashes above, local Docker endpoint, reviewer digest/qualification
path/hash, explicit author name and approved noreply email, and
`allow_local_commit: true`. Calculate the two contract hashes using the existing
functions (substitute the owner-approved target root and baseline):

```sh
python3 -B - /absolute/target/root FULL_TARGET_BASELINE <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, 'scripts')
import windknot_verification as v
from windknot_store import digest
print('baseline_inventory_sha256:', digest(v.consumer.encode({
    p: digest(b) for p, b in v.repository_files(Path(sys.argv[1]), sys.argv[2]).items()})))
print('driver_sha256:', digest(v.REPOSITORY_DRIVER))
print('image:', v.consumer.IMAGE)
PY
```

The verification kind is `python311-unittest`; `expected_tests` includes the new
ordinary regression. Hash registry/qualification files with `sha256sum` after
their final edits. Only after owner review, update `policy.json.consumer_sha256`
to the SHA-256 of the exact approved `consumer.json` bytes. Keep schema 1 and
the nonempty required check list. This pin is authorization, not a qualification
result. Changed inputs require renewed approval; do not recycle old pins.

Then these are the real delivery commands (the first and third may infer):

```sh
WK_RUNTIME=/absolute/path/to/windknot-installation
WK_ISSUE=https://github.com/OWNER/REPO/issues/NUMBER
python3 -B -E -s "$WK_RUNTIME/bin/windknot_runtime.py" run "$WK_ISSUE" \
  --candidate "$WK_COMMIT" --install-root "$WK_RUNTIME"
python3 -B -E -s "$WK_RUNTIME/bin/windknot_runtime.py" run-status "$WK_ISSUE" \
  --candidate "$WK_COMMIT" --install-root "$WK_RUNTIME"
python3 -B -E -s "$WK_RUNTIME/bin/windknot_runtime.py" resume "$WK_ISSUE" \
  --candidate "$WK_COMMIT" --install-root "$WK_RUNTIME"
```

`run-status` makes no inference or test calls. `READY_FOR_INTEGRATION` requires
the existing bound test, review, security and exact commit evidence. It grants
no integration, publication or stable promotion permission. Required Windows
checks remain blocked until separately qualified. No cloud dispatch is added;
the 20% cloud reserve must remain available in the owner's allowance tracking.
