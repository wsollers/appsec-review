---
title: "Runtime model profiles"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_dependency_intelligence", "job_independent_review_club", "job_inference_security_review", "job_model_connectivity", "job_owasp_control_assessment", "job_poc_generation", "job_post_build_security_assessment", "job_project_build", "job_review_intake", "job_target_analysis_plan"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Runtime model profiles

**Selection:** set `APPSEC_REVIEW_PROFILE=prod`, or use `--profile prod` on the stack and review
scripts (`-Profile prod` in PowerShell). The default is `dev`. The thirteen full-scale `copilot-*` profiles
(every `copilot-*` profile except `copilot-fast-triage`) use:

- per-call token limits of `800,000` input / `256,000` output in `copilot-dev`, `copilot-prod` and the six
  single-model profiles. The profiles with `neon` or `hybrid` in their name and `copilot-prod-opus-5.6` stay
  in the standard tier: `200,000` / `32,768` (`gemini-4-neon`, `gemini-4-hydrogen`, `claude-opus-5.6`),
  `200,000` / `64,000` (`claude-sonnet-5.5`) and `256,000` / `128,000` (`gpt-6.3-astra`)
- one call lasts at most `300-360s` in the `neon` and `hybrid` profiles, `480s` in `copilot-prod-opus-5.6`
  and `900-2,400s` in the others (see [shared timeouts](job-tuning.md#shared-timeouts))
- `7` review teams, and `"auto"` in `copilot-dev`. `dev` and `wsollers1-dev` have `3`, `prod` has `7`,
  the fast-triage profiles have `4`
- Independent Review Club teams: `6` in the `neon` and `hybrid` profiles and `copilot-prod-opus-5.6`,
  `"auto"` in `copilot-dev`, `4` in the other `copilot-*` profiles, `2` in `dev`, `prod` and `wsollers1-dev`
- the exploration lane, `1,000` active claims, `"all"` team packages, and aggregate AI budgets of
  `10,000,000,000` input / `1,000,000,000` output tokens

`wsollers1-dev` inherits the base configuration and sets WSOLLERS1's OWASP control-assessment turn
and token budgets while keeping `-dev` operational override eligibility; and `fast-triage` plus
`copilot-fast-triage` bound `job_inference_security_review` to 45 minutes (`2,700s`), `1,500` turns
and `50,000,000` aggregate tokens (`45M` input + `5M` output) with `job_independent_review_club`
disabled (`enabled = false`) and non-conflict judging disabled (`when = "conflict"`,
`r3_tiebreak_enabled = false`) while preserving distinct-model verification.
There are eighteen accepted names: `dev` (no file) and the seventeen files in `profiles/`. Nothing selects a production profile implicitly.
The stack's profile is the container default, set when its containers are created. `review-start
--profile` selects another profile of the same provider family for one run without a restart (see
[per-run profile and overlay](operator-scripts.md#per-run-profile-and-overlay)); switching between the
Claude and Copilot families needs a stack restart.

```bash
# stack: recreate the containers under prod (a plain restart afterwards keeps prod)
scripts/stack-restart.sh --profile prod
scripts/stack-start.sh --profile prod              # first start, or after stack-stop
scripts/stack-rebuild.sh --profile prod            # rebuild the image, then recreate

# review: --profile prod runs this review under prod, whatever the stack's default
scripts/review-start.sh --profile prod --target appsec-multi-vuln

# direct CLI and library
APPSEC_REVIEW_PROFILE=prod appsec-review start --target targets/appsec-multi-vuln
appsec-review --profile prod start --target targets/appsec-multi-vuln
```

```powershell
scripts/stack-restart.ps1 -Profile prod
scripts/stack-start.ps1 -Profile prod
scripts/stack-rebuild.ps1 -Profile prod
scripts/review-start.ps1 -Profile prod -Target appsec-multi-vuln

$env:APPSEC_REVIEW_PROFILE = "prod"; appsec-review start --target targets/appsec-multi-vuln
```

`load_config(path, profile="prod")` does the same in code. `--profile dev` (`-Profile dev`) returns a
prod stack to dev the same way.

## What the profiles are

| Profile | Source | Models | Limits |
| --- | --- | --- | --- |
| `dev` (default) | `appsec-review.toml` exactly as checked in | Haiku 5.5 for primary workers; Sonnet 5.5 for the inference verifier, the hunt planner and the source-only judgment; Sonnet 4.6 for the Lean proof writer; all through Claude CLI | development limits in the base file |
| `prod` | `profiles/prod.toml` merged over `appsec-review.toml` | `claude-fable-5-2` through Claude CLI for discovery, planning, OWASP, PoC and `strong` judging; `claude-sonnet-5-5` (`blue`) for `blue_team_refuter`; `claude-opus-5-5` (`verifier`) for `independent_verifier` | large token limits and budgets; distinct-model verification (`ship_blocking` and chain `weakest_link_verifier` eligible) |
| `fast-triage` | [`profiles/fast-triage.toml`](../../profiles/fast-triage.toml) merged over `appsec-review.toml` | `claude-fable-5-2` discovery/writer/judge, `claude-sonnet-5-5` `blue_team_refuter`/reviewers, and `claude-opus-5-5` `independent_verifier` through Claude CLI | fast 45-minute (`2,700s`), `1,500`-turn, `50M`-token (`45M` in / `5M` out) inference ceiling, `4` teams, `40` packages, `job_independent_review_club` disabled (`enabled = false`), `when = "conflict"` (`r3_tiebreak_enabled = false`) |
| `copilot-dev` | `profiles/copilot-dev.toml` merged over `appsec-review.toml` | Haiku 5.5 through Copilot for overridden profiles; inherited inference `planner` and `verifier` still use Claude CLI/Sonnet | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-1800s`; `200k`/`64k` club), exploration, review teams, club teams and club calls all `"auto"`, `"all"` packages and `10B`/`1B` aggregate AI budgets; not an entirely Copilot-resolved configuration |
| `copilot-dev-astra-6.2` | [`profiles/copilot-dev-astra-6.2.toml`](../../profiles/copilot-dev-astra-6.2.toml) merged over `appsec-review.toml` | `copilot-sdk` / `gpt-6.2-astra` / `high` for every configured model slot | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-1800s`; `400k`/`128k` club), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-dev-gemini` | [`profiles/copilot-dev-gemini.toml`](../../profiles/copilot-dev-gemini.toml) merged over `appsec-review.toml` | `copilot-sdk` / `gemini-4-carbon` / `high` for every configured model slot | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-1800s`; `400k`/`128k` club), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-dev-opus-5.5` | [`profiles/copilot-dev-opus-5.5.toml`](../../profiles/copilot-dev-opus-5.5.toml) merged over `appsec-review.toml` | `copilot-sdk` / `claude-opus-5.5` / `high` for every configured model slot | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-1800s`), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-prod` | `profiles/copilot-prod.toml` merged over `appsec-review.toml` | Copilot Sonnet 5.5 primary workers and Opus 5.5 `strong` verifier/judge; inherited inference `planner` and `verifier` still use Claude CLI/Sonnet | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-2400s`), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-carbon-prod` | `profiles/copilot-carbon-prod.toml` merged over `appsec-review.toml` | Gemini 4 Carbon through Copilot (`gemini-4-carbon`) at `high` reasoning across all jobs and roles, including `strong` | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-2400s`), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-prod-astra-6.2` | `profiles/copilot-prod-astra-6.2.toml` merged over `appsec-review.toml` | GPT 6.2 Astra through Copilot (`gpt-6.2-astra`) at `high` reasoning across all jobs and roles, including `strong` | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-2400s`), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-prod-opus-5.5` | `profiles/copilot-prod-opus-5.5.toml` merged over `appsec-review.toml` | Claude Opus 5.5 through Copilot (`claude-opus-5.5`) at `high` reasoning across all jobs and roles, including `strong` | prod-like per-call token/timeout/turn limits (`800k`/`256k`, `900-2400s`), exploration, `7` teams, `"all"` packages and `10B`/`1B` aggregate AI budgets |
| `copilot-prod-opus-5.6` | [`profiles/copilot-prod-opus-5.6.toml`](../../profiles/copilot-prod-opus-5.6.toml) merged over `appsec-review.toml` | Controlled production counterpart to `copilot-prod-neon-hydrogen`: `claude-opus-5.6` through Copilot across every primary, analytical, reviewer, Club, PoC, remediation, and Lean role (`high` on analytical/adversarial/verifier/judge/reviewer/PoC/Lean; `medium` on build, OWASP `direct` worker, triage, hunt `planner`, Club `fast`, and remediation writer; `<=200k` in / `32,768` out, `480s`) with `gemini-4-hydrogen` (`high`) on `models.fallback` for timeouts and the [refusal list](#when-a-copilot-model-refuses) for refused requests | `max_attempts = 3`, `require_distinct_model_for_ship_blocking = false`, `7` review teams, `6` club teams (`max_concurrent_inflight_calls = 12`, 100% allocated to `claude-opus-5.6`), `max_reanalysis_bounces = 1`, Lean `max_candidates = 300`, `"all"` packages, `10B` in / `1B` out (`page_size = 25`) budgets |
| `copilot-prod-neon` | [`profiles/copilot-prod-neon.toml`](../../profiles/copilot-prod-neon.toml) merged over `appsec-review.toml` | Tri-family Copilot production profile: `gemini-4-neon` (`high` on discovery, `inside_out`, reconciliation, conflict-gated `adjudication_judge` with `r3_tiebreak_enabled = true`, and PoC; `medium` on hunt `planner`, OWASP `direct` assessment with `800`-line bounds, and remediation writing; `<=200k` in / `32,768` out, `300-360s`, 3-tier timeout ladder with `gemini-4-hydrogen` `high` on Attempt 3); `claude-opus-5.6` and `gemini-4-neon` (`high`, `<=200k` in / `64,000` out) as the [two independent verifiers](inference-security-review.md#two-independent-verifiers) of every claim, and `claude-opus-5.6` as the second verifier of failed OWASP controls; `gpt-6.3-astra` (`high`, `<=256k` in / `128k` out, `300-360s`) on target/build planning, post-build, SCA, triage, Club Turn-0 framing & `outside_in`, Blue falsification, and remediation/OWASP review | tight per-call timeouts (`300-360s`, `1200s` club workers), `selective_followup_enabled = true`, `max_reanalysis_bounces = 2` (ISR + Club), consolidated `red_output` (`196,608` bytes, `16` proposals, `128` obligations), `max_concurrent_inflight_calls = 14`, exploration, `7` review teams (`6` club teams), `"all"` packages and `10B` in / `1B` out (`page_size = 100`) budgets |
| `copilot-prod-neon-hydrogen` | [`profiles/copilot-prod-neon-hydrogen.toml`](../../profiles/copilot-prod-neon-hydrogen.toml) merged over `appsec-review.toml` | Astra-free Copilot production profile: `gemini-4-hydrogen` (`high`) on the blinded `independent_verifier` and the OWASP reviewer, so that verification runs on another model; `gemini-4-neon` on every other AI-calling role (`high` on discovery, `inside_out`, reconciliation, Blue, conflict-gated `adjudication_judge`, remediation reviewer, target planning, post-build, SCA, and PoC; `medium` on build repair, OWASP `direct` worker, Club `outside_in`, triage, hunt `planner`, and remediation writer; `<=200k` in / `32,768` out, `300-360s`) with automatic `gemini-4-hydrogen` (`high`) failover on Attempt-3 deliberation timeouts (`models.fallback = gemini-4-hydrogen` verified at intake preflight) and the [refusal list](#when-a-copilot-model-refuses) for refused requests | `max_attempts = 3` (inference review and PoC; `retries = 2` on the 5 single-model jobs), `require_distinct_model_for_ship_blocking = true`, `7` review teams, `6` club teams (`max_concurrent_inflight_calls = 12`, 100% allocated to `gemini-4-neon`), `max_reanalysis_bounces = 1`, Lean `max_candidates = 300`, `"all"` packages, `10B` in / `1B` out (`page_size = 25`) budgets |
| `copilot-prod-neon-no-build` | [`profiles/copilot-prod-neon-no-build.toml`](../../profiles/copilot-prod-neon-no-build.toml) merged over `appsec-review.toml` | Controlled source-only A/B counterpart to `copilot-prod-neon` (`[build_capture] mode = "disabled"`, equivalent to `--profile copilot-prod-neon --no-build`) | Identical model routing, limits, team capacity and budgets to `copilot-prod-neon`, with target builds, compiler-artifact collection, sanitizer rebuilds and build-mode CodeQL policy-disabled (`SKIPPED_POLICY`) while source-only scanners and source-mode CodeQL run unchanged |
| `copilot-prod-hybrid` | [`profiles/copilot-prod-hybrid.toml`](../../profiles/copilot-prod-hybrid.toml) merged over `appsec-review.toml` | Tri-family Copilot production alias sharing the same `gemini-4-neon` + `claude-sonnet-5.5` (`independent_verifier`) + `gpt-6.3-astra` routing and Hydrogen rescue behavior as `copilot-prod-neon` | identical timeouts (`300-360s`), `red_output`, `selective_followup_enabled = true`, `max_reanalysis_bounces = 2`, `14` club inflight, `7` review / `6` club teams, `"all"` packages and `10B` in / `1B` out (`page_size = 100`) budgets |
| `copilot-fast-triage` | [`profiles/copilot-fast-triage.toml`](../../profiles/copilot-fast-triage.toml) merged over `appsec-review.toml` | Role-specialized Copilot fast-triage hybrid: `gemini-4-carbon` on discovery, OWASP worker, PoC/remediation writing and conflict-gated `adjudication_judge` (`when = "conflict"`, `r3_tiebreak_enabled = false`); distinct `gpt-6.3-astra` on planning, build, post-build, SCA, triage, `blue_team_refuter`, `independent_verifier` (`ship_blocking` eligible), and blinded review | fast 45-minute (`2,700s`), `1,500`-turn, `50M`-token (`45M` in / `5M` out) inference ceiling, `4` teams, `40` packages, `exploration_enabled = false`, `selective_followup_enabled = false`, `max_reanalysis_bounces = 0`, `job_independent_review_club` disabled (`enabled = false`) |
| `wsollers1-dev` | [`profiles/wsollers1-dev.toml`](../../profiles/wsollers1-dev.toml) merged over `appsec-review.toml` | inherits base `appsec-review.toml` providers, models and reasoning | WSOLLERS1 OWASP assessment overrides (`max_turns = 8`, `64000` input / `8000` output tokens on `model` and `models.reviewer`); `-dev` development-override eligible |

## Reusable Copilot development comparisons

Select the exact profile name, including the dots in `copilot-dev-astra-6.2` and `copilot-dev-opus-5.5`.
Comparisons can select Astra, Gemini or Opus 5.5 explicitly without changing the
binding files. Unattended jobs and CLI commands do not prompt for a model. There is no aliasing,
fallback or Claude CLI routing in any of the three uniform comparison profiles.

All three files override all configured model slots, not just inference discovery: target planning,
post-build assessment, dependency intelligence, OWASP worker and nested reviewer, project-build
model, inference `default`/`triage`/`first_check`/`third_look`/`planner`/`verifier`, PoC writer and remediation writer/reviewer.
`copilot-dev` runs inference `first_check` on `gemini-4-hydrogen` and continues with `claude-haiku-5.5` when that can't
be reached. In every other profile it stays on Haiku (`claude-haiku-5.5` through `copilot-sdk` in the `copilot-*`
files). In a uniform profile the
first check costs correspondingly more: one call for every ten leads in scope, and the
[score before vetting](../architecture/inference-security-review.md#score-before-vetting) uses the same profile. Except in a uniform
profile, the first check keeps the base limits (128000 input and 32000 output tokens), not the per-call limits below.
The base has no optional `strong` profile; these comparisons do not introduce one or remap roles.
The actual resolved `configured_models` inventory is checked in offline regressions.

These eight `copilot-*` profiles (`copilot-dev`, `copilot-dev-astra-6.2`, `copilot-dev-gemini`,
`copilot-dev-opus-5.5`, `copilot-prod`, `copilot-carbon-prod`, `copilot-prod-astra-6.2` and `copilot-prod-opus-5.5`) share prod-like per-call limits
(`max_input_tokens = 800000`, `max_output_tokens = 256000`, `timeout_seconds = 900..2400`,
OWASP `max_turns = 8`, inference `default.max_turns = 16`, `verifier.max_turns = 6`,
`planner.max_turns = 2`, `triage.max_turns = 1`, PoC and remediation `writer.max_turns = 6`,
remediation `reviewer.max_turns = 2`), exploration (`exploration_enabled = true`,
`exploration_reserve = 20`), `review_teams = 7` (`"auto"` in `copilot-dev`), `max_active_claims = 1000`, and these
aggregate inference-review totals (`"all"` follows the queued work and never ends the stage):

| Budget | `dev` and `copilot-dev` | The other full-scale `copilot-*` profiles |
| --- | --- | --- |
| `max_input_tokens` | `"all"` | 10,000,000,000 |
| `max_output_tokens` | `"all"` | 1,000,000,000 |
| `max_model_turns` | `"all"` | 100,000 |
| `max_retrieval_queries` | `"all"` | 400,000 |
| `budget_team_packages` | 200 in `dev`, `"all"` in `copilot-dev` | `"all"` |
| `timeout_seconds` | 0 (no cap on the total time) | 0 (no cap on the total time) |

**Output limit of Opus:** Claude Opus 5.5 and 5.6 always get 32,000 output tokens per reply, whatever
`max_output_tokens` says, because the Copilot runtime fixes the value. `copilot-dev-opus-5.5` and
`copilot-prod-opus-5.5` configure 256,000, as do the Opus roles of `copilot-prod`, and the prompt names
that number to the model. The call receipt records both values in `model_limits`. A reply that reaches the
limit ends as `truncated_output` unless its parts certainly fit together; see
[bounded worker execution](../architecture/bounded-worker-execution.md).

These are ceilings, not targets. Host resource pools, role assignments (except `strong` on
`copilot-prod` and `copilot-carbon-prod`) and assurance/citation policies stay intact. Non-Copilot
`dev` and `prod` are unchanged. Old `copilot-dev` and `copilot-prod` keep their inherited Claude
`planner`/`verifier` slots as the known [T-5270](../TODO.md) limitation.

**Independent Review Club team counts and benchmark parity:** `copilot-prod-hybrid`, the three
`copilot-prod-neon*` profiles and `copilot-prod-opus-5.6` set
`[jobs.job_independent_review_club.settings] teams = 6` (`25` logical participants). `copilot-prod`,
`copilot-carbon-prod`, `copilot-prod-astra-6.2`, `copilot-prod-opus-5.5` and the three uniform comparison
profiles set `teams = 4` (`17` logical participants). `copilot-dev` sets `"auto"`.
`appsec-review.toml` (`dev`), `profiles/prod.toml`, and `profiles/wsollers1-dev.toml` set
`teams = 2` (`9` logical participants). The three uniform Copilot comparison profiles share
`teams = 4` and matching club budgets so model-family comparisons among them run at equal
capacity. Comparing profiles with different `teams` (`6` vs `4` vs `2`) compares
**deployment profiles** rather than model quality alone; freeze initial benchmark settings and
align `teams` and budgets when evaluating model families (see
[`independent-review-club.md`](independent-review-club.md)).

Uniform-model comparison is **not independent-model confirmation**. All three uniform comparison profiles preserve
`verification.require_distinct_model_for_ship_blocking = true`: the resolved settings warn,
otherwise confirmed ship-blocking candidates stay `ship_blocking_pending_distinct_verification`,
and a chain verifier requiring a distinct model cannot launch. Fresh blinded roles and resolving
citations are still required; they do not supply model distinctness.

For an explicitly authorized comparison, after the integration owner reloads signed mounted
sources with no active run and the dedicated account/catalog is ready:

```bash
# Reuse the existing verified Copilot tooling image; no image rebuild for profile changes.
scripts/stack-restart.sh --code-location-only --profile copilot-dev-astra-6.2
scripts/review-start.sh --profile copilot-dev-astra-6.2 --target appsec-review-smoke-cpp
# Later, separately authorized comparisons on the same Copilot stack:
scripts/review-start.sh --profile copilot-dev-gemini --target appsec-review-smoke-cpp
scripts/review-start.sh --profile copilot-dev-opus-5.5 --target appsec-review-smoke-cpp
```

PowerShell takes `-Profile copilot-dev-astra-6.2`, `-Profile copilot-dev-gemini` or `-Profile copilot-dev-opus-5.5` on the same
stack/review wrappers. The direct CLI takes `appsec-review --profile NAME ...`, and the library
takes `load_config(path, profile=NAME)`. A per-run switch within Copilot needs no image or login
change. Record a separate run/contract for each comparison: profile bytes and resolved settings
are hash-pinned and immutable for an existing run. Offline tests do not establish live catalog,
reasoning support, throughput or review quality.

## Copilot production

Each profile is merged over the base, not over another profile. `prod` and `copilot-prod` no
longer have full model/limit parity: `prod` selects Fable and overrides the hunt planner; the
older `copilot-dev`/`copilot-prod` overlays do not override the base `planner` or `verifier`.
The planner is enabled, and the development independent verifier uses that inherited profile;
`copilot-prod` binds its independent verifier to `strong` instead. The Copilot account/catalog check
refuses a configuration containing any non-Copilot model before contacting the catalog.
Inspect the resolved configuration
and arrange any required provider readiness explicitly; do not infer a fallback or silently
substitute a model. `copilot-carbon-prod` and the three uniform comparison profiles explicitly override
all these model profiles. Non-Copilot `dev` and `wsollers1-dev` retain finite package caps (`200`).

In `copilot-prod`, the independent verifier and adjudication judge use `strong` (`claude-opus-5.5`); primary workers
use `claude-sonnet-5.5`, preserving distinct-model verification. `copilot-dev` sets no total for
the inference review. The other full-scale `copilot-*` profiles stop at 100,000 model turns, 10,000,000,000 input tokens,
1,000,000,000 output tokens or 400,000 retrieval queries, with no cap on the total time. These are limits, not consumption targets.

`prod` and the thirteen full-scale `copilot-*` profiles set `budgets.budget_team_packages = "all"` and
`rounds.max_active_claims = 1000`. There is no package-count budget; `max_active_claims` only limits how many
claims a lane holds open at a time and refuses none. Every package of both lanes is launched, highest risk
first. This does not guarantee completion: explicit token, turn and query totals, the per-cell limits and the
stall clock remain in force, and what they leave out is recorded as a gap. `dev` and `wsollers1-dev` keep the
200-package ceiling, divided between the lanes by fair share, and hold up to 10,000 claims open. The fast-triage profiles
have 40 packages and 200 claims. Existing runs retain their frozen settings; changing these profiles does not
alter historical runs.

Use the dedicated login below, verify the authenticated account and enabled exact model IDs,
and verify reasoning and transport limit support before launching. Catalog verification is not
an inference smoke test or proof of production-limit enforcement. Only a refusal moves a request to
another model; see [When a Copilot model refuses](#when-a-copilot-model-refuses).
After all existing Dagster runs are terminal and image pins pass:

```bash
# This fully Copilot-bound production profile passes the all-provider guard:
APPSEC_REVIEW_PROFILE=copilot-carbon-prod .venv/bin/python -c \
  "from appsec_review.inference.copilot_sdk import verify; print(verify())"
scripts/stack-restart.sh --code-location-only --profile copilot-carbon-prod
scripts/review-start.sh --profile copilot-carbon-prod --target appsec-multi-vuln
```

PowerShell uses `-Profile copilot-carbon-prod` on the corresponding scripts. Rebuild only when the image's
dependencies, SDK/runtime or verifier need changing; profile TOML is mounted source, not an
image payload. All Copilot-backed profiles use the same Copilot image
tag and overlay; changing profiles does not change the login or borrow Git credentials.

## When a Copilot model refuses

Some models refuse security questions that others answer. A refused request goes to the next model of
this list in [`appsec-review.toml`](../../appsec-review.toml), until one answers:

```toml
[inference]
refusal_fallback_models = ["gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5"]
```

| Question | Answer |
| --- | --- |
| Which calls | Every model call of a review job that uses `copilot-sdk`. Other providers keep their behavior, and nothing is sent to a provider that the run doesn't use. |
| What starts it | Only a refusal: a content-filter error, a reply that says the model won't answer, or a JSON answer whose text says nothing except that the work was declined or not done. Citations don't change that, because a refusal can cite what it was given. An answer that names code, a reason or missing evidence is never a refusal, even if its result is `unresolved`. Timeouts, invalid answers and other errors take their usual path, including the Gemini steps after a timeout. |
| Part of a reply | A reply with separate answers counts as refused only if all of them are. Otherwise the good ones are kept. In the OWASP assessment the refused ones go to the next model ([verification](job_owasp_control_assessment.md#verification)). Lead triage, the first check and the pre-vetting score ask for them again. The club asks once more and records a claim that no round really challenged as a [gap](independent-review-club.md#refused-challenges). |
| Checks of a claim | For a refuter or a verifier, the models that wrote the claim move to the end of the list, so another configured model is asked first. |
| What is sent | The same request. Only the model changes. A reasoning level that the next model doesn't have becomes its next lower one, and its token limits can only make the request's limits smaller. |
| How often | One call per model, without the model that refused. These calls don't use up the job's own attempts (`max_attempts`). They do count in its token budget, its cost and its deadline, so either can end the list early. |
| After an answer | The answering model keeps the rest of that conversation, for example the next turns of a review cell. A new cell starts with the configured model again. |
| A malformed answer | It counts as an answer. The job asks the same model to correct it, as it would the configured model. |
| No model answers | The same gap as without the list. It names each model that refused, and each that failed for another reason. |

**In a run:** each record of an answer has `refusal_fallback` with the requested model, the answering
model and the models that refused. The event `MODEL_REFUSAL_FALLBACK` and the metrics count this per job
([telemetry](../architecture/telemetry.md)). Stored answers and recordings stay separate per model.
Rules that need two different models compare the models that answered. If every other model refuses too, a check can
still end up on the author's model. A verifier's result then doesn't count as confirmed by a different model. A refuter's
answer is kept, with the gap `blue_challenge_not_independent`.

**Before a run:** `job_review_intake` checks that the account can use the listed models. A missing one is
a gap, not a reason to block the review; at a refusal it is skipped.

**Switch it off** with `refusal_fallback_models = []`, in `appsec-review.toml` or in a profile. Do this
for a comparison of models, where an answer from another model would distort the result.

The second model that some jobs try after a timeout (the club's reconciliation, the OWASP assessment)
doesn't get requests that a Copilot model refused.

## Conversations and the prompt cache

A review cell asks its model several times, and every request states the whole conversation. Providers charge much
less for text they have just seen, but only if the new request begins with exactly the same bytes. A new Copilot
session per turn never does. So the adapter reopens the session of the turn before and sends only what changed:
the new transcript entries and the changed fields.

| Question | Answer |
| --- | --- |
| Which calls | Every `copilot-sdk` conversation of more than one turn, for all jobs and models. |
| What the model gets | The first request in full, its own answers, and one message per later turn with the changes. Applied in order, the messages give exactly the request that would otherwise be sent; the adapter checks this before each turn. |
| When a turn is sent in full again | The first turn; the first live turn after recorded answers; after a timeout, a failure or a refusal; for another model or reasoning level; when earlier text changed; when the session would pass 75% of the input limit. |
| An invalid answer | The repair request follows it in the same session. The turn after the repair continues from before the invalid answer. |
| What stays between turns | A copy of the session history in the memory of the worker. The session itself is closed and its files are removed after every turn. Cells never share one. |
| Near the input limit | The runtime counts tokens differently from the provider, and at its own limit it removes or summarises the oldest messages. The larger of the two counts, plus the last answer and the new message, must therefore stay under 75% of the limit. If the runtime reports no count, the next turn is sent in full. |
| If the runtime still removes messages | The answer is dropped and never recorded, its tokens are counted, and the turn is sent again in full. A full request that the runtime shortens fails as `model_token_cap`, like any request that is too long. |
| If the runtime still summarises | The summary is a model call without a usage report. The usage of the call is marked `incomplete_provider_usage`, the budget keeps the full reservation as possible extra cost, and the next turn is sent in full. |
| Recordings | Unchanged: they hold the whole request, so earlier recordings stay valid. |
| Receipts | They hold the whole request too. `transport`, which is not part of the request hash, says how it was sent. |

**In a run:** `cache_tokens` of a receipt is what was read from the cache, `cache_write_tokens` what was written.
From the second turn on, most of the input should be read, until the conversation passes 75% of the input limit: from
there every turn pays the full price. So does a turn that waits some minutes, because the cache expires.

**Switch it off** with `continue_copilot_sessions = false` under `[inference]`, in `appsec-review.toml` or in a
profile. Every turn is then sent in full in a new session. A change at a restart counts for the attempts that the
restart starts.

## Copilot with a separate GitHub identity

The optional `copilot-sdk` transport uses `github-copilot-sdk==1.0.25` and its checksum-verified
pinned runtime. Git and `gh` keep their existing account. Workers use a **separate** Copilot login;
they never use `gh auth token`, `GH_TOKEN`, `GITHUB_TOKEN`, or `COPILOT_GITHUB_TOKEN`. Those
ambient token variables are removed from the worker runtime environment.

From the checkout's own virtual environment on Linux/WSL:

```bash
python -m pip install -e '.[test,dagster,copilot]'
python -m copilot download-runtime
# Install Copilot CLI using https://docs.github.com/copilot/how-tos/copilot-cli/install-copilot-cli.
env -u GH_TOKEN -u GITHUB_TOKEN -u COPILOT_GITHUB_TOKEN \
  COPILOT_HOME="$HOME/.config/appsec-review/copilot" copilot login --device-code
# Authorize with the account whose Copilot subscription should run the jobs, not the Git account.
APPSEC_REVIEW_PROFILE=copilot-dev-astra-6.2 python -c \
  "from appsec_review.inference.copilot_sdk import verify; print(verify())"
```

`APPSEC_COPILOT_HOME` can select another dedicated login directory. It is a host path, never a
token. Keep it outside the repository. On Windows, set `COPILOT_HOME` to that same dedicated
directory for `copilot login`, with the three ambient token variables unset. The normal Git
credential helper and GitHub CLI configuration are not changed.

The check above authenticates and checks the model catalog, without starting a review or making
an inference request. Missing login, missing SDK/runtime, disabled models, unavailable exact model
IDs fail explicitly; reasoning support must also be verified and is checked when sending a
model request. There is no other account to fall back to, and only a
[refusal](#when-a-copilot-model-refuses) moves a request to another model.
Copilot's Haiku ID is dotted (`claude-haiku-5.5`); Claude CLI's is `claude-haiku-5-5`.
The inherited profiles described above are separate selections. Do not change to a different
model merely to pass preflight.

Workers run in SDK `empty` mode with a temporary working directory, no tools, no MCP servers,
no skills, no extensions, no repository/user instruction discovery, and no file hooks or host Git
operations. Only application-supplied bounded prompts reach the model (compacted and reconstituted
losslessly in Python by `WireCodec` across OWASP, lead triage, post-build assessment, and
remediation). One process-wide pool reuses warm `CopilotClient` processes across dispatches,
threads and stages; `worker_scope()` only marks a worker's scope and closes no client. This works alongside microsecond `JobBudget` lock discipline, while `config/loader.py` enforces
fail-closed startup guards on profile token/turn budgets and inflight ceilings. Session-store persistence
and infinite-session compaction are disabled, and each `create_session` call immediately registers
and tears down its ephemeral `session-state` directory on exit while preserving any exception raised
by `session.__aexit__`. `_copilot_worker.py` runs the persistent SDK client loop of each pooled client,
reaps child process groups cleanly on shutdown/rotation, and
uses an independent bounded grace timeout when cancelling leaked tasks after `stack.aclose()`
exhausts the call `deadline`, preventing hung teardown from wedging the worker thread. The transport
records usage (including per-subcall `peak_input_tokens` and `peak_output_tokens`) and verifies the
returned model identity; on retry after a Gemini deliberation timeout or retryable session error,
`execution.py` steps reasoning down (`high`/`xhigh`/`max` -> `medium`). A top-level `policy_blocked` warning or
session error classified as `content_filter` rejects that turn without retry, even if the SDK
later supplies a valid assistant reply or reports a transient transport failure.

**Rejected Copilot routing.** A completed dispatch with one unambiguous, different model ID
is rejected before the answer is parsed. `MODEL_SERVED_DOWNGRADED` correlates the requested and
reported IDs with the failed execution receipt by invocation ID; the name does not establish
relative model capability. Missing or conflicting identities are errors, not substitutions.
If the upstream rejects the prompt before generation with a smaller-than-expected budget and
the adapter returns that failure, `MODEL_PROMPT_BUDGET_REJECTED` records the enforced and
expected limits instead. Existing adapter retry limits still apply; first-error mode does not retry. The
served model stays unknown: a 128,000-token cap is not a model ID. Neither notification is an
additional dispatch or charge.

For a rejected review cell or model-assisted unit, `observe_inference_exception` writes the exact
private (`0600`) wire prompt and routing/prompt-budget metadata under
`runs/<run-id>/data/logs/copilot-routing-rejections/`. Outside `first_error` fail-stop admission,
the attempt's `gaps.jsonl` records a non-retryable `producer_reported_gap` naming the reason (for
example, `served_model_mismatch` or `unrequested_prompt_budget`) and linking the failed cell
receipt, and the owning lane or job finishes `COMPLETED_WITH_GAPS` without aborting unaffected
cells. Its turn identifies the model-execution receipt by invocation ID, and there is no accepted
answer, outer retry turn, or finding from that reply. With first-error admission, the call stays
`CANCELLED`, the gap code is `producer_failed`, and the cell records both `run_stopped` and the
routing reason.

**Remediation of confirmed findings.** In an ordinary run bound to the frozen `copilot-dev`
profile, the remediation writer (`assess.propose`) and independent patch reviewer
(`assess.validate`) end only the affected cell on a confirmed substitution. Look up
`served_model_mismatch` in the candidate summary: the gap names the cell and invocation, and
the writer or semantic-review receipt links the immutable dispatch receipt. A rejected writer
has no plan for validation. A rejected reviewer leaves the assessment inconclusive and the
build check unperformed. The next independent finding may proceed. The original candidate
count is retained and the existing job publication reports `COMPLETED_WITH_GAPS`.

The named disposition is not enabled by a provider or model name, a production profile
(including `copilot-prod-opus-5.5`), a uniform-model comparison profile, or recording/replay.
In ordinary remediation these modes retain their prior failed-answer handling; none accepts
the wrong reply. Replaying a recorded rejection is not a new provider observation: use the
original dispatch receipt for the reported identity or prompt limit. First-error admission
still stops the run, even on `copilot-dev`.
Autonomous review teams, hunts, chains, PoC writers and model-assisted jobs isolate a
non-fail-stop `CopilotRoutingError` to the affected cell or unit as a non-retryable gap
(`COMPLETED_WITH_GAPS`) without reusing the remediation candidate-summary schema. Unexecuted or
routing-rejected work is a named coverage gap, never negative evidence.

For Dagster, run bootstrap after the separate login, then select `copilot-dev-astra-6.2`,
`copilot-dev-gemini` or `copilot-dev-opus-5.5` (or explicitly
`copilot-prod` / `copilot-carbon-prod` for production) for every lifecycle
command (or save only `APPSEC_REVIEW_PROFILE=copilot-dev-astra-6.2` in the ignored deployment `.env`):

```bash
python deploy/dagster/bin/bootstrap.py
APPSEC_REVIEW_PROFILE=copilot-dev-astra-6.2 python deploy/dagster/bin/lifecycle.py build
APPSEC_REVIEW_PROFILE=copilot-dev-astra-6.2 python deploy/dagster/bin/smoke.py --platform wsl --mode config
scripts/stack-start.sh --profile copilot-dev-astra-6.2
```

The profile selects `compose.copilot.yaml` and the separate `<platform>-copilot` image tag. Only
the code location mounts the dedicated Copilot login, writable for token refresh; no credential
is copied into the image or repository. The SDK runtime is installed at image build time, never
downloaded during review inference. Claude authentication and Claude bind paths are not required.
As with every stack start, the daemon may run enabled schedules; do not start it during an
environment-only task that prohibits metadata refreshes.

`profiles/prod.toml` is a configuration layer. It is deep-merged over the base file before
validation, so the normal typed validation checks the result (an unknown model profile for a role,
a missing key in a new profile and so on fail there). It is hashed as its own layer, listed in
`AppConfig.layers` after the base file and before the capacity overlay, and frozen with its whole
content in the run's `resolved.json` as `configuration_profile = {name, path, sha256, keys}`.
Every run records `configuration_profile`; a `dev` run records name `dev` with no file.

For a new CLI `start` or an unconfigured local deployment on WSOLLERS1, `wsollers1-dev`
raises the OWASP assessor and reviewer to 64,000 input tokens, 8,000 output tokens and
eight turns. It inherits the base models and reasoning. Explicit profiles (including `dev`)
take precedence. Hall 5000, Zarathustra and unrecognized hosts retain the existing default;
the capacity overlay controls resources, not model budgets.

A profile file may set only the keys below. Anything else, a wrong type or an empty table is
rejected with a message that names the key. Where a limit takes a time class by name, for example
`timeout_seconds = "quick_model"`, a profile may use the name too.

| Table | Allowed keys |
| --- | --- |
| `timeouts` | every [shared timeout](job-tuning.md#shared-timeouts) |
| `capacity` | every `[capacity]` key of `appsec-review.toml` |
| `inference` | `refusal_fallback_models`, `continue_copilot_sessions`, `provider_wait_seconds` |
| `turn_limits` | `min_requests_per_turn`, `max_requests_per_turn`, `max_window_lines`, `response_remediation_attempts` |
| `build_capture` | `mode` |
| `jobs.job_source_only_judgment.settings` | `enabled`, `parallel_findings` (a number or `"auto"`), `finding_timeout_seconds`, and the review model keys below for `models.default` |
| `jobs.job_lean_finding_verification.settings` | `enabled`, `max_candidates` (a number or `"all"`), `max_excerpt_lines`, `formulation_workers` (a number or `"auto"`), `retry`, and the review model keys below for `models.<profile>` |
| `jobs.job_lean_formalization.settings`, `jobs.job_cbmc_analysis.settings` | `enabled` |
| `jobs.<job>.settings.model` for `job_target_analysis_plan`, `job_project_build`, `job_post_build_security_assessment`, `job_dependency_intelligence`, `job_owasp_control_assessment` | `provider`, `model`, `reasoning`, `max_input_tokens`, `max_output_tokens`, `timeout_seconds`, `retries` |
| `jobs.job_owasp_control_assessment.settings` | `max_turns`, `max_queries`, `max_source_lines`, `max_evidence_per_component`, `max_subjects_per_control`, `max_batch_size`, `max_obligations_per_batch`, `max_obligations_per_part`, `review_flow` (`staged` or `direct`, shared by assessor and blinded reviewer), `failure_verifier_profile` |
| `jobs.job_owasp_control_assessment.settings.models.reviewer` and the profile named by `failure_verifier_profile` (which may be missing from the base) | `provider`, `model`, `reasoning`, `max_input_tokens`, `max_output_tokens`, `timeout_seconds`, `retries` |
| `jobs.job_inference_security_review.settings.models.<profile>` (created or updated) | `provider`, `model`, `reasoning`, `max_input_tokens`, `max_output_tokens`, `max_queries`, `max_turns`, `timeout_seconds`, `thinking_min_output_tokens` |
| `jobs.job_poc_generation.settings.models.<profile>` (existing profiles only) | `provider`, `model`, `reasoning`, `max_input_tokens`, `max_output_tokens`, `max_queries`, `max_turns`, `timeout_seconds`, `thinking_min_output_tokens` |
| `jobs.job_remediation_planning.settings.writer`, `jobs.job_remediation_validation.settings.reviewer` | `provider`, `model`, `reasoning`, `max_input_tokens`, `max_output_tokens`, `max_queries`, `max_turns`, `timeout_seconds`, `thinking_min_output_tokens` |
| `jobs.job_inference_security_review.settings.retry`, `jobs.job_poc_generation.settings.retry` | `max_attempts`, `retry_on_timeout`, `retry_on_provider_error`, `retry_on_invalid_output` |
| `jobs.job_inference_security_review.settings.verification` | `require_distinct_model_for_ship_blocking`, `independent_verifiers` (names of `settings.models` profiles; one that is missing from the base may be added with it) |
| `jobs.job_inference_security_review.settings.roles.<role>` (the role must exist in the base) | `model_profile` (plus `when` and `r3_tiebreak_enabled` on `adjudication_judge`) |
| `jobs.job_inference_security_review.settings.red_output` | `max_result_bytes`, `max_proposals`, `max_obligations`, `max_taint_paths`, `max_path_nodes`, `max_chain_seeds`, `max_chain_steps`, `max_evidence_refs`, `max_evidence_requests`, `max_gaps`, `max_text_chars` |
| `jobs.job_inference_security_review.settings.budgets` | `budget_team_packages`, `max_model_turns`, `max_input_tokens`, `max_output_tokens`, `max_retrieval_queries` (each a positive integer or `"all"`), `timeout_seconds`, `stage_stall_seconds`, `page_size` |
| `jobs.job_inference_security_review.settings.first_check` | `enabled`, `admit_true_but_harmless`, `admit_undecided`, `admit_not_real`, `outage_fallback_model`, `second_opinion_profile`, the `third_look*` keys, `max_unusable_share`, `max_questions`, `check_admitted` (`none`, `assessed`, `all`), `batch_size`, `model_profile`, `max_function_lines`, `max_excerpt_lines`, `max_context_lines`, `max_setup_bytes`, `max_setup_lines`, `max_context_setup_bytes` |
| `jobs.job_inference_security_review.settings.pre_vetting` | `model_profile`, `batch_size` |
| `jobs.job_inference_security_review.settings.lanes` | `exploration_enabled` (Boolean), `exploration_reserve` (positive integer) |
| `jobs.job_inference_security_review.settings.teams` | `review_teams` (integer 1-64 or `"auto"`, capacity only) |
| `jobs.job_inference_security_review.settings.rounds` | `max_active_claims` (integer 1-100,000), `selective_followup_enabled` (Boolean), `max_reanalysis_bounces` (integer 0-4) |
| `jobs.job_independent_review_club.settings` | `enabled` (Boolean), `teams` (integer 1-16 or `"auto"`; the values per profile are listed above; the club is disabled on `fast-triage`/`copilot-fast-triage`), `deadlines`, `concurrency`, `coordination` (including `max_reanalysis_bounces`), `models.<profile>`, `roles.<role>`, `budgets` |

Medium/low exploration is **on in `prod` and the thirteen full-scale `copilot-*` profiles**, and **off in
`dev`, `wsollers1-dev` and the two fast-triage profiles**. The profiles that use it set `exploration_enabled = true` and
`exploration_reserve = 20`: bounded otherwise-unadmitted medium/low packages alternate between
severities, in identity order within each severity, with unused slots going to the other population.
When both are plentiful this selects 10 medium and 10 low; launch-time cutoffs preserve the same
alternation (medium first for a single-slot tie). This is not exhaustive coverage of both severities.
Informational leads and unknown-severity handling do not change. The shipped base now limits
reviews to one round (`max_rounds = 1`, `stable_rounds_required = 1`), inherited by every profile;
the optional later-round machinery does not imply that a second round runs. The coverage settings use `review_teams = 7` in production and 3 in
development, which is [8 / 6 concurrent teams](inference-security-review.md#capacity-and-local-runs); `max_active_claims` only sets how many claims a lane holds open at a time. All other model, usage, and round limits are retained.
See the [resolved comparison and cutoff policy](inference-security-review.md#resolved-coverage-limits-and-cutoffs)
and [effective assignments](inference-security-review.md#effective-production-assignments-and-bounds)
for providers, models, personas, skills, pools, and residual gaps. Existing runs retain frozen
settings; offline verification does not imply a live production run.

## The prod values

These are configured model contracts, not proof that each worker is dispatched. In particular,
the current project-build units do not call the dormant image-repair inference helper; see
[worker dispatch boundaries](../architecture/worker-prompt-contracts.md#dispatch-inventory).
The central profile files and generated job declarations are authoritative for exact selections.
Remediation writer/reviewer profiles also have production overrides; their exact limits remain
in [`profiles/prod.toml`](../../profiles/prod.toml) and the corresponding Copilot profile, rather
than being inferred from this core-family summary.

| Setting | Model | Reasoning | Max input | Max output | Timeout (s) |
| --- | --- | --- | --- | --- | --- |
| `job_target_analysis_plan` | `claude-fable-5-2` | high | 200000 | 64000 | 900 |
| `job_post_build_security_assessment` | `claude-fable-5-2` | high | 200000 | 32000 | 600 |
| `job_dependency_intelligence` | `claude-fable-5-2` | high | 200000 | 32000 | 600 |
| OWASP worker `model` | `claude-fable-5-2` | high | 200000 | 32000 | 600 |
| OWASP blinded `models.reviewer` | `claude-fable-5-2` | high | 200000 | 32000 | 600 |
| `job_project_build` | `claude-fable-5-2` | medium | 128000 | 16000 | 600 |
| inference review `models.default` | `claude-fable-5-2` | high | 200000 | 64000 | 2400 |
| inference review `models.triage` | `claude-fable-5-2` | medium | 64000 | 16000 | 900 |
| inference review `models.first_check` | `claude-haiku-5-5` | medium | 128000 | 32000 | 900 |
| inference review `models.third_look` | `claude-haiku-5-5` | medium | 128000 | 32000 | 900 |
| inference review `models.planner` | `claude-fable-5-2` | high | 200000 | 32000 | 2400 |
| inference review `models.blue` | `claude-sonnet-5-5` | high | 128000 | 32000 | 900 |
| inference review `models.verifier` | `claude-opus-5-5` | high | 128000 | 32000 | 2400 |
| inference review `models.strong` | `claude-fable-5-2` | high | 200000 | 64000 | 2400 |
| PoC generation `models.default` | `claude-fable-5-2` | high | 200000 | 32000 | 900 |
| source-only judgment `models.default` | `claude-fable-5-2` | high | 200000 | 64000 | 900 |
| Lean proof writer `models.default` | `claude-fable-5-2` | high | 200000 | 32000 | 900 |

OWASP is enabled by default in all shipped profiles. Its separate job-level `settings.enabled = false`
opts out before a run is frozen; selecting a model profile does not override that gate.
Base/dev worker and reviewer use `claude-haiku-5-5`; `copilot-dev`
selects `copilot-sdk`/`claude-haiku-5.5` for both. `copilot-prod` selects
`claude-sonnet-5.5` for the worker and `claude-opus-5.5` for the reviewer. Independent review means
a fresh blinded request over original evidence without the worker answer/transcript; model
distinctness alone is not proof. Qualification requires both selected profiles disabled explicitly,
not a provider overlay. See [OWASP operations](owasp-control-assessment.md).

`default` and `strong` also set `max_queries = 60` and `max_turns = 16`. The inference review budgets
become `budget_team_packages = "all"`, `max_model_turns = 60000`, `max_input_tokens = 600000000`, `max_output_tokens = 60000000` and
`max_retrieval_queries = 200000`. `[timeouts]` sets `detailed_model_seconds = 2400`.

## Distinct-model verification depends on the profile

The distinct-model requirement remains enabled. `dev` binds the independent verifier to Sonnet
while primary workers use Haiku. `prod` and `fast-triage` bind `blue_team_refuter` to `claude-sonnet-5-5` (`blue`)
and `independent_verifier` to `claude-opus-5-5` (`verifier`) against `claude-fable-5-2` discovery (`model_distinct == True`
and chain `weakest_link_verifier` eligible). `copilot-prod` binds the verifier/judge to Opus `strong`, distinct
from its Sonnet primary workers, `copilot-prod-neon-hydrogen` binds `independent_verifier` to
`gemini-4-hydrogen` against `gemini-4-neon` discovery, `copilot-prod-neon` and `copilot-prod-neon-no-build` check every
claim with both `claude-opus-5.6` (`verifier`) and `gemini-4-neon` (`verifier_second`), of which the first differs from
every finder, `copilot-prod-hybrid` binds `independent_verifier` to
3rd-family `claude-sonnet-5.5` (`verifier`) against `gemini-4-neon` and `gpt-6.3-astra` discovery
(`model_distinct == True`, enabling `ship_blocking` across both Club and Lane A/B claims while keeping
`adjudication_judge` on `gemini-4-neon` `strong`), and `copilot-fast-triage` binds `independent_verifier` to
`gpt-6.3-astra` (`verifier`) against `gemini-4-carbon` primary discovery (`model_distinct == True`). In
contrast, `copilot-carbon-prod`, `copilot-prod-astra-6.2`, and `copilot-prod-opus-5.5` bind
`strong` to the same model as their primary workers. `copilot-prod-opus-5.6` also verifies with the model
that wrote the claim, and is the only profile that sets `require_distinct_model_for_ship_blocking = false`:
its confirmed ship-blocking results are not independent-model confirmation. All three uniform Copilot comparison profiles (`copilot-dev-astra-6.2`, `copilot-dev-gemini` and
`copilot-dev-opus-5.5`) keep the base `verifier` assignment and select one uniform model across all slots. A different profile name or blinded request does
not supply model distinctness: otherwise ship-blocking candidates remain
`ship_blocking_pending_distinct_verification`, and a weakest-link chain verification requiring
distinctness cannot launch. No profile name alone certifies a finding.

## Visibility and safety

- The active profile is printed by `stack-start`, `stack-restart`, `stack-rebuild` and `review-start`,
  and shown by `stack-status`. Every profile except `dev` and `wsollers1-dev` also prints a notice that
  names its models. That text is written by hand and is wrong for some profiles: `prod` and `copilot-prod`
  print the same Sonnet/Opus text, although `prod` uses Fable. Read the table above
  rather than treating the notice as the actual model selection.
- `review-start --profile X` runs that review under X (tag `appsec/profile=X`) when X is in the running
  code location's provider family. A Claude/Copilot family switch is refused with exit 3, printing the
  `scripts/stack-restart --profile X` command. Without `--profile` a resumed run keeps its recorded
  profile, and a new run uses the container's `APPSEC_REVIEW_PROFILE` (unset means `dev`). The choice
  and its source are printed and recorded in the run's configuration manifest.
- `stack-restart`, `stack-start` and `stack-rebuild` carry the running stack's profile over, like the
  target and overlay, so a plain restart never changes it.
- The model preflight (`job_review_intake`) and `job_model_connectivity` probe the models of the
  resolved configuration, so a `prod` run requires its configured Fable model and an unavailable model
  blocks the run.
- `final-report.json` records `provenance.configuration_profile = {name, sha256}`.

## Fingerprints and the model contract

A profile changes behavior, so it is not excluded from any fingerprint. Cell fingerprints hash the
cell's provider, model, reasoning, token limits and timeout, and the semantic settings hash covers
the model profiles and budgets, so a `prod` run never reuses a `dev` cell and the reverse.

The model contract (`stepwise.py model-contract` and `system`) records the profile of the accepted
run in `model-contract.json` (`profile`; a contract without one was recorded under `dev`).
`system` prints the run's profile and reports `profile mismatch` as a model-contract input problem,
which fails the system verdict, when the run's profile differs from the contract's. Record a
separate contract for `prod`; do not compare a `prod` run with the `dev` contract. Neither command can
be used at present, because `stepwise.py` does not start ([T-5305](../TODO.md)).

## A work account whose model names differ

Edit the intended profile's exact model selections, checking every inherited profile, transport,
limit and account-supported ID. Profile files are part of the read-only mounted source,
not copied into the application image. After the active-run source freeze is released, use the
documented [source reload](image-pin-verification.md#deploying-changed-application-code) to re-sign
and recreate services, then create a new run with that profile. Rebuild only for dependency/tool/
verifier changes. The profile hash is frozen in the run; an unavailable model blocks preflight.
