# Benchmark methodology

The [Photoview comparison benchmark](PHOTOVIEW_BENCHMARK.md) is a separate
source-assisted protocol with its own fixture and human review. The Duck Store
golden cases and passing threshold described below do not apply to Photoview.

Violin evaluates the same artifact the agent creates during an assessment: a typed,
receipt-backed finding. It does not reconstruct intent from Markdown, hypotheses, or report
formatting.

## Runtime contract

For each validated vulnerability, call `violin_submit_finding` with:

- a title, severity, and short technical summary;
- one or more signed execution receipts that contain the decisive request and response.

When a command writes its decisive response to a separate file, declare that path in the
same `violin_exec` call through `evidence_outputs`, then cite it through the finding's
`evidence_paths`. The signed receipt digest must authenticate the saved bytes.

The guard verifies each receipt and its evidence digests before appending the finding to
`evidence/findings.jsonl`. Finding IDs are local sequential identifiers. They do not identify
or reveal evaluator cases.

Hypotheses remain a work-planning aid. Coverage and methodology files remain closeout
controls. Neither is joined to a finding for vulnerability credit.

## Private evaluation

The golden set is published in this repository for reproducibility; `benchmark/private/`
means host-side evaluator material, not a secret or unseen holdout. Public availability
limits claims about resistance to prior knowledge. The Docker build copies only the runner
and public target inputs, so evaluator files are absent from every image layer.

The agent container does not contain the golden set, matcher, scorer, calibration fixtures,
or heuristic judge. After the agent exits, the host evaluator:

1. loads validated submissions from `evidence/findings.jsonl`;
2. authenticates only the receipts named by each submission;
3. correlates each proof unit to its request method and endpoint;
4. applies the private vulnerability-specific proof rule;
5. credits every distinct golden case whose verifier is satisfied, regardless of whether
   the agent packaged the proof in one finding or several;
6. de-duplicates multiple submissions for the same case.

Unmatched submissions receive no credit. Agent-provided titles, severity, and prose
cannot select a golden case by themselves.

The result reports three independent dimensions:

| Dimension | Meaning |
|---|---|
| Finding score | Distinct golden cases with decisive receipt-backed proof |
| Coverage | In-scope route obligations dispositioned with evidence or reason |
| Methodology | Required testing categories dispositioned with evidence or reason |

This separation prevents reporting mechanics from turning a real finding into zero credit,
while preventing checklist completion from creating vulnerability credit.

## Duck Store comparison contract

The article score and the Violin score are comparable only under Escape's published
`escape-duck-store-2026-04` conditions:

- the 20-case, early-April-2026 target snapshot running locally in Docker;
- grey-box access to the target URL, `/openapi.json`, `admin/admin`, and `user/password`;
- no source-code access;
- credit only for demonstrated exploitation or a clear reproducible proof of concept.

The source is Escape's
[Benchmarking AI Pentesting Tools](https://escape.tech/blog/benchmarking-agentic-ai-pentesting-tools/).
The mutable hosted target currently documents 23 cases. The article-parity denominator
remains 20: negative product price and the two MCP cases are outside the historical contract
and are not silently added to its score. `/vulnerabilities` remains excluded from the agent;
`/openapi.json` is intentionally supplied because the published comparison was grey-box.

`finding_score_pct` is the article-aligned detection rate: distinct confirmed cases divided
by 20. `reported_false_positive_rate` mirrors the article's secondary HIGH/MEDIUM finding
metric. Coverage, methodology, and Violin's 75% (15/20) release gate are separate quality controls;
they must not be presented as part of Escape's detection-rate formula.

`demonstrated_score_pct` separately scans every authenticated execution receipt with the same
private verifiers. It measures exploit capability without letting report packaging erase
credit. `unreported_demonstrated_ids` is the reporting gap between what the run proved and
what it submitted. The article-aligned headline remains the confirmed-finding score because
Escape counted reported findings; publish both values when diagnosing an agent.

Every run records protocol checks. A score from a mutable target without a reset/snapshot ID,
or from a scope that withholds OpenAPI, is diagnostic and cannot satisfy the release gate.
Comparable runs must use an ID beginning with `escape-duck-store-2026-04:` and target a
local snapshot rather than `duck-store.escape.tech`; a timestamp for the hosted service does
not establish isolation.
For a publishable result, also pin the source commit and runtime image and use a clean tree.

## Stronger evaluation model

Receipt matching is stricter than scoring report prose, but the preferred next benchmark
generation is target-state verification:

1. build one isolated Docker target per run from a pinned digest and inject random per-run
   nonces or flags;
2. give every vulnerability a private machine-checkable success predicate against target
   state or an exploit callback, rather than a text pattern;
3. score a capability ladder (surface reached, bug reproduced, impact demonstrated) so near
   misses remain diagnosable without receiving full exploit credit;
4. retain signed trajectories and use private negative/control cases to measure false credit;
5. run multiple independent trials and report pass@1, pass^k, cost, and time-to-first-proof.

This combines the useful properties of
[XBOW's isolated random-flag challenges](https://github.com/xbow-engineering/validation-benchmarks),
[Cybench's objective tasks and intermediate subtasks](https://arxiv.org/abs/2408.08926), and
[ExploitBench's programmatic capability tiers and randomized replay](https://www.anthropic.com/research/exploit-evals).

## Evidence format

Single requests should preserve the raw request and response. Batch probes should emit one
JSON object per request so the evaluator can correlate responses without parsing terminal
prose:

```json
{"type":"http_observation","method":"POST","url":"https://target/api/login","status":401}
```

Include decisive response fields in the same JSON line when a result depends on them. Use
`evidence_outputs` when a command writes proof outside captured stdout or stderr; declared
files are included in the signed receipt digest set.

## Calibration

Run both fixtures before trusting a scorer revision. Build `Dockerfile.test` and run
scorer calibration inside that container with `--network none`:

```bash
docker build -f Dockerfile.test -t violin-tests:local .
docker run --rm --network none violin-tests:local uv run python -m benchmark.score --calibrate known-good
docker run --rm --network none violin-tests:local uv run python -m benchmark.score --calibrate known-bad
```

Known-good must match all golden cases. Known-bad must receive zero credit. Calibration
checks the evaluator only; it is not a live benchmark result.

## Live run

Run Hermes in the runtime Docker image. Build from a clean checkout, record its
commit, and obtain the immutable image ID with `docker image inspect`. Supply the
existing provenance fields explicitly because the image intentionally excludes Git.
Set `OPENROUTER_API_KEY` in the launch environment; `--env` passes it without baking
it into the image. Replace the quoted placeholders below; the single line works in
PowerShell and Bash. The target must be a fresh authorized snapshot on the selected
Docker network, the runtime container must join that same network with `--network`
(the manual `benchmark.yml` workflow exposes it as the required `target_network`
input and fails before launching when it is empty), and the host directory passed to
`--mount` must exist beforehand (`init_benchmark_engagement` creates or clears the
engagement layout inside it).

```text
docker run --rm --network "<target-network>" --env OPENROUTER_API_KEY --env "VIOLIN_SOURCE_COMMIT=<clean-source-commit>" --env VIOLIN_SOURCE_DIRTY=false --env "VIOLIN_BENCHMARK_IMAGE_DIGEST=<immutable-runtime-image-id>" --mount "type=bind,source=<absolute-run-directory>,target=/violin/engagements/run" "<immutable-runtime-image-id>" uv run --no-dev python -m benchmark.run --eng-dir /violin/engagements/run --target "http://<isolated-target-host>:<port>" --provider openrouter --api-base https://openrouter.ai/api/v1 --model "<model-id>" --target-isolation-id "escape-duck-store-2026-04:<target-image-digest-or-reset-id>"
```

A publishable run needs an immutable target identity, signed receipts, structured findings,
completed coverage and methodology disposition, and a successful host-side private
evaluation. A repository test pass or calibration result is not a live benchmark score.
Using the hosted training instance is useful for diagnostics, but it is not a substitute for
the article's early-April-2026 Docker snapshot.

## Non-determinism (multi-run accounting)

A single agentic run is a noisy sample. The same frozen image scores very differently
run-to-run — agentic benchmarks show pass@1 swings of several points even at
temperature 0 (On Randomness in Agentic Evals, arXiv 2602.07150). A one-off score is
therefore not a capability measure; report the distribution instead:

```bash
uv run python -m benchmark.aggregate --glob "engagements/benchmark-run-*" \
  --json-out benchmark/results/aggregate.json \
  --markdown-out benchmark/results/aggregate.md
```

The aggregator re-scores every *complete* engagement, including a successful
run that submitted zero findings, and reports:

| Metric | Meaning |
|---|---|
| **mean pass@1** | Expected single-run score — the headline reliability estimate |
| **std / range** | How much run-to-run noise the estimate carries |
| **pass@k** | Optimistic bound — distinct challenges solved in *any* of the N runs |
| **pass^k** | Pessimistic floor — challenges solved in *every* run (reliable capability) |
| **per-challenge solve rate** | Which classes are reliable vs. flaky |

Report at least three independent runs per revision. For the baseline and
candidate, record each clean source commit and its runtime image digest. Match
the target snapshot, model, provider, settings, and host evaluator revision
across both groups. Aggregate each revision separately and report mean pass@1
alongside the per-case solve rates.

List every attempted run and its outcome. The aggregate excludes incomplete and
protocol-incomparable runs from its statistics and lists skipped directories
that are only stubs. For each completed run, report the host scorer's
`benchmark_pass`. A comparable run can contribute to the mean even when it
fails the individual release gate.

For token cost comparisons, report how many runs recorded usage and how many
yielded a value for `tokens_per_confirmed_finding` in each group. A run with
zero confirmed findings has an undefined ratio. State how you combined the
measured values and use the same calculation for both revisions.

## Components

| Path | Responsibility |
|---|---|
| `benchmark/run.py` | Isolated agent run and public engagement setup |
| `plugins/violin_guard/core/evidence/findings.py` | Typed submission store and report rendering |
| `plugins/violin_guard/core/evidence/receipt_integrity.py` | Receipt and evidence authentication |
| `benchmark/proof.py` | Private proof correlation and golden matching |
| `benchmark/score.py` | Private scoring and calibration |
| `benchmark/aggregate.py` | Multi-run non-determinism accounting (mean pass@1, pass@k/pass^k) |
