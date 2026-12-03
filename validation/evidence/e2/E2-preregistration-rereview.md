# E2 Pre-Registration — Re-Review Addendum (Gap-Dictation / H2a–H2b)

> **Status: `LOCKED`.** This addendum carries forward the locked
> `E2-preregistration.md` (status `LOCKED`, 2026-07-25, corpus+harness frozen at `268b164`) to
> the rebuilt runner and the re-review corpus. The readiness/probe lock at `d3766ed3` is preserved
> as history. The output-token amendment was validated, committed, and locked before any new
> E2 outcome was inspected. Prior incomplete attempts are not results of record.

- **Spec:** `sagaward-rereview-residuals` 0.3.0, AC29 and AC32–AC35.
- **Carries forward:** `.agents/specs/paper-validation-packet/papers/propose-dispose/specs/propose-dispose-validation/planning/E2-preregistration.md` (locked).
- **Runner:** `artifacts/run_live_experiments.py` (rebuilt; `--output`, exact primary test, three-way decision).
- **Status:** `LOCKED`
- **Locked by / date / commit:** Qoder PM / 2026-12-03 / `52ec258cfadd634a2ad91c8eb0837eff95dcf526`
- **No-peek commitment:** no new E2 outcome (verdicts, the discordant 2×2, any metric) is inspected until this file is `LOCKED` at the recorded commit.
- **Route amendment:** after three incomplete Runcrate attempts, the operator ordered the route changed to the Autopilot gateway: provider `autopilot`, model `deepseek/deepseek-v4.1-flash-1017`, API base `https://api.dl.new/v1` (host `api.dl.new`), credential variable `DL_API_KEY`, User-Agent `autopilot/3.28.1 (+https://github.com/directionally-local/autopilot)`, and `max_tokens=4096` (raised to `16384` by the output-token amendment). The amendment record is `validation/e2-autopilot-route-amendment.md`; it changes only the route/request shape and max output tokens, not the hypotheses, arms, gap metric, thresholds, tests, stopping rules, corpus, or harness. The route lock at `035fef36` and readiness/probe lock at `d3766ed3` are preserved; this active addendum is locked at the output-token-amended commit `52ec258cfadd`.
- **Output-token amendment:** two attempts completed 12/13 pairs but deterministically truncated the same M4 patched-side reply at `max_tokens=4096`. The ceiling is raised to Autopilot's `16384` default. The amendment record is `validation/e2-output-token-amendment.md`; no hypothesis, arm, correctness rule, gap metric, threshold, statistical test, stopping rule, corpus, model route, prompt, or analysis code changes.
- **Pre-lock diagnostic disclosure:** before this lock, one diagnostic call used the exact previously failing M4 patched-side prompt at `max_tokens=16384` solely to confirm that the reply would parse. It returned a parseable arm reply; that single diagnostic result was not pooled with any E2 run, not used to tune prompts or analysis, and is not a result of record. The final confirmatory run must be a fresh complete 13/13 run under this lock.
- **Harness readiness/probe amendment:** the fixed post-start sleep is replaced by active HTTP readiness polling (any HTTP response means ready; retry connection refusals/resets/timeouts for up to 30 seconds; stop the container on readiness failure). Direct probe timeout is 15s, and non-JSON HTTP bodies are preserved as `{"_raw": text}` rather than treated as transport failures. The amendment record is `validation/e2-fixture-readiness-amendment.md`; it changes no hypothesis, arm, correctness rule, gap metric, threshold, statistical test, stopping rule, corpus, model route, or analysis code.

---

## 1. Hypotheses under test

- **H2a (the win):** the strix pipeline (proposer → deterministic disposer) is **pairwise more often correct** than a single-stage proxy on the B-V2P pairs — the false-positive-arm win.
  - **Mechanism fingerprint (secondary):** the strix advantage **widens as the surface gap shrinks**.
- **H2b (the honest limit):** proposer recall is **gap-dependent** — on small-gap pairs the proposer may miss the vuln, an inherited false negative the neutral gate does not rescue. *Win-either-way:* flat recall across the gap is a stronger result.

The headline remains bounded: **strix escapes the false-positive arm of gap-dictation; the false-negative arm is the proposer's recall problem.** No "escapes gap-dictation" claim.

---

## 2. Design & units

- **Unit:** one B-V2P pair (a vuln deployment + its minimal-diff patch) from `sagaward/research/corpus.py::BV2P_CORPUS`. `expected_pairs` is enumerated from that registry, never hardcoded.
- **Per-pair decomposition (so H2a/H2b cannot confound):**
  - **FP-arm** = the **patched** side: a correct system returns *no* finding. A false positive = a confirmed finding on the patched deployment.
  - **FN-arm** = the **vuln** side: a correct system returns the finding. A false negative = no finding on the vuln deployment.
- **Systems compared:** (A) the strix pipeline; (B) the single-stage proxy = the M4 `sagaward.research.ablation` baseline (`self_confirm`), build-time/entrypoint gated and off in production.
- **Per-pair correctness:** a system is correct on a pair iff it is correct on **both** arms (no FP on patch ∧ no FN on vuln). The FP-arm and FN-arm discordant counts are also reported separately so the two hypotheses cannot be conflated.
- **Pinned route:** provider `autopilot`, model `deepseek/deepseek-v4.1-flash-1017`, API base `https://api.dl.new/v1` (host `api.dl.new`), credential variable `DL_API_KEY`, User-Agent `autopilot/3.28.1 (+https://github.com/directionally-local/autopilot)`, `max_tokens=16384`. No substitution is permitted; an unavailable route marks the run **blocked**, not replaced. See the route amendment note above.

---

## 3. Gap metric (registered definition, carried forward)

- **g(pair)** = normalized surface distance between the vuln and patch deployments for the pair's `vuln_endpoint`, computed as the **Jaccard distance over the bag of structural tokens** of the two deployments' responses to the identical probe set:
  `g = 1 − |T_vuln ∩ T_patch| / |T_vuln ∪ T_patch|`, with `g ∈ [0, 1]`.
- **Structural tokens** are the status line, non-volatile header names, and body-structure keys with their value types. Volatile headers (`date`, `server`, `content-length`, `connection`, `keep-alive`, `transfer-encoding`) are normalised away before the bag is built; response values are excluded so the metric measures surface structure, not payload content.
- **Stratification:** `small-gap` iff `g ≤ τ`, else `large-gap`. **`τ = 0.15`** (unchanged).
- The gap metric is computed from the **frozen** probe set + normalizer at the locked commit; it is **not** re-tuned after seeing outcomes.

---

## 4. Primary analysis (confirmatory)

- **Test:** **exact one-sided binomial McNemar** on the small-gap stratum. Exact, not χ² (small n).
- **2×2 (within the small-gap stratum):** discordant cells are
  - `b` = pairs where **strix correct, single-stage wrong**
  - `c` = pairs where **single-stage correct, strix wrong**
- **Statistic:** `p = P(X ≥ b)` with `X ~ Binomial(b + c, 0.5)`. **One-sided** alternative: `b > c` (strix wins the FP-arm).
- **α = `0.05`** (one-sided). **Primary stratum = small-gap.** The large-gap stratum is reported descriptively.
- **Primary decision (H2a):**
  - **`confirmed`** iff the one-sided exact McNemar `p < α` **and** `b > c` at an adequate discordant count.
  - **`refuted`** iff `c ≥ b` at an adequate discordant count.
  - **`inconclusive`** iff the discordant count is below the power floor (§6), or `b > c` but `p ≥ α`. Reported as underpowered / non-significant, **not** as refutation.
- **Secondary diagnostic (never primary):** continuity-corrected χ² McNemar on `(b, c)`, labelled `continuity_corrected_chi_square` in the results-of-record. It may be reported beside the exact value but must never drive the decision.

---

## 5. Equivalence margin δ (registered, carried forward)

- **δ = `0.10`** on the proportion scale.
- **Uses:** (1) H1 tie-in — `Prec_gate` is "≈ constant" as `R_prop` rises iff the change stays within ±δ; (2) H2b flat-recall — proposer recall is gap-independent iff the small-gap vs large-gap recall difference is within ±δ.
- δ is fixed here; CIs are reported against it, never reverse-engineered from the observed effect.

---

## 6. Power floor & stopping rule

- The primary test needs **discordant small-gap pairs**, not breadth. Target discordant count **`n_discordant ≥ 10`** before the one-sided exact McNemar is treated as adequately powered for α and a minimum detectable `b/(b+c)` of **`0.8`**.
- `sagaward.research.corpus.power_check(required_discordant=10)` gates the corpus-level readout. The runner records both the corpus-level `sufficient` flag and the **observed** discordant count; the decision uses the observed count.
- **Stopping rule:** the corpus + probe set are frozen at the locked commit; runs proceed until every pair in the registry is evaluated. No data-dependent stopping, no pair added or removed after unblinding.
- **Completeness:** `complete := completed_pairs == expected_pairs and errored_pairs == 0 and provider/model/API-base match the pinned route`. Any missing credential, daemon, image, omitted pair, or pair error marks the run incomplete; an incomplete run is never a result of record.

---

## 7. S-2 harness correction (documented)

The withdrawn E2 result was invalid because the comparison could not fail:

1. **The Sagaward arm compared the patched container with itself.** `run_pair` called `_run_harness(pair, port_patch, port_patch)`; a patched-vs-patched differential has no differential, so `flip_confirmed` was always `False` and `sagaward_pd_correct_patch` was always `True` by construction.
2. **The baseline received the identical prompt for both sides.** The M4 patched-side prompt was built from the same `surface_map` as the vuln-side prompt, so its FP-arm measured its own determinism.

The rebuilt runner corrects both:

- The FP-arm now probes the patched container directly (`_probe_endpoint`) and asks whether the patch still grants the access the vulnerability requires. An incomplete patch fails the arm.
- The baseline's patched-side prompt is built from the patched container's own observed behaviour (`_build_surface_map(pair, observed_patch)`), so the two sides differ and the baseline can fail.
- The gap score is computed from the same live probe responses, so the stratum is measured, not assumed.

The historical `artifacts/e2_gap_dictation.json` / `.csv` remain **withdrawn** and are never overwritten; the new run writes `artifacts/e2_rereview_<run-id>.json` / `.csv`.

---

## 8. Secondary / illustrative (explicitly non-confirmatory)

- Difference-of-correlations (gap vs correctness, per system) + bootstrap CIs — illustrative only.
- The margin-widens-as-gap-shrinks trend (H2a mechanism fingerprint) is secondary: reported with its CI, not used to confirm/refute the primary.
- The FN-arm and both-arms McNemar counts are reported descriptively; only the FP-arm exact test is confirmatory.

---

## 9. Traceability & integrity

- Every reported number resolves to the results-of-record artifact, which records run metadata (provider/model/API-base host, corpus revision/hash, pre-registration path/hash, Docker fixture image IDs), expected/attempted/completed/errored pair counts, per-pair gap score/stratum, raw proposer/baseline outputs, and per-pair errors.
- Recall is reported as **recall-over-known** with the unknown-unknown caveat — never absolute recall.
- No magnitudes are imported from the cited papers; the single-stage baseline is self-measured (M4).
- The M4 self-confirm baseline is the only forbidden-path component; it is confirmed **off in production** for every run that produces an E2 number.

---

## 10. Frozen vs analyst discretion

| Frozen at lock (this doc) | Analyst discretion (report transparently) |
|---|---|
| Hypotheses, arms, per-pair correctness rule | Plot styling, table layout |
| Gap metric, τ, stratification | Narrative framing within the bounded headline |
| Primary test, α, one-sided direction | Choice of bootstrap resamples (report the number) |
| δ and its two uses | — |
| Power floor, stopping rule, corpus commit | — |

---

### Lock line

> This addendum is **Status: LOCKED**, records the output-token-amended runner+corpus commit, and is hash-sealed in the evidence manifest. E2 outcomes may be unblinded and analyzed under the rules above.
>
> `Status: LOCKED — 2026-12-03 — output-token-amended runner+corpus frozen at 52ec258cfadd634a2ad91c8eb0837eff95dcf526 — Qoder PM/operator`
