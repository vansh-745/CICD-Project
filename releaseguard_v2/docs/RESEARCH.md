# Research design and evaluation

**Aim:** Design and evaluate an explainable context-aware release gate.

| Gap | Objective | Implemented component | Evaluation |
|---|---|---|---|
| G1 context ignored by severity-only gates | O1/O3 model contextual risk | server registry, weighted score | same CVE in development and production, sensitivity tests |
| G2 fragmented evidence | O2 normalize scans | three JSON adapters, deduplication, evidence digest | malformed, missing and mismatched evidence tests |
| G3 decision traceability | O4 enforce policy | versioned decisions, reviewer approval, alert outbox, hash-chain | hard blocks, role checks, approval and verification |
| G4 comparative evaluation | O5 measure safety/friction/latency | repeatable scenario replay | compare severity-only and threat-aware baselines |

Framework: evidence & context → normalization → risk features → policy → release decision → alert/audit/reassessment. H1: contextual gate reduces false blocks at comparable unsafe-allow rates. H2: identical normalized inputs and policy yield identical risk and decision. H3: hard-block tests pass and cached p95 end-to-end gate latency <2s. H1 is not established by the synthetic fixture; H2 is tested for stable risk/reasons, not UUID/time; H3 requires full HTTP benchmarking in target infrastructure.

## Evaluation design

Use time-stamped public FIRST EPSS and CISA KEV, historical CVE/CVSS metadata, and independent rubric labels from qualified reviewers. Separate data by time if tuning weights. Avoid using future exploitation data to label past decisions without defining a prospective endpoint. Distinguish blocked vs review-required; report unsafe auto-allows, false blocks, exact agreement, class confusion matrix, latency and uncertainty. Include false holds due to unavailable intelligence, and review effort. Perform sensitivity analysis varying weights/thresholds; evaluate non-CVE, unknown threat, secrets, exposure and high-impact edge cases. Avoid claiming CVSS or EPSS directly predicts organizational breach probability.

The included dataset is a small smoke test with authored labels, not external validation. It pairs real CVE identifiers and CVSS v3.1 base scores (and real CISA KEV membership) with frozen demo EPSS values and synthetic deployment contexts. Real feeds are supported via snapshot updater but not included as a historical research dataset. ML is a future extension: use calibrated logistic regression or gradient boosting only with sufficient time-stamped labeled outcomes, then compare against this transparent baseline. No ML output may bypass a hard policy.

Sources: NIST SSDF SP 800-218 (https://csrc.nist.gov/pubs/sp/800/218/final), FIRST CVSS (https://www.first.org/cvss/v4.0/user-guide), FIRST EPSS (https://www.first.org/epss/), CISA KEV (https://www.cisa.gov/known-exploited-vulnerabilities-catalog), SLSA (https://slsa.dev/). Research gaps are proposed investigation opportunities, not a claim of absolute novelty.

## Calibration and sensitivity (`python -m scripts.calibrate`)

There is no trained model in the gate: the weights are hand-set so every decision is explainable. `scripts/calibrate.py` checks them against an *independent* multiplicative risk-matrix rubric over 1,128 rows (8 real CVEs x 14 service contexts x seeded jitter; hard-rule cases excluded). Results are in `reports/calibration.json`.

| | Agreement on 30% held-out rows |
|---|---|
| Hand-set weights (30/25/20/25/-15) | 76.4% (6 unsafe auto-allows) |
| Two fitted logistic heads | 90.6% |

Findings: fitted weights put roughly twice the relative weight on exploit likelihood (T) as the hand-set formula does against severity (S); decisions are most sensitive to the severity weight (15-19% change at +/-20%) and least to controls (2-3%). Only 33 of 1,128 rows are BLOCK, so block-class accuracy is poorly measured.

**Caveat:** labels are synthetic rubric output, not analyst or incident data. Agreement shows approximation of that rubric only. Before changing production weights, collect real reviewer outcomes, split by time, and re-fit. The gate weights were deliberately left unchanged.
