# Evaluation day: CI/CD is the primary demonstration

## What to show

ReleaseGuard is a policy-controlled deployment gate, not just a dashboard. The runnable CD evaluation builds a real executable Checkout service once, uploads it as an Actions artifact, downloads and checks the same bytes in eight independent jobs, calls a running ReleaseGuard API, and launches the service only when authorized. The synthetic scanner data is explicitly marked and cannot be used with demo mode disabled. The separate live workflow uses real scanner tools and a Docker image.

## A. GitHub Actions setup (no cloud account or paid service needed)

1. The workflows are in the repository root at `.github/workflows/`. GitHub only discovers workflows there, not inside `releaseguard_v2/`. Each job runs with `working-directory: releaseguard_v2`, so nothing needs to move. Do not commit `.env`, `data`, `build`, `.pipeline`, credentials or raw reports.
2. Push to any branch or open a pull request that touches `releaseguard_v2/**`. **CI - tests and research evaluation** and **CD - reproducible gate and deployment evaluation** start automatically. On a fork, first open the **Actions** tab and enable workflows.
3. You can also use **Run workflow** on either workflow (both have `workflow_dispatch`).
4. Open CD workflow. Show the **build** job, checksum, uploaded `checkout-artifact`, and the eight `gate-and-deploy` matrix jobs. Open `allow` and show `deployed: true` and `health.status: ok`; open `block` and show `deployed: false`. Download the individual `gate-*` evidence artifacts. Green jobs in this test matrix mean the expected policy outcome was enforced, **not** that all eight workloads were deployed.
5. Show `approved` (a reviewer authorizes the score-only CVE-2024-6387 review with a ticket reference), `review` (same context, no approval), and `tampered` (a previous ALLOW is denied at verification). The real deploy command is guarded by a nonzero exit code. The evaluation runner checks this exit code and treats an expected refusal as a successful *test*.
6. Optional: open **Live DevSecOps - build scan gate deploy** → Run workflow → main → development. This is the real Docker scanner workflow. It builds a target from the checked-out commit, scans the immutable saved image with Trivy, scans workload source with Semgrep and Gitleaks, fetches EPSS and KEV, assesses the manifest, verifies the exact tar bytes and image ID, runs the container only on ALLOW, and probes `/health`. It may correctly stop with REVIEW/BLOCK or external error. Do not weaken policy to force green. It deploys on the temporary GitHub runner only, not AWS/Kubernetes, and cleans up. No secrets required for this lab workflow. The live workflow has not been executed from the authoring environment; run it once before your evaluation to check registry/network access.

## B. Local fallback (works without Docker/GitHub)

Install Python 3.13, then run from the `releaseguard_v2/` folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m scripts.pipeline build
python -m scripts.pipeline run --case all
```

For Bash: `source .venv/bin/activate`. The pipeline starts/stops its own isolated gate and target workload, uses loopback HTTP and creates `.pipeline/summary.json` plus per-scenario decisions, audit events, alerts and logs. No fixed port or demo environment setup required. To see one case only, use `python -m scripts.pipeline run --case block`.

## C. Dashboard (separate interactive demonstration)

Start the gate with `RG_DEMO=1 RG_DEMO_SEED=1` (README quick demo), or run `docker compose -f compose.demo.yaml up --build`. Open http://127.0.0.1:8000 and click **reviewer**. The seeded history covers five services across three environments. Show:

- the same regreSSHion CVE in checkout development (ALLOW 38.9) versus production (REVIEW 74.4);
- the KEV hard block on payments-api production (HTTP/2 Rapid Reset);
- risk contributions, evidence hashes and finding links;
- the alert queue with Slack delivery state and the audit chain;
- the **Threat intel** and **Policy & context** views.

Approve the open production REVIEW with the reviewer key. Explain that the approval is time-limited and that the CI CLI still has to verify. The dashboard is not a substitute for the actual deployment gate.

To show the provider mocks, run `python -m releaseguard.cli refresh` with `RG_EPSS_URL` and `RG_KEV_URL` pointing at `/mock/...`, and `python -m scripts.notify` with `RG_SLACK_WEBHOOK` pointing at `/mock/slack/...`. The production client code then talks to endpoints shaped exactly like FIRST, CISA and Slack. The resulting snapshot is stamped `mode: demo`.

## Expected outcomes (executed locally)

| Scenario | Assessment exit | Verification exit | Workload started? | Why |
|---|---:|---:|---|---|
| allow | 0 | 0 | Yes | Development, CVE-2024-6387, risk 38.9 |
| review | 3 | 5 | No | Production, same CVE, risk 74.4; no approval |
| approved | 3 | 0 | Yes | Reviewer authorization |
| block | 4 | 5 | No | CVE-2023-44487 is in CISA KEV; exposed production |
| missing | 3 | 5 | No | Missing Semgrep evidence; non-overridable |
| secret | 4 | 5 | No | Reported secret; hard block |
| tampered | 0 | 5 | No | Actual bytes differ from manifest |
| unavailable | 10 | N/A | No | Gate unavailable; fail closed |

## Examiner questions

- **What is CI?** Every push/PR runs automated tests, builds a real artifact and repeats the evaluation cases.
- **What is CD?** Deployment automation launches a workload only after the risk gate authorizes the exact artifact and performs a health check.
- **Why context-aware?** The same vulnerability (CVE-2024-6387 regreSSHion, CVSS 8.1, demo EPSS 0.20) scores 38.9 in development and 74.4 in production, so the same policy reaches different decisions.
- **Why not simply CVSS?** CVSS expresses severity, not actual exploit probability or local business impact. EPSS and KEV complement it; context expresses exposure, impact and controls.
- **What if the gate or scanner fails?** Nonzero exit prevents deployment. Missing evidence cannot be overridden. Live jobs fail if a scan command fails or report is invalid. A synthetic expected refusal is a green test of enforcement, not a green release.
- **What does the hash prove?** It ties the assessment to exact bytes and detects changes in a trusted runner. It is not a digital signature or remote provenance attestation. A production system needs trusted signed evidence and separate deployment controls.
- **What is the research contribution?** An explainable context-sensitive score, policy rules, fail-closed release gate, traceability and a comparative evaluation harness. The small authored scenario study is not a generalization claim.

## Evidence checklist

Capture your own GitHub Actions screenshots for CI tests, build artifact, allowed deployment and health, denied deployment, actual live scanner stages (if run), and the dashboard. The packaged reports are genuine local test outputs, not GitHub-hosted screenshots.
