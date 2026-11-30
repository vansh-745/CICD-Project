# ReleaseGuard — Context-Aware CI/CD Security Gate

Runnable research MVP for **Context-Aware Security Risk Assessment and Deployment Decision Software for CI/CD Pipelines**. CI submits Trivy, Semgrep and Gitleaks evidence for an exact artifact digest. The gate scores it with FIRST EPSS and CISA KEV threat intelligence and the server-side asset context, returns **ALLOW / REVIEW / BLOCK**, and must verify the decision again right before deployment. Around that core are a browser dashboard, a versioned REST API, a fail-closed CI CLI, reviewer approvals, a Slack alert outbox, a hash-chained audit trail and evaluation scripts.

The project runs as a **demo that behaves like the real integrations**. Scanner reports, threat-intel feeds and Slack webhooks use the exact JSON shapes of the real services, so the same parsing and client code runs in demo mode and live mode (see [What the demo simulates](#what-the-demo-simulates)).

## Quick demo (about 2 minutes)

Python 3.13 is the tested version. From this folder (`releaseguard_v2/`):

```bash
python -m venv .venv
source .venv/bin/activate              # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
export RG_DEMO=1 RG_DEMO_SEED=1 \
       RG_CI_KEY=local-ci-demo-key RG_REVIEWER_KEY=local-review-demo-key RG_READER_KEY=local-read-demo-key
uvicorn releaseguard.api:app --host 127.0.0.1 --port 8000
```

PowerShell uses `$env:RG_DEMO='1'`, `$env:RG_DEMO_SEED='1'`, `$env:RG_CI_KEY='local-ci-demo-key'` and so on.

Open http://127.0.0.1:8000 and click **reviewer** next to *Demo keys*. On first start the gate seeds about six hours of realistic history: 14 releases of 5 services across development, staging and production, with approvals, Slack deliveries and a valid audit chain. Every seeded decision is a real output of the assessment engine.

![ReleaseGuard dashboard with seeded demo history](docs/img/dashboard.png)

Things to try:

- **Overview → checkout / production (REVIEW 74.4):** CVE-2024-6387 (regreSSHion) on `openssh-client`. Compare it with the same image in development (ALLOW 38.9).
- **payments-api / production (BLOCK):** CVE-2023-44487 (HTTP/2 Rapid Reset) is in the CISA KEV catalog, so it is a hard block in exposed production.
- **Approve a REVIEW** as reviewer, then look at **Audit trail**. **Threat intel** and **Policy & context** show what the score was built from.
- **API reference:** http://127.0.0.1:8000/docs (OpenAPI, `/api/v1`).

In a second terminal (same venv and `RG_*` variables), drive it the way CI and ops would:

```bash
python -m scripts.demo --submit                                   # regenerate examples/ and POST five releases
python -m releaseguard.cli assess examples/prod-review.json       # exit 3 = REVIEW
RG_KEV_URL=http://127.0.0.1:8000/mock/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json \
RG_EPSS_URL=http://127.0.0.1:8000/mock/first/data/v1/epss \
  python -m releaseguard.cli refresh examples/prod-block.json --output build/intel-demo.json
RG_SLACK_WEBHOOK=http://127.0.0.1:8000/mock/slack/services/T0DEMO/B0DEMO/demo python -m scripts.notify
curl -s http://127.0.0.1:8000/mock/slack/messages                 # what Slack would have received
```

`scripts.demo` rewrites the gate's intelligence snapshot. Older decisions then fail verification on purpose, because the intel hash changed.

**Docker alternative:** `docker compose -f compose.demo.yaml up --build` starts the same seeded demo on http://127.0.0.1:8000. For a clean gate with no demo data, copy `.env.example` to `.env`, replace the keys with three distinct high-entropy values and run `docker compose up --build`.

## What the demo simulates

| Integration | Real system | Demo stand-in | Shared code path |
|---|---|---|---|
| Container scan | `trivy image --format json` (SchemaVersion 2) | `releaseguard/demo.py` emits the same schema, with real CVE IDs, packages, fixed versions and CVSS v3.1 vectors | `adapters.parse('trivy')` |
| SAST | `semgrep scan --json` | Same schema with real Semgrep registry rule IDs (`python.lang.security...`) | `adapters.parse('semgrep')` |
| Secrets | `gitleaks dir --redact --report-format json` | Same schema, already redacted (no secret material in the repo) | `adapters.parse('gitleaks')` |
| Exploit prediction | `https://api.first.org/data/v1/epss` | `GET /mock/first/data/v1/epss?cve=…` (same envelope; scores as strings) | `intel.refresh` / `build_snapshot` |
| Known exploited | CISA `known_exploited_vulnerabilities.json` | `GET /mock/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `intel.refresh` / `build_snapshot` |
| Alerting | Slack incoming webhook | `POST /mock/slack/services/{T}/{B}/{token}` (answers `ok`) | `scripts.notify` |

Being honest about the data: CVE identifiers, affected packages, CVSS vectors and CISA KEV membership refer to real public vulnerabilities. **EPSS scores in the demo snapshot are frozen illustrative values**, not current FIRST data. Organisations, repositories, digests and run IDs are fictional. Mock endpoints answer only when `RG_DEMO=1`. Any snapshot built from non-official URLs is stamped `mode: demo`, and synthetic manifests carry `evidence_mode: synthetic`. A gate without `RG_DEMO=1` blocks or refuses both.

## CI/CD evaluation (GitHub Actions)

The workflows live in the **repository root** `.github/workflows/` (GitHub ignores workflow files in sub-folders) and run with `working-directory: releaseguard_v2`:

| Workflow | Trigger | What it proves |
|---|---|---|
| `test.yml` — CI | push / PR / manual | 48 pytest cases, research replay, JS and shell syntax checks |
| `gate-demo.yml` — CD | push / PR / manual | Builds the workload once, then 8 matrix jobs gate the *same bytes* through the HTTP API and launch it only when authorized |
| `live-security-cd.yml` — live | manual on `main` | Real Docker build, Trivy, Semgrep and Gitleaks, live EPSS/KEV, gate, verify, then run the container and health-check it |

Read the [evaluation-day walkthrough](docs/EVALUATION_GUIDE.md) and the [CI/CD architecture](docs/CI_INTEGRATION.md) before your viva. To run the CD evaluation locally:

```bash
python -m scripts.pipeline build
python -m scripts.pipeline run --case all      # 8/8 end-to-end scenarios
```

## Architecture

```mermaid
flowchart LR
  CI[Trusted CI runner] --> A[Trivy / Semgrep / Gitleaks JSON]
  A --> B[Authenticated /api/v1/assessments]
  C[Asset context registry] --> D[Risk scoring]
  E[EPSS and KEV snapshot] --> D
  F[FIRST EPSS / CISA KEV<br/>or /mock in demo] -. refresh .-> E
  B --> D --> P[Versioned policy]
  P --> S[(SQLite decisions and audit)]
  P --> Q[Alert outbox] --> SL[Slack or /mock/slack]
  S --> UI[Dashboard / security reviewer]
  UI --> S
  S --> V[Pre-deploy verification]
  V --> G[Protected deployment step]
```

- FastAPI, Pydantic, SQLite in WAL mode, and a dependency-free HTML/CSS/JS dashboard. Python policy logic and SQLite deliberately replace OPA/PostgreSQL/Redis to keep setup simple for the research MVP.
- Context and policy are trusted server-side JSON, not weights supplied with the release. Reports are normalized and deduplicated by finding type, identifier and location. Raw report bodies are not persisted; only SHA-256 evidence references are kept.
- Severity uses CVSS 3/4 when available and otherwise maps scanner labels. Threat uses EPSS for CVEs and a documented heuristic for non-CVE code findings. A missing EPSS score triggers review. KEV presence is a separate hard-block input for exposed production.
- `risk = clamp(30*S + 25*T + 20*E + 25*B - 15*C, 0, 100)`, where S is CVSS/10 and the other features are in [0,1]. Release risk is the highest finding risk. Decisions are applied in this order:
  1. Hard blocks: integrity invalid, digest mismatch, reported secret, or KEV in exposed production.
  2. Risk ≥ 75 → BLOCK.
  3. Incomplete evidence → REVIEW.
  4. Risk ≥ 40 → REVIEW.
  5. Otherwise ALLOW.

  A missing scan never leads to auto-allow. A reviewer may approve a score-only review for a limited period; reviews caused by missing evidence cannot be approved.
- Verification binds the decision to digest, service, environment, run ID and commit. Policy, context or intelligence changes and TTL expiry invalidate it. No decision guarantees the absence of vulnerabilities.
- The audit log is hash-chained, but it is **not** immutable against a database administrator.

## API

The versioned API is at `/api/v1`. The unversioned `/api/...` alias still works for older scripts. Interactive docs are at `/docs` and every response carries an `X-Request-ID` header. Authenticate with `Authorization: Bearer <key>`.

| Endpoint | Purpose | Role |
|---|---|---|
| GET /api/v1/health | Liveness, version, demo flag, intel mode | public |
| GET /api/v1/session | Role bound to the presented key | any |
| POST /api/v1/assessments | Normalize and assess a release | ci |
| GET /api/v1/assessments?status=&service=&environment=&limit= | Latest decisions | any |
| GET /api/v1/assessments/{id} | Decision and approval | any |
| POST /api/v1/assessments/{id}/approve | Time-limited exception | reviewer |
| POST /api/v1/assessments/{id}/verify | Deployment authorization | ci |
| GET /api/v1/alerts | Alert outbox | any |
| GET /api/v1/audit | Verify the hash chain and list events | any |
| GET /api/v1/intel | EPSS/KEV snapshot used for scoring | any |
| GET /api/v1/policy | Policy, thresholds and asset contexts | any |

To deploy, verify with the exact artifact file:

```bash
python -m releaseguard.cli assess build/manifest.json --output build/decision.json
python -m releaseguard.cli verify build/decision.json build/manifest.json --artifact build/checkout.tar
```

Never deploy on a nonzero exit. Exit codes:

| Code | Meaning |
|---|---|
| 0 | Allowed / verified |
| 3 | REVIEW |
| 4 | BLOCK |
| 5 | Verification denied |
| 10 | Invalid request or network failure |

For a score-only REVIEW, a reviewer approves the original decision and CI verifies again with the original artifact.

### Live intelligence

`python -m releaseguard.cli refresh manifest.json` downloads the CISA KEV catalog and queries FIRST EPSS for the CVEs in the manifest. `RG_KEV_URL` and `RG_EPSS_URL` override the endpoints; any non-official endpoint produces a `demo` snapshot. Run the refresh on a trusted updater and place the snapshot at `RG_INTEL` (default `data/intelligence.json`). Stale or missing signals cause a non-allow decision. Official sources: https://www.first.org/epss/api, https://www.cisa.gov/known-exploited-vulnerabilities-catalog, https://www.first.org/cvss/v4.0/user-guide.

## Evaluation and research

```bash
python -m pytest -q
python -m scripts.evaluate
python -m scripts.calibrate   # weight fit + sensitivity analysis (synthetic rubric labels)
```

The `reports/` folder holds executed outputs:

- `test-results.txt`: test results.
- `pipeline-results.json` and `pipeline-evidence/`: end-to-end gate runs.
- `evaluation.json` and `scenarios.csv`: 12 authored scenarios over real CVE identifiers, with baseline comparisons and in-process latency.

The labels are hand-authored rubric labels, not independent expert labels or externally validated predictive performance. No ML is trained, because the proposal prioritizes a deterministic, interpretable baseline. See `docs/RESEARCH.md` for methodology.

## Production hardening backlog

- OIDC with individual identity and RBAC, tenant isolation, TLS.
- Signed scan attestations and provenance verification.
- Immutable external audit storage and report retention.
- Body and rate limits, a transactional notification worker.
- PostgreSQL/Redis and OPA integration.
- Admission control.
- Real scanner integration tests.
- External expert-labelled evaluation.

This is an end-to-end local MVP, not production-certified security software.
