# CI/CD architecture and operational contract

## Three GitHub Actions workflows

All three live in the repository-root `.github/workflows/` and set `defaults.run.working-directory: releaseguard_v2`. Artifact upload and download paths are given relative to the repository root.

| File | Trigger | Contract |
|---|---|---|
| `test.yml` | push / PR / manual | Tests, research replay, JS syntax check and report upload |
| `gate-demo.yml` | push / PR / manual | Tests → build actual Python zipapp → upload → matrix downloads → checksum → HTTP assessment and verification → conditional real process launch → health probe |
| `live-security-cd.yml` | manual on main | Tests → Docker build → save tar → Trivy/Semgrep/Gitleaks → validated manifest → live EPSS/KEV → HTTP gate → verify tar → load image → check immutable image ID → isolated container deployment → health probe → cleanup |

The synthetic workflow is an automated acceptance test: expected refusals pass the test. The live workflow is strict: a REVIEW/BLOCK, missing report, scanner failure, unavailable intelligence, API error or verification failure stops the deployment step. `set -euo pipefail` is used for the shell boundary; no `continue-on-error` is used. The live deployment targets a disposable runner, not a persistent production system. It does not implement live human approval; the approval flow is implemented and demonstrated in the local evaluation and dashboard. Do not use the lab's demo mode outside the lab.

## CLI contract

- `python -m releaseguard.cli assess MANIFEST --output decision.json`: 0 ALLOW, 3 REVIEW, 4 BLOCK, 10 invalid input/API/network.
- `python -m releaseguard.cli verify decision.json MANIFEST --artifact PATH`: 0 verified, 5 denied (including actual bytes mismatch), 10 invalid input/API/network. `--artifact` is mandatory. The gate binds digest, service, environment, run ID, commit, policy/context/intelligence hashes and expiry. A score-only REVIEW can be verified after approval. Verification is not a durable deployment token; perform it immediately before deployment and control the artifact directory against concurrent writes.
- `python -m releaseguard.cli refresh MANIFEST`: refresh the snapshot from CISA KEV and FIRST EPSS. `RG_KEV_URL` and `RG_EPSS_URL` override the endpoints (for example the gate's `/mock/...` routes in demo mode); a snapshot from any non-official endpoint is stamped `mode: demo` and refused unless `RG_DEMO=1`. Run in a trusted context; missing CVE scores or stale EPSS dates hold the release. KEV's cumulative catalog publication timestamp can be old when unchanged; retrieval freshness is what matters.

## Live evidence assumptions

The live workflow scans the checked-out workload's source and the exact image archive produced by the same runner. The workload image is based on `python:3.13-alpine`, which keeps the OS package set small. On a Debian base, many unfixed CVEs and Debian `TEMP-` identifiers have no EPSS score, so the gate would correctly hold the release for review. Source and image provenance are assumed to be protected by trusted checkout, workflow, runner and job scope; the helper computes file SHA-256 and validates scan shapes. The `integrity=verified` in this isolated lab means trusted local chain of custody and bytes check, **not** Cosign/signature verification. Reports are not cryptographically authenticated. The Semgrep policy is three illustrative checked-in rules, not comprehensive coverage. Gitleaks scans current workload source rather than all repository history. Trivy uses a remote vulnerability database. Only sanitized decisions and deployment evidence are uploaded in live CI; raw scanner reports stay in the ephemeral runner. The image ID is not a registry manifest digest; a real registry-based release should verify and deploy an OCI digest with signed provenance.

Tool references: [Trivy archive mode](https://trivy.dev/docs/latest/guide/target/container_image/), [Semgrep CLI](https://semgrep.dev/docs/cli-reference), [Gitleaks CLI](https://github.com/gitleaks/gitleaks), [GitHub environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments), [FIRST EPSS](https://www.first.org/epss/api), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## Moving from lab to production

Use protected `main`, required reviews/checks, trusted centrally controlled workflow, immutable action SHA and reviewed scanner/base-image digests, isolated runners, separate least-privilege deploy identity, environment approvals and OIDC, TLS, signed provenance/scan attestations, and admission control that refuses unauthorized image digests. The default workflow uses version tags for lab convenience; it is not a supply-chain trust policy. Add independent deployment credentials only in the protected deployment boundary. Do not grant untrusted PRs secrets or cloud access. The ephemeral lab workflow has no external deployment credentials. A CI author with control over the trusted pipeline could fabricate evidence or bypass the gate, so CI trust separation and external enforcement are mandatory for real production.
