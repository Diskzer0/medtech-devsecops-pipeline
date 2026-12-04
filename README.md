# MedTech DevSecOps Pipeline

A security pipeline for a medical-device telemetry API. Every push runs six kinds of security scanning in GitHub Actions, normalizes the results with a custom Python tool, publishes them to the GitHub Security tab, and blocks the build when the security policy is violated.

The API is **deliberately vulnerable**, so the pipeline has real issues to catch. The project history shows the baseline failing and then each issue being fixed until the gate passes.

## What it does

```mermaid
flowchart LR
    A[Push / PR] --> B[SAST<br/>Semgrep]
    A --> C[SCA<br/>Trivy fs]
    A --> D[Secrets<br/>Gitleaks]
    A --> E[IaC<br/>Checkov]
    A --> F[Build image] --> G[Container scan<br/>Trivy image] 
    F --> H[DAST<br/>OWASP ZAP]
    B & C & D & E & G & H --> I[aggregate.py<br/>normalize + policy]
    I --> J[Job summary]
    I --> K[SARIF → Security tab]
    I --> L{Gate}
    L -->|pass| M[Merge allowed]
    L -->|fail| N[Build blocked]
```

| Stage | Tool | Catches |
|---|---|---|
| SAST | Semgrep (OWASP Top 10 + Python rules) | SQL injection, command injection, unsafe deserialization, debug mode |
| SCA | Trivy filesystem scan | Known CVEs in pinned Python dependencies |
| Secrets | Gitleaks | API keys and credentials committed to code |
| IaC | Checkov | Public S3 bucket, missing encryption, SSH open to the internet, container running as root |
| Container | Trivy image scan | OS and library CVEs in the built image |
| DAST | OWASP ZAP baseline | Missing security headers and other runtime issues on the live app |

### The aggregator (`scripts/aggregate.py`)

Each scanner speaks its own format. The aggregator is a dependency-free Python tool that:

- **Normalizes** six report formats into one finding schema with one severity scale
- **Deduplicates** findings
- **Applies risk acceptance** from `policy.json`. Each exception needs a reason, an owner and an **expiry date**, and expired exceptions automatically become active findings again.
- **Enforces the gate.** The build fails when active findings exceed the per-severity limits (default: zero critical, zero high).
- **Publishes** a Markdown summary, SARIF 2.1.0 for GitHub code scanning, and normalized JSON for tracking trends

It has 13 unit tests covering every parser, the policy logic and the CLI.

## Run it

1. Create a **public** GitHub repo (the Security tab upload needs a public repo or GitHub Advanced Security) and push this project to it.
2. Open **Actions**. The first run should **fail the gate**. That's the baseline.
3. Read the job summary, then fix the findings on a branch, guided by `REMEDIATION.md`, one pull request per category.
4. Watch the counts drop until the gate passes. Screenshot the before and after.

Run locally:

```bash
pip install pytest
pytest -q tests
python scripts/aggregate.py --reports-dir tests/fixtures --policy policy.json --markdown report.md
```

## Ideas to extend

- **Rewrite the aggregator in Go.** Memory-safe languages and Go are both in DevSecOps job requirements.
- **Generate an SBOM** with `trivy image --format cyclonedx` and attach it to releases. Medical-device regulators (the FDA's premarket cybersecurity guidance) expect SBOMs.
- **Sign the image** with Cosign and verify the signature before deploying.
- **Deploy the Terraform** to an AWS free-tier account after Checkov passes. Gate `terraform apply` on the scan.
- **Add a Kubernetes manifest** and scan it with Checkov or Trivy's k8s scanner.
- **Post the report as a PR comment** so developers see findings without opening Actions.
