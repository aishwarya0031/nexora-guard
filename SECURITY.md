# Security Policy

## Supported Versions

NEXORA GUARD is under active pre-1.0 GA engineering (`main` branch). Security fixes are applied on `main` only.

| Version | Supported |
| --- | --- |
| `main` (Phase 4 launch branch) | Yes |
| `v1.0.0` (legacy single-tenant) | Critical security fixes only — migrate to `main` |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report privately via **GitHub Private Vulnerability Reporting** (`Security → Report a vulnerability`) on:
`https://github.com/aishwarya0031/nexora-guard`

Include:
1. Affected component, route, or file path.
2. Minimal reproduction steps (using synthetic data only — never include real customer secrets).
3. Impact assessment (e.g., cross-tenant access, auth bypass, SSRF, approval replay, audit tampering).

Target acknowledgement: within **72 hours**. Coordinated disclosure is preferred once a fix is merged.

## Honest Security Scope & Limitations

- **Deterministic controls are the primary defense:** per-tenant RBAC, PostgreSQL Row-Level Security (`FORCE RLS`), least-privilege `nexora_app` role, human approval bindings, tool schema pinning, SSRF egress filtering, and tamper-evident Ed25519-checkpointed audit chains.
- **Heuristic prompt-injection scanner is NOT a general defense:** On the truly unseen public `microsoft/BIPIA` benchmark (`evals/run-eval-external.mjs`), the default regex scanner measured **`0/75` attacks detected (`0/150` false positives)**. Never rely on regex guardrails alone to neutralize indirect prompt injection.
- **Not externally audited / not SOC 2 certified:** This repository has not undergone third-party penetration testing or formal compliance certification.
- **Stripe billing:** Implemented behind `STRIPE_ENABLED=false` with pure HMAC-SHA256 webhook verification and idempotency; **not verified in live Stripe mode**.
