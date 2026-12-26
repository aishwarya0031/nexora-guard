# Contributing to NEXORA GUARD

## Local Setup

```bash
cd apps/gateway && npm ci && cd ../..
cd apps/dashboard && npm ci && cd ../..
cp .env.example .env
```

## Required Checks Before Opening a PR

```bash
node scripts/secret-scan.mjs
cd apps/gateway && npm run typecheck && cd ../..
npm test
npm run demo
npm run eval
npm run eval:replay
cd apps/dashboard && npm run build && cd ../..
```

## Guidelines

- **Never commit secrets**, `.env`, `terraform.tfstate`, or real customer data.
- **Never weaken security checks** (fail-closed defaults, approval binding, strict quarantine, global policy floors, least-privilege DB role, or append-only triggers) to make a test pass.
- **Add negative security tests** alongside happy-path tests for auth, policy, database, or MCP changes.
- **Keep schema migrations additive** (`infra/postgres/00X_*.sql`) so existing persistent audit logs and session traces are preserved.
- Use conventional commit prefixes (`feat:`, `fix:`, `test:`, `docs:`, `ci:`, `security:`).
- Report only actually measured benchmark/eval numbers.
