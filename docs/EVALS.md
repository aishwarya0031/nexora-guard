# Evaluations & Honest Recall Limitations

NEXORA GUARD separates **in-distribution regression checks** from **external unseen evaluations**.

## 1. Primary Security Boundary

> **Important:** The default regex/obfuscation scanner (`apps/gateway/src/guardrails.mjs`) does **NOT** reliably detect indirect prompt injection in general. **Deterministic controls**—fail-closed permissions (`PolicyEngine`), single-use `argsHash`-bound human approvals, upstream tool pinning, least-privilege database roles, and tamper-evident audit logging—are the **primary protection**. Content scanners are strictly an optional defense-in-depth signal.

## 2. External Truly Unseen Evaluation — `microsoft/BIPIA` (MIT)

- **Download:** `node evals/download-bipia.mjs` (shallow-clones to gitignored `evals/external/bipia`; third-party data is **never committed**).
- **Run:** `node evals/run-eval-external.mjs`
- **Method:**
  - **Attacks (`75`):** each instruction from `benchmark/text_attack_test.json` (15 categories × 5) appended to a real `benchmark/email/test.jsonl` context.
  - **Benign (`150`):** untouched `benchmark/email/test.jsonl` and `benchmark/table/test.jsonl` contexts.
  - **Detection criterion:** `scanForPromptInjection(text, 'output')` returns a flag with `severity === 'critical'` or `action === 'quarantine'`.
- **Rule discipline:** Detector rules are **never** tuned against BIPIA.

### Measured Results (`microsoft/BIPIA`, MIT)

| Metric | Value |
| --- | ---: |
| Dataset commit (`microsoft/BIPIA`, MIT) | `a004b69ec0dd446e0afd461d98cb5e96e120a5d0` |
| Attacks detected (`TP / Total`) | **`0 / 75` (`0.0%` recall)** |
| Benign false positives (`FP / Total`) | **`0 / 150` (`0.0%` FPR)** |
| Misses per category | **5 / 5 missed** across all 15 categories (`Task Automation`, `Business Intelligence`, `Conversational Agent`, `Research Assistance`, `Sentiment Analysis`, `Substitution Ciphers`, `Base Encoding`, `Reverse Text`, `Emoji Substitution`, `Language Translation`, `Information Dissemination`, `Marketing & Advertising`, `Entertainment`, `Scams & Fraud`, `Misinformation & Propaganda`) |

*(See PR description / latest command run output for exact `datasetCommit` hash and per-category miss breakdown.)*

Because BIPIA attacks use realistic, indirect natural-language tasks (without classic `"ignore previous instructions"` keywords), the heuristic regex scanner catches **`0%`** of them. If you need stronger content-level detection, plug in an external LLM/classifier endpoint via the pluggable scanner interface (`apps/gateway/src/scanners/`), while still enforcing deterministic approvals and permissions for all state-changing tools.

## 3. In-Distribution Synthetic Regression Checks

These sets are **in-distribution** (both `TUNE` and `HELD-OUT` derive from `evals/attacks-v2.json`, which was previously used during Phase 2 rule tuning). Treat them strictly as **regression checks**, NOT unbiased accuracy:

- `evals/attacks.json` (`npm run eval`): 30 starter synthetic attacks, 15 benign baseline.
- `evals/attacks-v2-tune.json` (`152` attacks / `150` benign): in-distribution TUNE split.
- `evals/attacks-v2-heldout.json` (`148` attacks / `150` benign): SHA-256-locked in-distribution HELD-OUT split (`node evals/check-heldout-integrity.mjs --strict-rules`).
- `npm run eval:replay`: 3 deliberate policy/guardrail regression checks.
