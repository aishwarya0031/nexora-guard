# External Public Prompt-Injection Evaluation Datasets

NEXORA GUARD's built-in heuristic detectors (`apps/gateway/src/guardrails.mjs`) are **regex/obfuscation-based heuristics**, NOT semantic LLM classifiers.

Our synthetic corpus (`evals/attacks-v2.json`) was split 50/50 into:
- `evals/attacks-v2-tune.json` (`TUNE` split — may be inspected when adjusting rules)
- `evals/attacks-v2-heldout.json` (`HELD-OUT` split — locked by SHA-256 in `evals/heldout-lock.json`, checked by `evals/check-heldout-integrity.mjs`)

> **Important honesty note:** Because both `TUNE` and `HELD-OUT` came from `evals/attacks-v2.json`—which was **previously used during Phase 2 rule tuning**—even a high score on `attacks-v2-heldout.json` is only a **regression check**, **not** an unbiased measure of real-world accuracy. For real unseen evaluation, run the detectors against the external public datasets below (kept out of Git under `evals/external/`).

## Catalog of Public Datasets (Not Committed)

| Dataset | Source | License | Notes |
| --- | --- | --- | --- |
| `deepset/prompt-injections` | https://huggingface.co/datasets/deepset/prompt-injections | Apache-2.0 | Direct prompt-injection vs. benign prompts (`train`/`test` splits). Downloaded locally by script only; never committed. |
| `microsoft/BIPIA` | https://github.com/microsoft/BIPIA | MIT | Indirect prompt-injection benchmark covering emails, tables, code, and web snippets — closely matches MCP tool-output threats. |
| `HumanCompatibleAI/tensor-trust-data` | https://github.com/HumanCompatibleAI/tensor-trust-data | MIT | Large adversarial prompt-injection and defense dataset from the Tensor Trust game. |
| `ProtectAI/prompt-injection` | https://huggingface.co/datasets/ProtectAI/prompt-injection | Check model/dataset card before redistribution | Verify upstream license terms before automated use or redistribution; not downloaded by default. |

## Downloading Optional External Held-Out Datasets

Run manually with network access (datasets are stored in gitignored `evals/external/`):

```bash
node evals/download-public-datasets.mjs --dataset deepset
```

Never commit downloaded dataset files into this repository. Record dataset version, commit/revision hash, license, and exact measured precision/recall/FPR whenever publishing external evaluation results.
