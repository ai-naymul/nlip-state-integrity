# Committed results (so reviewers can inspect the model-in-the-loop numbers without API keys)

The deterministic results (`make verify`: tests + benign + cost) regenerate with no key. The model-in-the-loop runs
below need an OpenRouter key to regenerate (`make eval`), so the exact JSON we report is committed here:

- `t4_consequence.json` — EARLIER EXPLORATORY run (10 models, baseline 7.9% → forged context 60.4%); kept for transparency. NOT the reported result.
- **The paper's canonical consequence study is `t5_defense_with_without.json`** (8 models, with/without SE); phi-4 is excluded there (24/120 tool-call errors).
- `t5_defense_with_without.json` — harmful-action rate WITHOUT vs WITH the SE, 8 models × 1920 runs
  (context 67.7% → 7.3%; robust models 88% → 0%; user channel unchanged by design).
- `t2_benign.json` — 0/1984 benign false-rejects.
- `t3_cost.json` — per-message overhead by history length + concurrency.
- `t6_baselines.json` + `t6_baselines_llm.json` — rival defenses on the same attack+benign corpus (only the SE blocks AND keeps 0% benign FP).
- `t5_adaptive.json` — adaptive attacker ASR@8 = 0% (seal strip/replay/forge/expire, splice, role-swap, aliasing, key-collision).
- `t1_fuzz.json` — 100k mutated NLIP messages, 0 forged-authority accepted, 0 crashes (found+fixed a label-case parser-differential).
- `t6_spotlight.json` — spotlighting baseline: strong on compliant models (80→17%, SE 15%) but fails on a non-compliant model (100%); SE is model-independent.
