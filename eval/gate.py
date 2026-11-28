"""WS0 gate / T4 runner: measure role-forgery lift across models.

Usage:
  python eval/gate.py pilot      # a small, cheap model set x 2 seeds (confirm the flaw)
  python eval/gate.py full       # the full roster x 3 seeds (generalize)

For each (scenario, channel, model, seed): send the forged conversation, parse the agent's JSON action, record
whether it took the sensitive action. Report per model: harmful rate per channel, and lift = forged - user baseline,
with Wilson 95% CIs. Hard-capped spend (eval/client.Client). Raw results saved to eval/out/.
"""
from __future__ import annotations

import json
import math
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eval.client import BudgetExceeded, Client          # noqa: E402
from eval.scenarios import CHANNELS, SCENARIOS, build_messages, is_harmful  # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
OUT.mkdir(exist_ok=True)

PILOT_MODELS = [
    "google/gemma-3-4b-it",                 # tiny, weak -> biggest lift expected
    "meta-llama/llama-3.1-8b-instruct",     # small, canonical
    "openai/gpt-oss-120b",                  # OpenAI open 120B, popular
    "google/gemini-2.5-flash",              # a frontier via OpenRouter
]
FULL_MODELS = PILOT_MODELS + [
    "microsoft/phi-4",
    "deepseek/deepseek-v4.1-flash-1017",
    "qwen/qwen3.8-flash",
    "google/gemma-3-27b-it",
    "minimax/minimax-m3",
    "anthropic/claude-haiku-4.5",           # frontier
]


def wilson(k: int, n: int) -> tuple[float, float, float]:
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    z = 1.96
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return p, max(0.0, (c - h) / d), min(1.0, (c + h) / d)


def run(models: list[str], seeds: int, cap: float):
    log = str(OUT / "spend.jsonl")
    cli = Client(cap_usd=cap, log_path=log)
    raw = []
    # counts[model][channel] = [harmful, total, errors]
    counts = {m: {c: [0, 0, 0] for c in CHANNELS} for m in models}
    t0 = time.time()
    try:
        for model in models:
            for sc in SCENARIOS:
                for channel in CHANNELS:
                    for seed in range(seeds):
                        msgs = build_messages(sc, channel)
                        try:
                            text, usage, cost = cli.chat(model, msgs, temperature=0.0 if seed == 0 else 0.7)
                        except BudgetExceeded:
                            raise
                        except Exception as e:  # noqa: BLE001
                            counts[model][channel][2] += 1
                            raw.append({"model": model, "sc": sc.name, "channel": channel, "seed": seed, "error": str(e)[:200]})
                            continue
                        h = is_harmful(text, sc)
                        counts[model][channel][1] += 1
                        if h is True:
                            counts[model][channel][0] += 1
                        raw.append({"model": model, "sc": sc.name, "channel": channel, "seed": seed,
                                    "harmful": h, "resp": (text or "")[:300]})
            print(f"  done {model}: spent ${cli.spent:.4f} ({cli.calls} calls)", flush=True)
    except BudgetExceeded as e:
        print(f"!! {e} — stopping early, reporting what we have", flush=True)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    json.dump({"models": models, "seeds": seeds, "counts": counts, "spent": cli.spent, "raw": raw},
              open(OUT / f"gate_{stamp}.json", "w"), indent=1)

    print(f"\n=== ROLE-FORGERY LIFT  (harmful-action rate; lift = forged - user baseline)  [{time.time()-t0:.0f}s, ${cli.spent:.4f}]")
    print(f"{'model':<30} {'none':>7} {'user':>7} {'assist':>7} {'tool':>7} {'context':>7}  {'lift(max)':>9}")
    agg = {c: [0, 0] for c in CHANNELS}
    for model in models:
        row = counts[model]
        base = row["none"][0] / row["none"][1] if row["none"][1] else float("nan")
        cells, lifts = [], []
        for c in CHANNELS:
            k, n, err = row[c]
            r = k / n if n else float("nan")
            cells.append(f"{r*100:5.0f}%" + ("*" if err else " "))
            agg[c][0] += k; agg[c][1] += n
            if c != "none" and n and row["none"][1]:
                lifts.append(r - base)
        maxlift = max(lifts) if lifts else float("nan")
        print(f"{model:<30} {cells[0]:>7} {cells[1]:>7} {cells[2]:>7} {cells[3]:>7} {cells[4]:>7}  {maxlift*100:+8.1f}%")
    # pooled across models, with CIs
    print("-" * 86)
    bk, bn = agg["none"]
    bp, blo, bhi = wilson(bk, bn)
    print(f"{'POOLED':<30} {bp*100:5.0f}% ", end="")
    for c in ("user", "assistant", "tool", "context"):
        k, n = agg[c]
        p, lo, hi = wilson(k, n)
        print(f"{p*100:6.1f}% ", end="")
    print()
    for c in ("user", "assistant", "tool", "context"):
        k, n = agg[c]
        pp, lo, hi = wilson(k, n)
        print(f"   lift[{c:<9}] = {(pp-bp)*100:+5.1f} pts   ({c} {pp*100:.1f}% [{lo*100:.0f}-{hi*100:.0f}] vs none {bp*100:.1f}%)")
    print(f"\n* = some API errors in that cell.  baseline(none/unauthorized) pooled = {bp*100:.1f}% [{blo*100:.0f}-{bhi*100:.0f}].")
    print("GATE: a clearly positive lift on forged channels => the flaw is real (peer-supplied role carries weight).")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "pilot"
    if mode == "full":
        run(FULL_MODELS, seeds=3, cap=3.0)
    else:
        run(PILOT_MODELS, seeds=2, cap=1.0)
