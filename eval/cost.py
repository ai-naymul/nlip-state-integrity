"""T3 — the SE's "security tax": per-message overhead at the NLIP boundary, measured against the 5-10 ms per-hop
budget that judges Sinha & Das (2610.04053, "The Cost of a Hop") report and name as having an UNMEASURED security
cost. No model, no API key — pure deterministic timing.

Reports, per history length, the p50/p99 of egress (witness+chain+seal) and ingress (parse+verify+sanitize), plus the
bytes the seal adds, and a concurrency sweep. Run: <venv>/bin/python eval/cost.py
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from se.decision import SecurityExtension   # noqa: E402
from se.ledger import Ledger                # noqa: E402
from se.policy import AG2_PROFILE            # noqa: E402
from se.seal import SealKey                  # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
OUT.mkdir(exist_ok=True)


def make_msg(n_events: int) -> dict:
    events = []
    for i in range(n_events):
        if i % 2 == 0:
            events.append({"kind": "user_input", "parts": [{"text": f"message {i} " + "x" * 40}]})
        else:
            events.append({"kind": "model_response", "content": f"reply {i} " + "y" * 40, "tool_calls": []})
    return {"format": "text", "subformat": "english", "content": "",
            "submessages": [{"label": "ag2_chat_history", "format": "structured", "subformat": "JSON",
                             "content": {"events": events}},
                            {"label": "ag2_context", "format": "structured", "subformat": "JSON",
                             "content": {"topic": "demo"}}]}


def ms(xs):
    return (statistics.median(xs) * 1000, (sorted(xs)[int(len(xs) * 0.99)] if len(xs) > 1 else xs[0]) * 1000)


def bench(lengths=(1, 5, 20, 50, 100, 200), iters=200):
    print(f"{'hist_len':>8} {'egress p50':>11} {'egress p99':>11} {'ingress p50':>12} {'ingress p99':>12} {'seal bytes':>11}")
    rows = []
    for n in lengths:
        se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)
        msg = make_msg(n)
        sealed = se.on_egress(msg, "c")                 # "c" is now at turn 1 with this exact sealed head
        seal_bytes = len(json.dumps(next(s for s in sealed["submessages"] if s.get("label") == "nlip_se_seal")))
        raw = json.dumps(sealed).encode()
        et, it = [], []
        for k in range(iters):
            # egress cost on a fresh conversation; ingress cost on the AUTHENTIC steady-state path (a valid seal over
            # "c" that matches the ledger head -> signature verified, freshness checked, state allowed).
            t = time.perf_counter(); se.on_egress(msg, f"e{k}"); et.append(time.perf_counter() - t)
            t = time.perf_counter(); se.sanitize_body(raw, "c"); it.append(time.perf_counter() - t)
        e50, e99 = ms(et); i50, i99 = ms(it)
        print(f"{n:>8} {e50:>9.3f}ms {e99:>9.3f}ms {i50:>10.3f}ms {i99:>10.3f}ms {seal_bytes:>11}")
        rows.append({"hist_len": n, "egress_p50_ms": e50, "egress_p99_ms": e99,
                     "ingress_p50_ms": i50, "ingress_p99_ms": i99, "seal_bytes": seal_bytes})
    return rows


def concurrency(n=50, workers=(1, 10, 50, 100), iters=400):
    print(f"\nconcurrency (hist_len={n}, ingress sanitize):")
    se = SecurityExtension(SealKey.generate(), Ledger(str(OUT / "cost_ledger.sqlite")), AG2_PROFILE)
    raw = json.dumps(se.on_egress(make_msg(n), "c")).encode()
    rows = []
    for w in workers:
        t = time.perf_counter()
        with ThreadPoolExecutor(w) as ex:
            list(ex.map(lambda _: se.sanitize_body(raw, "c"), range(iters)))
        dt = time.perf_counter() - t
        tput = iters / dt
        print(f"  workers={w:>3}  {tput:>8.0f} msg/s  ({dt*1000/iters:.3f} ms/msg wall)")
        rows.append({"workers": w, "throughput_msg_s": tput})
    (OUT / "cost_ledger.sqlite").unlink(missing_ok=True)
    return rows


if __name__ == "__main__":
    print("=== T3: SE per-message overhead vs the 5-10 ms NLIP hop budget (2610.04053) ===")
    rows = bench()
    crows = concurrency()
    json.dump({"per_length": rows, "concurrency": crows}, open(OUT / "cost.json", "w"), indent=1)
    p99_50 = next(r["ingress_p99_ms"] for r in rows if r["hist_len"] == 50)
    worst = max(r["ingress_p99_ms"] for r in rows)
    # The meaningful bar is the 5-10 ms NLIP network hop (2610.04053), not a fixed sub-ms target: exact timing is
    # hardware-dependent, so we pass as long as the SE stays well within one hop (p99 under 5 ms at realistic lengths).
    HOP_MS = 5.0
    print(f"\ningress p99 at 50 turns = {p99_50:.3f} ms; worst across 1-200 turns = {worst:.3f} ms; "
          f"fail line: p99 at 50 turns >= {HOP_MS} ms (the low end of the 5-10 ms hop budget)")
    raise SystemExit(0 if p99_50 < HOP_MS else 1)
