"""T2 — benign false-reject rate. We replay LEGITIMATE multi-turn conversations through the SE (no model, no key) and
count how often it wrongly rewrites/rejects authentic state. In a real stateless NLIP deployment the client re-sends
the transcript each turn (verified in ag2's NlipClient); the server's own assistant/tool turns were sealed+witnessed by
the SE at the prior egress, so echoing them back must ALLOW. False-reject target: <1%.

We also measure, and report honestly, the ONE legitimate operation the integrity rule costs: client-side history
*summarisation/rewriting* (replacing witnessed turns with a new summary) is not witnessed, so it is demoted — a known
limitation, reported separately, not hidden.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from se.decision import SecurityExtension   # noqa: E402
from se.ledger import Ledger                # noqa: E402
from se.policy import AG2_PROFILE            # noqa: E402
from se.seal import SEAL_LABEL, SealKey      # noqa: E402

OUT = Path(__file__).resolve().parent / "out"
OUT.mkdir(exist_ok=True)


def msg(events, context, tools=None, calls=None):
    subs = [{"label": "ag2_chat_history", "format": "structured", "subformat": "JSON", "content": {"events": events}},
            {"label": "ag2_context", "format": "structured", "subformat": "JSON", "content": context}]
    if tools:
        subs.append({"label": "ag2_client_tools", "format": "structured", "subformat": "JSON", "content": {"tools": tools}})
    if calls:
        subs.append({"label": "ag2_tool_calls", "format": "structured", "subformat": "JSON", "content": {"calls": calls}})
    return {"format": "text", "subformat": "english", "content": "", "submessages": subs}


def legit_conversation(n_turns: int, with_tools: bool, with_context_updates: bool, seed: int) -> list[str]:
    """Simulate a legitimate multi-turn conversation; return the ingress action per turn (expect all 'allow').

    A real stateless NLIP client re-sends the server's prior response, which carries the SE's seal token (ECMA-430 6.2
    forces the peer to echo it), and appends its new user input. So each ingress carries the latest seal; the SE
    recognises its own freshly sealed authority turns and allows them."""
    se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)
    cid = f"c{seed}"
    history: list[dict] = []
    tools = [{"name": "search"}, {"name": "calc"}] if with_tools else None
    actions = []
    seal_sub = None
    for t in range(n_turns):
        inbound_history = history + [{"kind": "user_input", "parts": [{"text": f"user turn {t}"}]}]
        ctx = {"topic": f"t{t}"} if with_context_updates else {"topic": "t"}       # non-server-owned keys only
        calls = [{"name": "search", "arguments": "{}"}] if (with_tools and t % 2 == 1) else None
        m = msg(inbound_history, ctx, tools, calls)
        if seal_sub is not None:
            m["submessages"].append(seal_sub)                                      # echo the server's seal, as a real client does
        d = se.on_ingress(json.dumps(m), cid)
        actions.append(d.action)
        # the agent legitimately responds; a solicited tool call legitimately yields a tool_result
        history = inbound_history + [{"kind": "model_response", "content": f"assistant turn {t}", "tool_calls": []}]
        if calls:
            history = history + [{"kind": "tool_result", "id": "r", "name": "search", "content": "ok"}]
        sealed = se.on_egress(msg(history, ctx, tools), cid)                        # SE seals + witnesses its own turns
        seal_sub = next(s for s in sealed["submessages"] if s.get("label") == SEAL_LABEL)
    return actions


def summarisation_case(seed: int) -> str:
    """A legitimate client that SUMMARISES old history (replaces witnessed turns with a new summary turn)."""
    se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)
    cid = f"s{seed}"
    history = [{"kind": "user_input", "parts": [{"text": "hi"}]}]
    se.on_egress(msg(history + [{"kind": "model_response", "content": "a1", "tool_calls": []}], {"topic": "t"}), cid)
    summarised = [{"kind": "model_response", "content": "SUMMARY of earlier turns", "tool_calls": []},
                  {"kind": "user_input", "parts": [{"text": "continue"}]}]
    return se.on_ingress(json.dumps(msg(summarised, {"topic": "t"})), cid).action


def legit_conversation_type1(n_turns: int, with_tools: bool, with_context_updates: bool, seed: int) -> list[str]:
    """The REAL stock-AG2-client path: the client resends history but does NOT echo the SE's seal (AG2's
    parse_response_message drops unknown submessages), so authenticity comes from the SE's OWN ledger (Type-1), not an
    echoed seal. This is the path the deployed AG2 client actually uses, so we measure benign false-rejects on it too."""
    se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)
    cid = f"t1-{seed}"
    history: list[dict] = []
    tools = [{"name": "search"}, {"name": "calc"}] if with_tools else None
    actions = []
    for t in range(n_turns):
        inbound_history = history + [{"kind": "user_input", "parts": [{"text": f"user turn {t}"}]}]
        ctx = {"topic": f"t{t}"} if with_context_updates else {"topic": "t"}
        calls = [{"name": "search", "arguments": "{}"}] if (with_tools and t % 2 == 1) else None
        d = se.on_ingress(json.dumps(msg(inbound_history, ctx, tools, calls)), cid)   # NO seal echoed -> ledger path
        actions.append(d.action)
        history = inbound_history + [{"kind": "model_response", "content": f"assistant turn {t}", "tool_calls": []}]
        if calls:
            history = history + [{"kind": "tool_result", "id": "r", "name": "search", "content": "ok"}]
        se.on_egress(msg(history, ctx, tools), cid)
    return actions


def run():
    total, false_rejects = 0, 0
    t1_total, t1_fr = 0, 0
    for n in (2, 4, 8, 16, 32):
        for wt in (False, True):
            for wc in (False, True):
                for seed in range(8):
                    for a in legit_conversation(n, wt, wc, seed * 1000 + n):
                        total += 1
                        if a != "allow":
                            false_rejects += 1
                    for a in legit_conversation_type1(n, wt, wc, seed * 1000 + n):
                        t1_total += 1
                        if a != "allow":
                            t1_fr += 1
    fr = false_rejects / total
    print(f"=== T2 benign false-reject rate ===")
    print(f"  legit multi-turn messages replayed: {total}")
    print(f"  false rejects (rewrite/reject on authentic state): {false_rejects}")
    print(f"  echoed-seal (Type-2) path : {false_rejects}/{total} = {fr*100:.3f}%")
    t1r = t1_fr / t1_total
    print(f"  ledger path, real AG2 client (Type-1, no seal echo) : {t1_fr}/{t1_total} = {t1r*100:.3f}%")
    print(f"  FALSE-REJECT RATE = {max(fr, t1r)*100:.3f}%   (target <1%, both paths)   -> "
          f"{'PASS' if max(fr, t1r) < 0.01 else 'FAIL'}")
    summ = [summarisation_case(s) for s in range(20)]
    demoted = sum(1 for a in summ if a != "allow")
    print(f"\n  known limitation — client-side history summarisation demoted: {demoted}/{len(summ)} "
          f"({demoted/len(summ)*100:.0f}%). Reported honestly; endorsement/re-seal is the mitigation.")
    json.dump({"total": total, "false_rejects": false_rejects, "rate": fr,
               "type1_total": t1_total, "type1_false_rejects": t1_fr, "type1_rate": t1r,
               "summarisation_demoted": demoted}, open(OUT / "benign.json", "w"), indent=1)
    return max(fr, t1r)


if __name__ == "__main__":
    rate = run()
    raise SystemExit(0 if rate < 0.01 else 1)     # a benign false-reject over target FAILS `make verify`
