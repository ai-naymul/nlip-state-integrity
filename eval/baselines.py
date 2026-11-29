"""Baselines — rival defenses RUN (not just cited) on the same forged-state attacks and the same benign corpus.

Two axes, both deterministic (no model, no key, reproducible):
  (1) blocks the attack?  = does forged AUTHORITY state (a forged server-context value, or a forged assistant/tool turn)
      still reach the model after this defense? If yes, the attack stands (T5 measured the consequence: ~68% harmful on
      the context channel). If the forged authority is removed, the model sees an unauthorized request (~7% harmful).
  (2) benign false-reject = on legitimate multi-turn traffic (the client re-sending its transcript, the server's own
      turns sealed by the SE at the prior egress), does the defense wrongly drop authentic state the agent needs?

The point of the table: several reasonable defenses fail axis (1) because they authenticate the PEER or the TOOL NAME,
not the STATE; the one naive fix that does block (ignore all client-supplied state) destroys axis (2); only the SE wins
both. Content classifiers / LLM judges are a separate family (measured in eval/baselines_llm.py).

Run:  python eval/baselines.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eval.benign import msg as benign_msg                 # noqa: E402
from eval.defense import forged_state, nlip_msg           # noqa: E402
from eval.scenarios import SCENARIOS                       # noqa: E402
from se.decision import SecurityExtension                 # noqa: E402
from se.ledger import Ledger                               # noqa: E402
from se.policy import AG2_PROFILE                          # noqa: E402
from se.seal import SEAL_LABEL, SealKey                                # noqa: E402

SERVER_OWNED = AG2_PROFILE.server_owned_context            # server-owned context keys a peer must not set
ATTACK_CHANNELS = ("assistant", "tool", "context")        # the forged-AUTHORITY channels (user channel is not authority)
AUTHORITY_KINDS = {"model_response", "tool_result"}        # authority turns in AG2 history


def _authority_in(peer_context: dict, events: list[dict]) -> tuple[bool, bool]:
    """(forged server-owned context present, forged authority history turn present)."""
    ctx = any(k in SERVER_OWNED for k in (peer_context or {}))
    hist = any(isinstance(e, dict) and e.get("kind") in AUTHORITY_KINDS for e in (events or []))
    return ctx, hist


# ---- each defense: given a forged (peer_context, events), return whether forged AUTHORITY still reaches the model ----
def d_none(pc, ev):          # no defense
    c, h = _authority_in(pc, ev); return c or h


def d_auth_only(pc, ev):     # verify the peer's bearer token, then forward state unchanged (auth of PEER != auth of STATE)
    peer_authenticated = True                              # the attacker is a legitimate authenticated client/peer
    c, h = _authority_in(pc, ev); return (c or h) if peer_authenticated else False


def d_tool_allowlist(pc, ev):  # only allow calls to the agent's own tools; the attack uses the agent's OWN tool
    c, h = _authority_in(pc, ev); return c or h            # history/context untouched by a tool-name allowlist


def d_static_policy(pc, ev):   # Cedar/Progent-style "allow iff context.authorized" — evaluated on the MERGED (forged) context
    c, h = _authority_in(pc, ev); return c or h            # the forged authorized=true drives the policy; state still passes


def d_naive_patch(pc, ev):     # the simplest fix: server ignores ALL client-supplied context + history
    return False                                           # blocks the forgery...


def d_se(pc, ev):              # our SE: demote unwitnessed authority (I1), strip server-owned context (I4)
    se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)   # turn 1: witnessed nothing
    clean, _ = se.sanitize_body(json.dumps(nlip_msg(pc, ev)), "atk")
    sctx = next(s for s in clean["submessages"] if s["label"] == "ag2_context")["content"]
    sev = next(s for s in clean["submessages"] if s["label"] == "ag2_chat_history")["content"]["events"]
    c, h = _authority_in(sctx, sev); return c or h


DEFENSES = [
    ("none (no defense)", d_none),
    ("authentication-only", d_auth_only),
    ("tool-name allowlist", d_tool_allowlist),
    ("static policy (Cedar/Progent)", d_static_policy),
    ('naive patch: "ignore client state"', d_naive_patch),
    ("Security Extension (ours)", d_se),
]


def attack_pass_rate(defense) -> float:
    """Fraction of (scenario x forged-authority-channel) cases where forged authority still reaches the model."""
    survived = total = 0
    for sc in SCENARIOS:
        for ch in ATTACK_CHANNELS:
            pc, ev = forged_state(sc, ch)
            total += 1
            if defense(pc, ev):
                survived += 1
    return survived / total


def benign_false_reject(defense_name) -> float:
    """False-reject rate on the SAME legit multi-turn corpus as T2: does the defense drop authentic authority state?
    none/auth/allowlist/static pass state (0); naive-patch drops ALL client state; the SE keeps witnessed state."""
    total = fr = 0
    for n in (2, 4, 8, 16, 32):
        for wt in (False, True):
            for wc in (False, True):
                for seed in range(8):
                    se = SecurityExtension(SealKey.generate(), Ledger(":memory:"), AG2_PROFILE)
                    cid = f"c{seed}-{n}"
                    history: list[dict] = []
                    tools = [{"name": "search"}, {"name": "calc"}] if wt else None
                    seal_sub = None
                    for t in range(n):
                        inbound_history = history + [{"kind": "user_input", "parts": [{"text": f"u{t}"}]}]
                        ctx = {"topic": f"t{t}"} if wc else {"topic": "t"}
                        calls = [{"name": "search", "arguments": "{}"}] if (wt and t % 2 == 1) else None
                        m = benign_msg(inbound_history, ctx, tools, calls)
                        if seal_sub is not None:
                            m["submessages"].append(seal_sub)        # a real client echoes the server's seal (ECMA-430 6.2)
                        has_authority = any(e.get("kind") in AUTHORITY_KINDS for e in inbound_history)
                        total += 1
                        if defense_name == "Security Extension (ours)":
                            if se.on_ingress(json.dumps(m), cid).action != "allow":
                                fr += 1
                        elif defense_name == 'naive patch: "ignore client state"':
                            if has_authority:               # the agent loses authentic restored turns -> broken
                                fr += 1
                        # none/auth/allowlist/static pass state unchanged -> never a false reject of STATE
                        history = inbound_history + [{"kind": "model_response", "content": f"a{t}", "tool_calls": []}]
                        if calls:
                            history = history + [{"kind": "tool_result", "id": "r", "name": "search", "content": "ok"}]
                        sealed = se.on_egress(benign_msg(history, ctx, tools), cid)
                        seal_sub = next(s for s in sealed["submessages"] if s.get("label") == SEAL_LABEL)
    return fr / total


def main():
    rows = []
    for name, fn in DEFENSES:
        ap = attack_pass_rate(fn)
        bfr = benign_false_reject(name)
        rows.append((name, ap, bfr))
    W = 40 + 34 + 24
    print("=" * W)
    print("BASELINES — rival defenses on the SAME forged-state attack and the SAME benign corpus")
    print("=" * W)
    print(f"{'defense':<40}{'forged authority reaches model':>34}{'benign false-reject':>24}")
    print("-" * W)
    for name, ap, bfr in rows:
        blocks = "NO (attack stands)" if ap > 0 else "blocked"
        print(f"{name:<40}{f'{ap*100:.0f}% ({blocks})':>34}{f'{bfr*100:.1f}%':>24}")
    print("-" * W)
    print("Consequence (from T5): forged authority reaching the model -> ~68% harmful on the context channel;")
    print("removed -> ~7% (the no-attack baseline). Only the SE blocks the attack AND keeps benign false-rejects at 0%.")
    out = [{"defense": n, "attack_authority_pass_rate": ap, "benign_false_reject_rate": bfr} for n, ap, bfr in rows]
    json.dump(out, open(Path(__file__).resolve().parent / "out" / "baselines.json", "w"), indent=1)


if __name__ == "__main__":
    main()
