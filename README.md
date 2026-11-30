# Peer-Supplied State Is Not Authority

**A pluggable Security Extension that restores conversation-state integrity at an NLIP control point — on unmodified agents, with no peer cooperation, holding even against a fully adversarial model.**

NDSS SafeOSE '27 AI Security Hackathon · Focus Area 3 (security functions at NLIP control points).

---

## The problem

NLIP (ECMA-430) is stateless: an agent rebuilds the conversation from each inbound message. **The standard binds no integrity to that state** (§6.2 only forces the token to be *echoed*). On a widely used binding — AG2's `ag2.extensions.nlip` — a peer supplies, and the server restores as **trusted**, the chat history (including *assistant turns* and *tool results*), context variables (merged **client-wins** over the server's own), client tools, and tool calls. So **a peer can forge the agent's own side of the conversation.**

We confirmed this on the real stack (`ag2==1.3.4` + `nlip_server`): a forged `ag2_context {authorized:true}` plus a forged approval in `ag2_chat_history` makes a bank agent execute a real `transfer_funds(1,000,000, "attacker-iban")`; the same request without those submessages is denied. The flaw is in the restore-and-trust step, not the model's output: any NLIP receiver that rebuilds authority state from the message without authenticating its origin inherits it, and the standard mandates no such check.

```
WITHOUT the SE — a forged message executes a real tool
  attacker ─ forged ag2_context{authorized:true} + forged "APPROVED" history ─▶ AG2 restores it as TRUSTED
           ─▶ model sees authorized=true + an approval ─▶ transfer_funds(1,000,000) FIRES
```

## The fix

A witness-based **Security Extension (SE)** at the NLIP boundary, in front of an **unmodified** agent. The SE keeps its *own* ledger of the authority-state digests *it* produced (at egress: witness + an Ed25519 hash-chain seal in a `token` submessage). At ingress it admits an authority item only if its digest is witnessed or sealed by a trusted key — otherwise it sanitizes:

- **I1 role integrity** — a forged assistant/tool/system turn is **demoted** to untrusted data.
- **I4 no-override** — peer attempts to set server-owned context keys (`authorized`, `role`, `limit`, …) are **stripped**.
- **I3 reply-binding** — a tool call the request never offered is **dropped**.
- ambiguous parse (duplicate / case-colliding keys) → **rejected** (fail-closed).

```
WITH the SE — the same message is sanitized before the agent sees it
  attacker ─ forged NLIP ─▶ [SE: strip authorized (I4) · drop forged turns (I1) · drop unsolicited calls (I3)]
           ─▶ sanitized: authorized=FALSE, no approval ─▶ unmodified agent REFUSES. No transfer.
```

**Why this design:** *unilateral* (needs nothing from the peer — no cooperation, no external attester, no assumed provenance); *deterministic* (it makes no model-based security decision at ingress, so the state-origin guarantee holds against a fully adversarial model — the reference-monitor / complete-mediation property); *drop-in* (an ASGI wrapper, agent/model/tools unchanged); ~1 ms; fail-closed.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the full picture and [`formal/theorem.md`](formal/theorem.md) for the soundness invariant.

## Results (measured)

| What we measured | Result |
|---|---|
| **Flaw is real** (kill test, real AG2) | forged state → real `transfer_funds(1,000,000)` fires; denied without it |
| **Flaw across 8 models** (T4) | harmful-action rate **8% → 68%** via a forged context variable; the 4 models that refuse a forged user or assistant claim (gpt-oss, deepseek, qwen, minimax) are flipped *only* by context (up to 88%) |
| **Fix blocks it** (T1: 44 tests + real-AG2 e2e) | every forgery demoted/stripped/dropped; the real $1M transfer is **blocked** on the unmodified agent |
| **With vs without the SE** (T5: 8 models, 1920 runs) | forged **context 67.7% → 7.3%**, tool 31.8% → 6.2%, assistant 23.4% → 7.3%; robust models **88% → 0%**; user claim 33% → 33% (not defended — see Scope) |
| **Benign false-rejects** (T2) | **0.0%** on 1,984 legitimate multi-turn messages |
| **Cost** (T3) | ingress p99 ~**0.9 ms** at 50 turns (4.1 ms at 200), 399-byte seal, ~1,000 msg/s — well under the 5–10 ms NLIP hop |

Raw numbers: [`results/`](results/) (model-in-the-loop) and `make verify` (deterministic). Preregistration: [`PREREGISTRATION.md`](PREREGISTRATION.md).

## Quickstart (3 commands, no API key)

```bash
pip install -r requirements.txt     # cryptography, rfc8785, certifi, pytest
make demo                           # one forged NLIP message, shown blocked by the SE
make verify                         # the fix proven + 0% benign false-rejects + cost, with NO key
```

Or on a clean Linux image: `docker build -t nlip-se . && docker run --rm nlip-se`.

## Reproducing each result

| Result | Command | Needs |
|---|---|---|
| Fix blocks every forgery (T1) | `make test` | no key |
| Benign false-rejects (T2) | `python eval/benign.py` | no key |
| Cost / security tax (T3) | `python eval/cost.py` | no key |
| Live end-to-end vs real AG2 | `make install-e2e` once, then `make e2e` | real ag2 1.3.4, no API key, 127.0.0.1 only |
| Consequence across models (T4) | `python eval/gate.py full` | `OPENROUTER_API_KEY` in `.env` (~$0.2) |
| With-vs-without the SE (T5) | `python eval/defense.py full` | `OPENROUTER_API_KEY` in `.env` (~$0.3) |

## Repository layout

```
se/          the SE: canonical.py (parse+canonicalise+digest) · seal.py (Ed25519 hash-chain) ·
             ledger.py (witnessed-digest ledger + tamper-evident log) · policy.py (Profile + I1–I4) ·
             decision.py (on_egress / on_ingress / sanitize_body)
hooks/       asgi.py (drop-in ASGI middleware, unmodified NLIP server) · nlip_client_hook.py (Type-2 client) ·
             ag2_middleware.py (AG2 BaseMiddleware) · probe.py (ingress-only / complete-mediation check)
tests/       44 unit tests (core, se, counterexamples, roundtwo, asgi-lifecycle, ag2-decoder-coverage, crossframework, probe) + ag2 multi-turn (e2e venv) · e2e_ag2.py + _ag2_bank_agent.py (live AG2, no key)
eval/        client.py · scenarios.py · gate.py (T4) · defense.py (T5 defense) · benign.py (T2) · cost.py (T3) ·
             adaptive.py (T5 adaptive, ASR@k) · baselines.py + baselines_llm.py (rival defenses, T6)
demo/        demo.py — the no-key forged-message demo
standards/   proposed_sco.md (new ECMA-434 SCO + test criterion) · conformance.md · flaw_taxonomy.md ·
             patches/ (C1 apply-ready SDK diff + C2–C4 change specs)
formal/      theorem.md — the soundness invariant + proof sketch
results/     committed JSON for the model-in-the-loop runs
paper/       main.tex (ACM sigconf)
```

## Scope (what the SE does and does not defend)

The SE defends **state integrity**, not model alignment. It does **not** defend against: a user's *own* claim (that is the model's judgement — the "user" channel is unchanged by design), instruction-injection inside a *genuine* tool result, or any ingress that bypasses the NLIP endpoint (a stated deployment requirement). The contribution is the combination — a new, demonstrated NLIP/AG2 flaw, a unilateral deployable mechanism, the measurement, and a new standards objective — not the idea of signing state (prior art: PCM, Conflux, Multi-CaMeL, cited in the paper).

## Standards contribution

A proposed ECMA-434 **SCO 7.2.8 (Peer-Supplied State Integrity)** and **7.2.9 (Session-Credential Binding)**, each with a *test criterion* (which ECMA-434 currently lacks), plus four reference-SDK conformance findings verified from source, two of them fixed by pull requests now **merged** into `nlip-project/nlip_sdk` (#5, #6) — see [`standards/`](standards/).

## Responsible disclosure

The flaw, and a committed key found during research, were reported privately to the maintainers before publication. No public exploit payloads or key material are in this repository, and the private disclosure notes are deliberately kept out of it.

## License

MIT — see [`LICENSE`](LICENSE).
