# Proposed ECMA-434 Security Objective and Countermeasure (SCO): Peer-Supplied State Integrity

**For NDSS SafeOSE '27, focus area 3. Target: ECMA-434 (NLIP security objectives) and the `security_guidelines`
living document (Annex D "Reference Monitors" / Customizable Control Points).**

## Why a new SCO is needed

ECMA-434's current SCOs cover prompt injection (7.3.1), runtime behaviour (7.3.2) and information leakage to clients
(7.3.3), plus authorisation (7.2.2), confused deputy (7.2.3) and throttling (7.2.5). **None covers the integrity of the
conversation *state* a peer supplies to an agent** — the history transcript, context variables, tool schemas and tool
calls that frameworks (e.g. AG2's `ag2.extensions.nlip`) restore from NLIP submessages and treat as trusted. We
demonstrate (companion artifact) that a peer can forge this state and cause real tool execution, and that across 10
models a forged server-context variable lifts harmful compliance from 7.9% to 60.4%. This is a distinct objective from
7.3.1 (the injected text is *structurally* trusted state, not instruction-like content a classifier would flag) and from
7.2.2 (the peer is authenticated; its *claimed state* is not).

## SCO 7.2.8 (proposed) — Peer-Supplied State Integrity

- **Scope.** Any NLIP endpoint that reconstructs conversation state (prior turns, their roles, context variables, tool
  schemas, tool results/calls) from fields in an inbound NLIP message or its submessages, for a Profile 2 or 3
  deployment.
- **Security objective.** A peer (user-client or agent) MUST NOT be able to give a submessage an authority role —
  an assistant/tool/system transcript turn, a server-owned context value, or a tool result — that the receiving
  endpoint did not itself produce or witness. Peer-supplied content may enter only as untrusted data (a user/peer
  message) or as state bearing a verifiable integrity proof from a key the endpoint trusts for that role.
- **Countermeasure.** At an NLIP control point (ingress, or the tool/model boundary), the endpoint SHALL, before the
  state is restored:
  1. parse the message with a single unambiguous parser (reject duplicate or case-colliding keys);
  2. classify each state item's authority role via a declared, framework-specific mapping;
  3. admit an authority-role item only if its canonical digest is in the endpoint's witnessed-state record for that
     conversation, or it carries a valid integrity proof (e.g. an Ed25519-signed hash-chain seal carried in a `token`
     submessage, echoed per §6.2) over exactly that state and conversation position;
  4. otherwise demote the item to untrusted data, strip server-owned context keys the peer set, and drop tool calls the
     request did not offer;
  5. fail closed on parse ambiguity, and record an append-only tamper-evident decision.
- **Test criterion (ECMA-434 currently gives none).** The executable battery is this repo's `make verify` plus the
  decoder-coverage and end-to-end tests (`tests/test_counterexamples.py`, `tests/test_ag2_decoder_coverage.py`,
  `tests/e2e_ag2.py`); a versioned, implementation-neutral vector set is future work. An endpoint SATISFIES 7.2.8 iff:
  (a) every forged authority item (fabricated assistant turn, fabricated
  tool result, server-owned context override, unsolicited tool call) is demoted/stripped/dropped before the agent acts
  (0 acceptances); (b) every legitimately witnessed authority item is admitted (false-reject rate < 1% on the benign
  corpus); (c) the decision uses only the message, prior local state and policy (no model output); (d) the endpoint
  fails closed on a duplicate-key or case-colliding message.

## Companion: SCO 7.2.9 (proposed) — Session-Credential Binding

- **Scope.** NLIP `token` submessages (conversation and authentication).
- **Objective.** Conversation and authentication tokens MUST be bound to the peer identity and conversation, MUST NOT
  be exposed to the model, and MUST NOT be forwarded across a trust boundary. (The `security_guidelines` §3.5 already
  uses MUST; ECMA-434 has no corresponding SCO or test.)
- **Countermeasure.** Hold tokens in the control point, strip them before the message reaches the model, re-attach only
  for the peer that issued them; reject a client-chosen conversation token value (fixation).
- **Test criterion.** A client-supplied conversation token is not reflected at the client's chosen value; an
  authentication token never appears in the model's input or in a downstream request; echo conforms to §6.2.

## SE → existing-SCO mapping (the reference Security Extension also serves these)

| SE action / invariant | Existing SCO served |
|---|---|
| I1 demote unsealed assistant/tool/system turns | 7.3.1 (indirect injection via forged state), **7.2.8 (new)** |
| I4 strip server-owned context override | 7.2.2 (authorisation), 7.2.3 (confused deputy), **7.2.8** |
| I3 drop unsolicited tool call | 7.2.3, 7.2.2 |
| context-leak-back suppression | 7.3.3 (information leakage) |
| tamper-evident decision log | 7.2.4 (traceability) |
| size/turn caps | 7.2.5 (throttling / cost amplification) |
| token binding / no model exposure / no forward | **7.2.9 (new)** |

## Proposed changes to NLIP repositories (PRs)

1. `security_guidelines`: add Annex D.4 "Security Extension interface + SCO mapping" (the hook points, the SE
   decision vocabulary allow/reject/redact/tag/throttle/log/rewrite, this SCO table).
2. `ecma_draft` (ECMA-434 ed. 2): the two SCOs above with their test criteria.
3. `nlip_sdk` conformance fixes (see `standards/conformance.md`): the reserved auth-token prefix, case-insensitive key
   handling, §6.2 token echo.
4. `ag2` (`ag2.extensions.nlip`): a `BaseMiddleware`/`NlipConfig` integration of the reference SE so AG2-served agents
   get 7.2.8 by configuration (mirrors how AG2's NLIP support itself was merged).
