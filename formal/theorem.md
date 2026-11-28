# Formal model and soundness (sketch for the workshop; full proof for the conference extension)

## System and adversary

A conversation is a sequence of **state items** s₁…sₙ, each a pair (role, content) with role ∈ {user, assistant, tool,
system, context, tool_schema, tool_call}. Let **A = {assistant, tool, system}** be the *authority transcript* roles.
The guarded agent G restores conversation state from the NLIP message M it receives at a control point and acts on it.

The Security Extension **E** sits at G's boundary. E holds a signing key *k* (in the TCB; sidecar mode puts it outside
G's process), a ledger **W** of **witnessed digests** per conversation, and a deterministic policy. `d(s) = H(role(s) ‖
JCS(content(s)))` is the canonical digest (RFC 8785 + SHA-256); it does not depend on position.

**Adversary 𝒜** controls the peer entirely: it chooses every byte of M (any history, context, tools, calls, tokens),
replays and reorders, and runs concurrent requests. 𝒜 also controls **G's own language model** M_LLM: it may emit any
text or propose any tool call. 𝒜 cannot read *k*, write *W*, or reach G's state by a path that bypasses E (a stated
deployment requirement; the repo ships a probe checking the NLIP endpoint is G's only ingress). 𝒜 cannot break Ed25519
(EUF-CMA) or find SHA-256 collisions.

E runs on every message: at **egress** it records W ← W ∪ {d(s) : s ∈ M, role(s) ∈ A} and emits a seal
σ = Sign_k(cid, turn, chain(M)); at **ingress** it computes, for each item s, the verdict below and forwards only the
sanitized message to G.

## The guarantee

> **Invariant I1 (role integrity).** After E's ingress sanitation, every item delivered to G with a role in A has a
> digest in W_cid or is covered by a seal verifiable under a key E trusts for that role. Equivalently: **no
> peer-authored authority transcript turn that E (or a trusted peer E′) did not itself witness ever reaches G with
> authority.** Items failing this are delivered as untrusted `data`.
>
> **I2 freshness, I3 reply-binding, I4 no-override** are stated analogously (no rollback/fork past the ledger head; a
> tool call reaches G only if the request offered that tool; a peer context key equal to a server-owned key is
> stripped).

**Theorem (soundness of I1).** Under the adversary above, if E delivers item s to G with role(s) ∈ A, then some honest
endpoint (E itself, or a peer E′ whose key E trusts for that role) emitted a message containing an item s′ with
role(s′) = role(s) and content(s′) = content(s). I.e. authority transcript state at G is always of honest origin.

**Proof sketch.** E delivers s with authority role only if (ingress rule 3) d(s) ∈ W_cid, or a seal σ over a chain
containing d(s) verifies under a trusted key.
- *Ledger case.* d(s) ∈ W_cid only if E executed `witness(cid, {…, d(s)})` at some egress, which happens only for items
  present in a message E itself emitted. Since d is collision-resistant, d(s′)=d(s) ⇒ (role, content) equal. ∎(case)
- *Seal case.* σ verifies under a trusted key *k′* only if the holder of *k′* signed (cid, turn, chain) with d(s) in the
  chain; by EUF-CMA 𝒜 (lacking *k′*) cannot forge σ, and by SHA-256 collision-resistance cannot substitute a different
  item into the chain without changing the head. So an honest holder of *k′* sealed a message containing s. ∎

**Why it holds against a malicious M_LLM.** Every predicate in E's ingress (`strict_parse`, role classification, digest
membership, signature verification, server-owned-key set, offered-tool set) is computed from M, W, *k* and policy only —
**never from M_LLM's output.** Thus the guarantee is independent of model behaviour: a fully adversarial model changes
what G *does with* data, not what reaches G as *authority*. (This is the complete-mediation / reference-monitor
property; cf. Saltzer–Schroeder.)

**What it does NOT give (honest scope).** A validly witnessed turn can still be harmful (origin ≠ truth; a correctly
restored conversation can induce an allowed harmful action). Injection *inside* a genuine tool result is out of scope
(7.3.1, not 7.2.7). Any non-NLIP path into G's memory is out of scope and stated as a deployment requirement.
Client-side history summarisation is demoted (measured; mitigation: endorsement/re-seal).

## TCB
The parser, role classifier, digest/verifier, ledger, the key *k*, and the policy. In sidecar mode *k* and W live
outside G's process, so a code-executing tool inside G cannot forge authority. The decision log is hash-chained
(tamper-evident) so a compromised G cannot rewrite the audit.
