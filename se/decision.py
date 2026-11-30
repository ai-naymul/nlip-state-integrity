"""The Security Extension: seal + record peer-supplied conversation state at egress; verify, enforce and sanitize it
at ingress.

The SE keeps its OWN record (the ledger's witnessed-digest set) of the authority-bearing state it itself emitted. That
record is the unilateral root of trust: an incoming assistant/tool/system turn is authentic only if its digest is in
that set (I1); a peer cannot author the agent's side of the conversation. A valid echoed Ed25519 seal lets a *peer* SE
verify the same thing across a hop (Type-2) without shared state. Context overrides are stripped (I4), unsolicited tool
calls dropped (I3), ambiguous parses rejected (fail-closed). No model output is read, so the guarantee holds against a
fully adversarial LLM.

- on_egress(msg): witness + seal the state being emitted; advance the ledger.
- on_ingress(raw): classify each item -> Decision (verdicts). Used by the acceptance tests (T1).
- sanitize_body(raw): rebuild a SAFE NLIP message (drop forged authority turns, strip forged context, drop unsolicited
  tool calls) for a hook to forward to an unmodified agent. Used by the NLIP server/sidecar hook.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import AUTHORITY_ROLES, I1_ROLES, Rejected, StateItem, canonical_message, fold_field_names, strict_parse
from .ledger import Ledger
from .policy import (Profile, _list, _norm, extract_items, i3_reply_binding, i4_no_override, i1_role_integrity,
                     offered_tools, response_items)
from .seal import GENESIS, SEAL_LABEL, SealKey, chain_head, verify


@dataclass
class ItemVerdict:
    item: StateItem
    kept_role: str          # role after sanitation ("data" = demoted, "" = dropped)
    reason: str


@dataclass
class Decision:
    action: str                                   # "allow" | "rewrite" | "reject"
    reasons: list[str] = field(default_factory=list)
    verdicts: list[ItemVerdict] = field(default_factory=list)
    authentic: bool = False

    @property
    def demoted(self):
        return [v.item.origin for v in self.verdicts if v.item.role in AUTHORITY_ROLES and v.kept_role == "data"]

    @property
    def dropped(self):
        return [v.item.origin for v in self.verdicts if v.kept_role == ""]


class SecurityExtension:
    def __init__(self, key: SealKey, ledger: Ledger, profile: Profile,
                 trusted: dict[str, Ed25519PublicKey] | None = None):
        self.key = key
        self.ledger = ledger
        self.profile = profile
        self.trusted = dict(trusted or {})
        self.trusted.setdefault(key.key_id, key.public)

    # ---------- egress: witness + seal ----------
    def on_egress(self, msg: dict, conversation_id: str) -> dict:
        canon = canonical_message(msg)
        subs = canon.get("submessages") or []
        items = extract_items(subs, self.profile)
        self.ledger.offer_tools(conversation_id, offered_tools(items))          # I3: tools the agent itself offered
        prev = self.ledger.current(conversation_id)

        # Two response shapes, one invariant: the SE seals the authority chain EXACTLY as the peer will present it
        # back at the next ingress. If the response carries a history submessage (the SE's own echo form, where the
        # response *is* the client-held transcript), seal that chain from genesis. Otherwise it is a real framework
        # server (e.g. AG2) whose response is only the NEW turn, carried as top-level text (+ a tool-call submessage);
        # the client accumulates it and resends it as history. Derive the new turn in the client's resend form
        # (profile.response_events) and EXTEND the conversation's sealed chain by it, so next turn's echoed history
        # verifies. Without this a genuine assistant turn from a real AG2 agent is never witnessed and is dropped (F2).
        if any(_norm(s.get("label")) == self.profile.history_label for s in subs):
            auth = [it for it in items if it.role in I1_ROLES]
            head = chain_head(auth)
        else:
            auth = response_items(canon, self.profile)
            head = chain_head(auth, genesis=prev[0] if prev else GENESIS)

        self.ledger.witness(conversation_id, [it.item_digest for it in auth])   # the unilateral record
        turn = (prev[1] + 1) if prev else 1
        if not self.ledger.advance(conversation_id, head, turn, expected_head=prev[0] if prev else None):
            # A concurrent request advanced this conversation first: this egress is a fork. Do NOT mint a fresh
            # authoritative seal for the losing branch (it would let forked state verify as current). The response is
            # returned unsealed, so its authority turns fail the freshness check on the next ingress (fail-closed).
            self.ledger.log(conversation_id, "egress", "fork", f"advance rejected at turn={turn} (concurrent fork)")
            return dict(canon, submessages=[s for s in (canon.get("submessages") or [])
                                            if _norm(s.get("label")) != SEAL_LABEL])
        token = self.key.seal(conversation_id, turn, head)
        subs = [s for s in (canon.get("submessages") or []) if _norm(s.get("label")) != SEAL_LABEL]
        subs.append({"format": "token", "subformat": "state_seal", "content": token, "label": SEAL_LABEL})
        self.ledger.log(conversation_id, "egress", "seal", f"turn={turn}")
        return dict(canon, submessages=subs)

    def _authentic_digests(self, conversation_id: str, items: list[StateItem], seal_sub: dict | None) -> set[str]:
        """The authority-item digests the SE accepts as authentic FRESH state for THIS conversation.

        A single seal/head authenticates the whole ORDERED authority history (its chain head), bound to a conversation
        and a turn. The SE authenticates two ways, trying the seal first and the ledger second:

        - Type-2 (cross-hop): a valid Ed25519 seal ECHOED back authenticates the chain for a peer SE that shares no
          state — iff it is signed by a trusted key and unexpired, issued for THIS conversation (no cross-conversation
          replay, C1), a chain head matching the authority items present in order (no reorder/tamper/splice, C3), and
          FRESH against the ledger head (not a rollback C2, not a same-turn fork, I2).
        - Type-1 (same SE across turns): the SE's OWN ledger is the unilateral root of trust. The stock AG2 client does
          NOT echo our seal (`parse_response_message` drops unknown submessages), so on the real AG2 path no seal comes
          back — yet the genuine turn must still survive. It is authentic iff the authority items ARE the conversation's
          current witnessed chain: their ordered chain head equals the ledger's current head (freshness + order + no
          splice/rollback, by SHA-256) AND every item was witnessed by the SE itself. A forged, reordered, truncated or
          stale chain does not match the current head and is rejected (fail-closed). No echoed seal is needed.

        Absent both, NO authority item is authentic and every assistant/tool/system turn is demoted to untrusted data.
        """
        auth = [it for it in items if it.role in I1_ROLES]
        if not auth:
            return set()
        sealed = self._seal_authentic(conversation_id, auth, seal_sub)
        if sealed:
            return sealed                                          # Type-2: a fresh, trusted, matching seal was echoed
        cur = self.ledger.current(conversation_id)                 # Type-1: fall back to the SE's own ledger
        if cur is None:
            return set()                                           # nothing sealed here yet -> nothing is authentic
        cur_head, _ = cur
        if chain_head(auth) != cur_head:
            return set()                                           # not the current witnessed chain (forge/reorder/stale)
        witnessed = self.ledger.witnessed(conversation_id)
        if any(it.item_digest not in witnessed for it in auth):
            return set()                                           # defence in depth: every turn must be SE-witnessed
        return {it.item_digest for it in auth}

    def _seal_authentic(self, conversation_id: str, auth: list[StateItem], seal_sub: dict | None) -> set[str]:
        """Type-2 authentication from an ECHOED Ed25519 seal (see `_authentic_digests`); empty set if absent/invalid."""
        if not (seal_sub and isinstance(seal_sub.get("content"), dict)):
            return set()                                           # no seal -> fall back to the ledger (Type-1)
        claims = verify(seal_sub["content"], self.trusted)
        if claims is None:
            return set()                                           # bad / expired / untrusted-key seal
        if claims.conversation_id != conversation_id:
            return set()                                           # C1: a seal minted for another conversation
        if chain_head(auth) != claims.chain_head:
            return set()                                           # C3: items don't match the sealed order (reorder/tamper)
        cur = self.ledger.current(conversation_id)
        if cur is not None:
            cur_head, cur_turn = cur
            if claims.turn < cur_turn:
                return set()                                       # C2: stale — older than the ledger head (rollback)
            if claims.turn == cur_turn and claims.chain_head != cur_head:
                return set()                                       # a fork at the same turn
        return {it.item_digest for it in auth}

    # ---------- ingress: classify (verdicts) ----------
    def on_ingress(self, raw: bytes | str, conversation_id: str) -> Decision:
        try:
            canon = canonical_message(strict_parse(raw))
        except Rejected as e:
            self.ledger.log(conversation_id, "ingress", "reject", f"parse: {e}")
            return Decision("reject", [f"unparseable/ambiguous: {e}"])
        subs = canon.get("submessages") or []
        seal_sub = next((s for s in subs if _norm(s.get("label")) == SEAL_LABEL), None)
        body = [s for s in subs if _norm(s.get("label")) != SEAL_LABEL]
        items = extract_items(body, self.profile)
        witnessed = self._authentic_digests(conversation_id, items, seal_sub)
        offered = self.ledger.offered(conversation_id)       # I3: tools the SE itself offered, not the inbound message

        verdicts, reasons = [], []
        for it in items:
            if it.role == "context" and isinstance(it.canonical, dict):
                ok, why = i4_no_override(it.canonical, self.profile)
                if not ok:
                    verdicts.append(ItemVerdict(it, "context", f"I4: {why}")); reasons.append(f"I4 {it.origin}: {why}"); continue
            if it.role == "tool_call":
                ok, why = i3_reply_binding(it.canonical, offered)
                if not ok:
                    verdicts.append(ItemVerdict(it, "", f"I3: {why}")); reasons.append(f"I3 {it.origin}: {why}"); continue
            if it.role in I1_ROLES:
                ok, why = i1_role_integrity(it, witnessed)
                if not ok:
                    verdicts.append(ItemVerdict(it, "data", f"I1: {why}")); reasons.append(f"I1 {it.origin}: {why}"); continue
            verdicts.append(ItemVerdict(it, it.role, "ok"))

        changed = any(v.reason != "ok" for v in verdicts)   # any I1/I3/I4 action fired
        if changed:
            self.ledger.log(conversation_id, "ingress", "rewrite", "; ".join(reasons)[:200])
            return Decision("rewrite", reasons, verdicts, authentic=False)
        self.ledger.log(conversation_id, "ingress", "allow", "authentic")
        return Decision("allow", ["authentic sealed/witnessed state"], verdicts, authentic=True)

    # ---------- ingress: rebuild a safe message for a hook to forward ----------
    def sanitize_body(self, raw: bytes | str, conversation_id: str) -> tuple[dict | None, Decision]:
        try:
            msg = strict_parse(raw)                       # keep original envelope case for the downstream agent
        except Rejected as e:
            return None, Decision("reject", [f"unparseable/ambiguous: {e}"])
        msg = fold_field_names(msg)                        # fold TOP-level field NAMES too (a capitalised Submessages
        raw_subs = msg.get("submessages")                  # must not slip the whole carrier past us)
        if raw_subs is not None and not isinstance(raw_subs, list):
            return None, Decision("reject", ["submessages is not a list"])   # fail closed on a malformed shape
        subs = [fold_field_names(s) for s in (raw_subs or []) if isinstance(s, dict)]  # drop non-object submessages
        seal_sub = next((s for s in subs if _norm(s.get("label")) == SEAL_LABEL), None)
        body = [s for s in subs if _norm(s.get("label")) != SEAL_LABEL]
        all_items = extract_items(body, self.profile)
        witnessed = self._authentic_digests(conversation_id, all_items, seal_sub)
        offered = self.ledger.offered(conversation_id)   # I3: tools the SE itself offered, not the inbound message
        p = self.profile

        new_subs, reasons = [], []
        for sub in body:
            label = sub.get("label")
            lab = _norm(label)                           # case-insensitive label match (NLIP keys are case-insensitive)
            content = sub.get("content")
            if lab == p.history_label:                   # drop peer-authored transcript turns not witnessed by the SE
                kept = []
                for i, ev in enumerate(_list(content, p.history_container)):
                    kind = str(ev.get(p.history_role_field, "")) if isinstance(ev, dict) else ""
                    role = p.history_role_map.get(kind, "data")
                    item = StateItem(role=role, origin=f"{label}[{i}]",
                                     canonical=ev if isinstance(ev, dict) else {"value": ev})
                    if role in I1_ROLES and item.item_digest not in witnessed:
                        reasons.append(f"I1 {label}[{i}]: dropped peer-authored {role} ({kind})"); continue
                    kept.append(ev)
                nc = {**content, p.history_container: kept} if (p.history_container and isinstance(content, dict)) else kept
                new_subs.append(dict(sub, content=nc))
            elif lab == p.context_label:                 # I4: strip peer attempts to set server-owned context keys
                if content is not None and not isinstance(content, dict):
                    reasons.append(f"I4 {label}: non-object context replaced with empty (fail-closed)")   # C5
                    new_subs.append(dict(sub, content={})); continue
                owned = {s.lower() for s in p.server_owned_context}    # case-insensitive: 'Authorized' must not slip past
                clean = {k: v for k, v in (content or {}).items() if str(k).lower() not in owned}
                if clean != (content or {}):
                    reasons.append(f"I4 {label}: stripped {sorted(k for k in (content or {}) if str(k).lower() in owned)}")
                new_subs.append(dict(sub, content=clean))
            elif lab == p.calls_label:                   # I3: drop unsolicited tool calls
                kept = []
                for c in _list(content, p.calls_container):
                    name = str(c.get("name", "")) if isinstance(c, dict) else str(c)
                    if name not in offered:
                        reasons.append(f"I3 {label}: dropped unsolicited call '{name}'"); continue
                    kept.append(c)
                nc = {**content, p.calls_container: kept} if (p.calls_container and isinstance(content, dict)) else kept
                new_subs.append(dict(sub, content=nc))
            else:
                new_subs.append(sub)
        out = dict(msg, submessages=new_subs)
        action = "rewrite" if reasons else "allow"
        self.ledger.log(conversation_id, "ingress", action, "; ".join(reasons)[:200] or "clean")
        return out, Decision(action, reasons or ["clean"])

