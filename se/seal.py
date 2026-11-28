"""The seal: an Ed25519 signature over a hash-chain of witnessed conversation state, carried in an NLIP `token`
submessage (which ECMA-430 §6.2 forces the peer to echo back unchanged).

Design (why this and not the alternatives):
- A *hash-chain* over state items means one short seal authenticates an entire ordered history, and detects reorder,
  truncation, rollback and splice (not just per-message tampering). One token per message -> constant byte overhead.
- *Ed25519* (not a shared HMAC) because a shared-key holder could re-sign a forged chain for another party; with a
  signature only the SE that witnessed the state can mint authority, and a peer SE can verify with the public key alone.
- The seal binds conversation id + turn index + chain head + key id + expiry, so a valid seal cannot be replayed into a
  different conversation, position, or after expiry. The SE that created a token need not have it echoed (§6.2 carve-out),
  which is exactly how our own outbound seal returns to us for stateless verification.

Security rests on: Ed25519 EUF-CMA, SHA-256 collision resistance, and the SE key staying inside the TCB (sidecar mode).
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import StateItem, canonical_bytes

SEAL_SUBFORMAT = "token"
# Our seal travels as a token submessage with an application subformat; not a reserved conversation/auth token.
SEAL_LABEL = "nlip_se_seal"
GENESIS = "0" * 64  # the empty-chain head


def chain_head(items: list[StateItem], genesis: str = GENESIS) -> str:
    """Fold a sequence of state items into one head: link_i = SHA256(link_{i-1} || item_digest_i)."""
    head = genesis
    for it in items:
        head = hashlib.sha256((head + it.item_digest).encode()).hexdigest()
    return head


def _key_id(pub: Ed25519PublicKey) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class SealKey:
    """An SE signing key. In sidecar mode this lives outside the guarded agent process (the TCB)."""
    _priv: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "SealKey":
        return cls(Ed25519PrivateKey.generate())

    @property
    def public(self) -> Ed25519PublicKey:
        return self._priv.public_key()

    @property
    def key_id(self) -> str:
        return _key_id(self.public)

    def seal(self, conversation_id: str, turn: int, head: str, ttl_s: float = 3600.0) -> dict:
        body = {"conversation_id": conversation_id, "turn": turn, "chain_head": head,
                "key_id": self.key_id, "expiry": time.time() + ttl_s}
        sig = self._priv.sign(canonical_bytes(body))
        return {**body, "sig": sig.hex()}


@dataclass(frozen=True)
class SealClaims:
    conversation_id: str
    turn: int
    chain_head: str
    key_id: str
    expiry: float


def verify(token: dict, trusted: dict[str, Ed25519PublicKey], now: float | None = None) -> SealClaims | None:
    """Return the sealed claims iff the token is well-formed, signed by a trusted key, and unexpired. Else None."""
    now = time.time() if now is None else now
    try:
        key_id = token["key_id"]
        sig = bytes.fromhex(token["sig"])
        body = {k: token[k] for k in ("conversation_id", "turn", "chain_head", "key_id", "expiry")}
    except (KeyError, TypeError, ValueError):
        return None
    pub = trusted.get(key_id)
    if pub is None:
        return None
    if not isinstance(token["expiry"], (int, float)) or token["expiry"] < now:
        return None
    try:
        pub.verify(sig, canonical_bytes(body))
    except InvalidSignature:
        return None
    return SealClaims(token["conversation_id"], int(token["turn"]), token["chain_head"], key_id, float(token["expiry"]))
