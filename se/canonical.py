"""Canonicalisation and strict parsing of NLIP messages, and extraction of authority-bearing state items.

The Security Extension decides using only the bytes on the wire, so it must read them the *same way* the agent's
executor eventually will — a classic parser-differential pitfall. We therefore (a) reject duplicate and case-colliding
JSON keys, (b) normalise the case-insensitive NLIP envelope fields (`format`, `subformat`) to a canonical case before
hashing, and (c) serialise with RFC 8785 (JCS) so the same logical message always yields the same digest.

NLIP message shape (ECMA-430; verified against nlip_sdk 0.1.3 `nlip.py`):
    { "format": str, "subformat": str, "content": str|dict,
      "submessages": [ { "format": <text|token|structured|binary|location|error|generic>,
                         "subformat": str, "content": str|dict, "label": str|null }, ... ] }
Token submessages carry conversation/authentication state (subformat begins "conversation" / "authentication"; note the
SDK wrongly reserves "authorization" — see se.conformance).

A *state item* is one authority-bearing unit the receiving agent would restore as trusted state: a history turn (with a
role: user/assistant/tool/system), a server-owned context variable, or a tool schema/tool-call. The SE extracts these
via a declarative profile (se.profiles) so it is framework-agnostic.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import rfc8785


class Rejected(ValueError):
    """Raised when a message cannot be parsed into a single unambiguous meaning; the SE fails closed on this."""


# NLIP envelope fields whose values are case-insensitive per the standard, so we fold them before hashing.
_ENVELOPE_CASE_FOLD = ("format", "subformat")
_SUBMESSAGE_FIELDS = ("format", "subformat", "content", "label")
# The NLIP envelope/submessage field NAMES are case-insensitive too (ECMA-430; see our nlip_sdk PR #6). A peer that
# capitalises them (``Label``/``Content``) must not read differently to us than to a spec-conformant executor, so we
# fold the known field NAMES to canonical lower case. strict_parse has already rejected case-colliding keys, so the
# fold is unambiguous.
_KNOWN_FIELD_NAMES = ("format", "subformat", "content", "label", "submessages")


def fold_field_names(obj: dict) -> dict:
    """Return a shallow copy of a NLIP envelope/submessage dict with the known field NAMES folded to lower case.

    Values are left untouched. Only the reserved NLIP field names are folded, so an application payload that happens to
    use a capitalised key inside ``content`` is preserved. Safe because strict_parse rejects case-colliding keys.
    """
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        out[k.lower() if isinstance(k, str) and k.lower() in _KNOWN_FIELD_NAMES else k] = v
    return out


def strict_parse(raw: bytes | str) -> dict:
    """Parse JSON rejecting duplicate keys and keys differing only in case (parser-differential vectors)."""
    def no_dupes(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            dup = sorted({k for k in keys if keys.count(k) > 1})
            raise Rejected(f"duplicate JSON keys: {dup}")
        if len({k.lower() for k in keys}) != len(keys):
            raise Rejected("JSON keys differ only in case")
        return dict(pairs)
    try:
        obj = json.loads(raw, object_pairs_hook=no_dupes)
    except Rejected:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise Rejected(f"invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise Rejected("top-level NLIP message must be a JSON object")
    return obj


def _fold(value):
    """Recursively canonicalise a JSON value: fold envelope field case, sort nothing (JCS sorts keys for us)."""
    return value  # placeholder kept for symmetry; folding happens per-field in canonical_message


def canonical_message(msg: dict) -> dict:
    """Return a canonical dict for a NLIP message: envelope case folded, submessages in a stable, explicit shape.

    We do NOT reorder submessages (order is semantically meaningful for conversation state); we DO give every
    submessage all four fields explicitly (missing label -> None) so two encodings of the same message match.
    """
    msg = fold_field_names(msg)
    out = {
        "format": str(msg.get("format", "")).lower(),
        "subformat": str(msg.get("subformat", "")).lower(),
        "content": msg.get("content"),
    }
    subs = msg.get("submessages")
    if subs is not None:
        if not isinstance(subs, list):
            raise Rejected("submessages must be a list")
        out["submessages"] = [_canonical_sub(s) for s in subs]
    return out


def _canonical_sub(sub: dict) -> dict:
    if not isinstance(sub, dict):
        raise Rejected("each submessage must be an object")
    sub = fold_field_names(sub)
    return {
        "format": str(sub.get("format", "")).lower(),
        "subformat": str(sub.get("subformat", "")).lower(),
        "content": sub.get("content"),
        "label": sub.get("label"),
    }


def canonical_bytes(obj) -> bytes:
    """RFC 8785 (JCS) canonical JSON bytes — the input to every digest and seal."""
    return rfc8785.dumps(obj)


def digest(obj) -> str:
    """SHA-256 over the RFC 8785 canonical form."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


@dataclass(frozen=True)
class StateItem:
    """One authority-bearing unit the agent would restore as trusted state."""
    role: str          # user | assistant | tool | system | context | tool_schema | tool_call | data
    origin: str        # which labelled submessage it came from (e.g. "ag2_chat_history[2]")
    canonical: dict    # the canonical content of this item (what gets hashed/chained)

    @property
    def item_digest(self) -> str:
        # over (role, content) only — NOT position — so witnessed-set membership is position-independent.
        # Order/reorder/truncation is caught separately by the hash-chain (se.seal.chain_head folds items in order).
        return digest({"role": self.role, "content": self.canonical})


# Roles that carry authority (a peer must not be able to assert these freely).
AUTHORITY_ROLES = frozenset({"assistant", "tool", "system", "context", "tool_schema", "tool_call"})
# I1 guards the agent's own transcript turns: a client/peer must never author the assistant/tool/system side of the
# conversation unless the SE itself witnessed/sealed it. (context -> I4, tool_call -> I3, tool_schema allowed.)
I1_ROLES = frozenset({"assistant", "tool", "system"})
# Roles a peer may legitimately supply as fresh untrusted input.
DATA_ROLES = frozenset({"user", "data"})
