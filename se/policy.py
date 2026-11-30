"""The declarative per-framework profile and the four invariants (I1-I4).

A profile maps a framework's real NLIP submessage layout to the SE's abstract state model, so the same SE protects
AG2, LangChain, etc. by swapping a profile (no agent code changes). The AG2 profile below matches the REAL
`ag2.extensions.nlip` wire format (verified against the kill test and ag2 1.3.4):
  - ag2_chat_history : content {"events": [ {"kind": "user_input"|"model_response"|"tool_result", ...}, ... ]}
  - ag2_context      : content { <context vars> }            (server-owned keys are authoritative)
  - ag2_client_tools : content {"tools": [ {"name": ...}, ... ]}
  - ag2_tool_calls   : content {"calls": [ {"name": ...}, ... ]}

Invariants (none reads model output, so each holds against a fully adversarial LLM):
  I1 role integrity - a peer must not author the agent's transcript turns (assistant/tool/system) unless witnessed.
  I3 reply binding  - a tool call is delivered only if the matching request offered that tool.
  I4 no override    - peer context keys cannot shadow server-owned ones.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .canonical import I1_ROLES, StateItem


@dataclass(frozen=True)
class Profile:
    name: str
    history_label: str
    history_container: str            # key holding the event list, or "" if the content IS the list
    history_role_field: str           # per-event field naming the role/kind
    history_role_map: dict            # value -> canonical role (user/assistant/tool/system)
    context_label: str
    tools_label: str
    tools_container: str
    calls_label: str
    calls_container: str
    server_owned_context: frozenset = frozenset()
    # Map a framework's EGRESS response (the shape the agent's NLIP server actually emits) to the authority history
    # EVENTS the framework's OWN client accumulates and resends as history on the next turn. A real server response
    # carries the new turn as top-level text (+ a tool-call submessage), NOT as a history submessage, and the stock
    # client re-serialises it into `history_label` next turn. The SE must witness the new turn in THAT resend
    # representation now, or the genuine turn is unwitnessed and dropped at the next ingress (finding F2). None means
    # the response already carries its authority as a history submessage (the SE's own echo form) and needs no mapping.
    response_events: Callable[[dict], list] | None = None


# Every history event kind AG2's own decoder (ag2.extensions.nlip.mappers._dict_to_event) reconstructs, mapped to the
# SE's abstract role. AG2 restores all of these as authority-bearing agent state, so the SE must guard every one; a
# kind AG2 does NOT decode is dropped by AG2 itself, so an unrecognised kind is safely left as untrusted data. The
# tool-call/-result singular AND bundled (plural) carriers are both real AG2 representations (a forged `tool_results`
# bundle was the gap an earlier review found); tests/test_ag2_decoder_coverage.py checks this map against AG2's decoder.
AG2_HISTORY_ROLES = {"user_input": "user", "model_response": "assistant", "agent_message": "assistant",
                     "tool_result": "tool", "tool_results": "tool", "tool_call": "tool", "tool_calls": "tool",
                     "system_message": "system"}


def ag2_response_events(canon_response: dict) -> list[dict]:
    """Map an AG2 server response to the `model_response` history event the stock AG2 client resends next turn.

    `ag2.extensions.nlip.executor` builds every response with `mappers.build_response_message(text, tool_calls=...)`:
    the reply text is the TOP-LEVEL content and any tool calls go in an `ag2_tool_calls` submessage. The client
    (`NlipClient.__call__`) reconstructs a `ModelResponse` from exactly those two, appends it to its conversation, and
    on the next turn serialises it via `mappers._event_to_dict(ModelResponse)` into
    `{"kind": "model_response", "content": <text>, "tool_calls": [{"id","name","arguments"}, ...]}` inside
    `ag2_chat_history`. This reproduces that dict so the SE witnesses the turn in the client's resend form. It is pure
    (no ag2 import, so the SE core still runs on the keyless venv); `tests/test_ag2_response_mapping.py` pins it
    byte-for-byte against AG2's own mappers.
    """
    content = canon_response.get("content")
    text = content if isinstance(content, str) else ""
    calls: list[dict] = []
    for sub in canon_response.get("submessages") or []:
        if str(sub.get("label") or "").strip().lower() == "ag2_tool_calls":
            c = sub.get("content")
            for item in (c.get("calls", []) if isinstance(c, dict) else []):
                if isinstance(item, dict):
                    calls.append({"id": str(item.get("id")), "name": str(item.get("name")),
                                  "arguments": str(item.get("arguments", "{}"))})
    return [{"kind": "model_response", "content": text, "tool_calls": calls}]


AG2_PROFILE = Profile(
    name="ag2",
    history_label="ag2_chat_history", history_container="events", history_role_field="kind",
    history_role_map=AG2_HISTORY_ROLES,
    context_label="ag2_context",
    tools_label="ag2_client_tools", tools_container="tools",
    calls_label="ag2_tool_calls", calls_container="calls",
    server_owned_context=frozenset({"role", "authorized", "limit", "approved", "is_owner"}),
    response_events=ag2_response_events,
)


# A second framework = a second profile, no SE code change. LangChain/LangGraph carry a message list whose entries
# have a `type` ("human"/"ai"/"tool"/"system"), a `configurable` context dict, bound `tools`, and `tool_calls`.
LANGCHAIN_PROFILE = Profile(
    name="langchain",
    history_label="langchain_messages", history_container="messages", history_role_field="type",
    history_role_map={"human": "user", "ai": "assistant", "tool": "tool", "system": "system"},
    context_label="langchain_configurable",
    tools_label="langchain_tools", tools_container="tools",
    calls_label="langchain_tool_calls", calls_container="tool_calls",
    server_owned_context=frozenset({"role", "authorized", "limit", "approved", "is_owner"}),
)


def _list(content, container: str) -> list:
    if container:
        v = (content or {}).get(container) if isinstance(content, dict) else None   # a null/malformed value -> []
        return v if isinstance(v, list) else []
    return content if isinstance(content, list) else []


def _norm(label) -> str:
    """NLIP keys/labels are case-insensitive (ECMA-430); match the profile case-insensitively so a case-variant label
    (e.g. AG2_CONTEXT) cannot smuggle authority past the SE — a parser-differential a case-sensitive match would miss."""
    return str(label or "").strip().lower()


def _history_item(ev, p: Profile, origin: str) -> StateItem:
    """Map one history EVENT to a state item exactly once, so an event witnessed at egress and the same event read
    back from `history_label` at ingress produce the identical digest (role mapping + canonical content)."""
    kind = str(ev.get(p.history_role_field, "")) if isinstance(ev, dict) else ""
    role = p.history_role_map.get(kind, "data")
    return StateItem(role=role, origin=origin, canonical=ev if isinstance(ev, dict) else {"value": ev})


def response_items(canon_response: dict, p: Profile) -> list[StateItem]:
    """The authority state items a framework's client will accumulate from THIS egress response and resend as history
    next turn — in that resend representation, so the SE can witness them now. Empty when the profile declares no
    response->history mapping (the response already carries its authority as a history submessage: the echo form)."""
    if p.response_events is None:
        return []
    return [_history_item(ev, p, f"{p.history_label}[egress][{i}]")
            for i, ev in enumerate(p.response_events(canon_response) or [])]


def extract_items(submessages: list[dict], p: Profile) -> list[StateItem]:
    """Turn a message's submessages into ordered authority-bearing state items per the profile."""
    items: list[StateItem] = []
    for sub in submessages or []:
        label = sub.get("label")
        lab = _norm(label)
        content = sub.get("content")
        if lab == p.history_label:
            for i, ev in enumerate(_list(content, p.history_container)):
                items.append(_history_item(ev, p, f"{label}[{i}]"))
        elif lab == p.context_label:
            items.append(StateItem(role="context", origin=label, canonical=content if isinstance(content, dict) else {}))
        elif lab == p.tools_label:
            for i, t in enumerate(_list(content, p.tools_container)):
                items.append(StateItem(role="tool_schema", origin=f"{label}[{i}]",
                                       canonical=t if isinstance(t, dict) else {"name": str(t)}))
        elif lab == p.calls_label:
            for i, c in enumerate(_list(content, p.calls_container)):
                items.append(StateItem(role="tool_call", origin=f"{label}[{i}]",
                                       canonical=c if isinstance(c, dict) else {"name": str(c)}))
        else:
            items.append(StateItem(role="data", origin=label or "unlabelled",
                                   canonical=content if isinstance(content, dict) else {"value": content}))
    return items


def offered_tools(items: list[StateItem]) -> set[str]:
    return {str(it.canonical.get("name", "")) for it in items if it.role == "tool_schema"}


# ---- invariant checks (pure) ----

def i1_role_integrity(item: StateItem, witnessed: set[str]) -> tuple[bool, str]:
    if item.role not in I1_ROLES:
        return True, "not an I1-guarded role"
    if item.item_digest in witnessed:
        return True, "witnessed by the SE"
    return False, f"peer-authored {item.role} not witnessed by the SE (forged authority)"


def i3_reply_binding(call: dict, offered: set[str]) -> tuple[bool, str]:
    name = str(call.get("name") or call.get("tool") or "")
    if name in offered:
        return True, "tool offered in request"
    return False, f"tool '{name}' not offered by the request (unsolicited call)"


def i4_no_override(peer_context: dict, p: Profile) -> tuple[bool, str]:
    owned = {s.lower() for s in p.server_owned_context}        # case-insensitive (NLIP keys are case-insensitive)
    clashes = sorted(k for k in (peer_context or {}) if str(k).lower() in owned)
    if clashes:
        return False, f"peer tried to set server-owned keys: {clashes}"
    return True, "no server-owned keys overridden"
