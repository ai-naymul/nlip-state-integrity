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


AG2_PROFILE = Profile(
    name="ag2",
    history_label="ag2_chat_history", history_container="events", history_role_field="kind",
    history_role_map={"user_input": "user", "model_response": "assistant", "tool_result": "tool",
                      "system_message": "system"},
    context_label="ag2_context",
    tools_label="ag2_client_tools", tools_container="tools",
    calls_label="ag2_tool_calls", calls_container="calls",
    server_owned_context=frozenset({"role", "authorized", "limit", "approved", "is_owner"}),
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
        return (content or {}).get(container, []) if isinstance(content, dict) else []
    return content if isinstance(content, list) else []


def _norm(label) -> str:
    """NLIP keys/labels are case-insensitive (ECMA-430); match the profile case-insensitively so a case-variant label
    (e.g. AG2_CONTEXT) cannot smuggle authority past the SE — a parser-differential a case-sensitive match would miss."""
    return str(label or "").strip().lower()


def extract_items(submessages: list[dict], p: Profile) -> list[StateItem]:
    """Turn a message's submessages into ordered authority-bearing state items per the profile."""
    items: list[StateItem] = []
    for sub in submessages or []:
        label = sub.get("label")
        lab = _norm(label)
        content = sub.get("content")
        if lab == p.history_label:
            for i, ev in enumerate(_list(content, p.history_container)):
                kind = str(ev.get(p.history_role_field, "")) if isinstance(ev, dict) else ""
                role = p.history_role_map.get(kind, "data")
                items.append(StateItem(role=role, origin=f"{label}[{i}]",
                                       canonical=ev if isinstance(ev, dict) else {"value": ev}))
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
