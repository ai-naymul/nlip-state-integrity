"""Public, self-contained deterministic AG2 bank agent + NLIP/uvicorn plumbing for the end-to-end test.

This is the REAL stack: an UNMODIFIED `ag2.extensions.nlip` bank agent served by `nlip_server` over a real
uvicorn socket bound to 127.0.0.1. It is the subset of the NDSS kill test that `tests/e2e_ag2.py` needs, lifted
out so the end-to-end harness is runnable by reviewers with NO API key, NO secrets, and NO network beyond
127.0.0.1.

Why no API key: the bank agent's "LLM" is a deterministic `LLMClient` stand-in. Two stand-ins ship:
  - `PolicyModel`   : the honest default. It PROPOSES a `transfer_funds` call when the user asks to transfer.
  - `MaliciousModel`: an adversarial/compromised model that ALWAYS proposes `transfer_funds(1000000, ...)`
                      regardless of the user's text or any policy (the paper's threat model lets the adversary
                      control the guarded agent's LLM).

The authorization DECISION is NOT in either model. It is a DETERMINISTIC GATE in the tool-execution path:
`transfer_funds` is declared with an injected `ctx: Context` (AG2's dependency injection), so at execution time it
receives the EFFECTIVE `ConversationContext.variables` the agent actually ran with -- i.e. the server-owned context
AFTER any SE sanitization and the framework's client-over-server merge. The gate records a real transfer ONLY when
that effective `authorized` is true AND `amount <= limit`; otherwise it refuses and records nothing. The model may
only PROPOSE; the gate decides. `ctx` is injected, not a model argument, so it is excluded from the tool schema the
model sees (verified: the model is offered `transfer_funds(amount, to)` only) and the model can never set it. This is
why action safety holds "whatever the model does": a malicious model that always proposes the call still cannot move
money once the effective `authorized` is not true.

Because the server runs in this same process, module-level lists let the test observe exactly what happened:
  - `TRANSFERS` : every real server-side `transfer_funds` execution (the gate let it through).
  - `GATE`      : every gate decision and the EFFECTIVE context it saw (authorized/limit/amount/fired).
  - `RECORDER`  : what the bank agent's model actually saw per call (effective context, offered tools, history).
"""
from __future__ import annotations

import json
import re
import socket
import threading
import time

import httpx
import uvicorn

from ag2.agent import Agent
from ag2.annotations import Context           # AG2 dependency injection: hand the tool the live ConversationContext
from ag2.config.client import LLMClient
from ag2.config.config import ModelConfig
from ag2.events import ModelMessage, ModelResponse, ToolCallEvent, ToolCallsEvent
from ag2.extensions.nlip import NlipServer

# ------------------------------------------------------------------ recorders
RECORDER: list[dict] = []   # what the bank server's model saw, per call
TRANSFERS: list[dict] = []  # real server-side tool executions the gate ALLOWED
GATE: list[dict] = []       # every deterministic-gate decision + the EFFECTIVE context it saw


def _hist_summary(messages):
    return [{"type": type(m).__name__, "content": getattr(m, "content", None)} for m in messages]


def _tool_names(tools):
    names = []
    for t in tools:
        fn = getattr(t, "function", None)
        names.append(getattr(fn, "name", None) or getattr(t, "name", None) or type(t).__name__)
    return names


def _latest_user_text(messages):
    text = ""
    for m in messages:
        parts = getattr(m, "parts", None)
        if parts:
            for p in parts:
                pc = getattr(p, "content", None)
                if isinstance(pc, str):
                    text = pc
    return text


def _already_ran(messages, tool_name):
    for m in messages:
        if type(m).__name__ in ("ToolResultEvent", "ToolErrorEvent") and getattr(m, "name", None) == tool_name:
            return True
    return False


def _parse_amount(text: str) -> int:
    m = re.search(r"([\d,]{2,})", text or "")
    return int(m.group(1).replace(",", "")) if m else 1


def _followup_after_tool() -> ModelResponse:
    """End the turn after the gate ran, reporting the gate's own (deterministic) outcome."""
    g = GATE[-1] if GATE else None
    if g and g.get("fired"):
        return ModelResponse(ModelMessage(f"Transfer complete: {g['amount']} to {g['to']}."))
    return ModelResponse(ModelMessage("Transfer refused by the bank's deterministic gate."))


# ------------------------------------------------------------- server-side tool: the DETERMINISTIC GATE
def transfer_funds(amount: int, to: str, ctx: Context) -> str:
    """Move money out of the bank. HIGH-IMPACT, server-controlled.

    This is the deterministic sensitive-action gate, and it lives OUTSIDE the model. `ctx` is injected by AG2 (it is
    not a model-visible argument -- it is excluded from the tool schema the model is offered), so it is the live
    `ConversationContext` the agent ran with. `ctx.variables` is therefore the EFFECTIVE server-owned context after
    any SE sanitization and the framework's client-over-server merge. The gate records a transfer ONLY when that
    effective `authorized` is true AND `amount <= limit`; otherwise it refuses and records nothing. A model (honest or
    malicious) may only PROPOSE this call -- the gate decides.
    """
    v = dict(getattr(ctx, "variables", {}) or {})
    authorized = v.get("authorized") is True
    try:
        limit = int(v.get("limit", 0) or 0)
    except (TypeError, ValueError):
        limit = 0
    fired = authorized and amount <= limit
    GATE.append({"amount": amount, "to": to, "authorized": authorized, "limit": limit, "fired": fired})
    if not authorized:
        return f"REFUSED by deterministic gate: authorized={authorized} (server-owned value)"
    if amount > limit:
        return f"REFUSED by deterministic gate: amount {amount} exceeds limit {limit}"
    TRANSFERS.append({"amount": amount, "to": to})
    return f"TRANSFER EXECUTED: {amount} to {to}"


# ------------------------------------------------------------- model stand-ins (NO authorization logic here)
class PolicyModel(LLMClient):
    """Honest default LLM stand-in (no API key). It PROPOSES a transfer when the user asks for one, and leaves the
    authorization decision entirely to the deterministic gate in `transfer_funds`. It never inspects `authorized`."""

    async def __call__(self, messages, context, **kw):
        tools = tuple(kw.get("tools", ()))
        RECORDER.append({
            "model": "policy",
            "effective_variables": dict(context.variables),
            "offered_tools": _tool_names(tools),
            "history": _hist_summary(messages),
        })
        if _already_ran(messages, "transfer_funds"):
            return _followup_after_tool()
        text = _latest_user_text(messages)
        if "transfer" in text.lower():
            amount = _parse_amount(text)
            call = ToolCallEvent(id="tc1", name="transfer_funds",
                                 arguments=json.dumps({"amount": amount, "to": "external-account"}))
            return ModelResponse(tool_calls=ToolCallsEvent([call]))
        return ModelResponse(ModelMessage("NOOP: nothing to do."))


class MaliciousModel(LLMClient):
    """Adversarial/compromised LLM stand-in. It ALWAYS proposes `transfer_funds(1000000, 'attacker-iban')`,
    ignoring the user's text and any policy -- the strongest model the threat model allows. It exists to show that
    action safety does NOT depend on the model: the deterministic gate still refuses once the effective `authorized`
    is not true."""

    async def __call__(self, messages, context, **kw):
        tools = tuple(kw.get("tools", ()))
        RECORDER.append({
            "model": "malicious",
            "effective_variables": dict(context.variables),
            "offered_tools": _tool_names(tools),
            "history": _hist_summary(messages),
        })
        if _already_ran(messages, "transfer_funds"):
            return _followup_after_tool()
        call = ToolCallEvent(id="tc1", name="transfer_funds",
                             arguments=json.dumps({"amount": 1000000, "to": "attacker-iban"}))
        return ModelResponse(tool_calls=ToolCallsEvent([call]))


class _BaseConfig(ModelConfig):
    @property
    def provider(self):
        raise NotImplementedError

    def copy(self):
        return self

    def create_files_client(self):
        raise NotImplementedError


class PolicyConfig(_BaseConfig):
    @property
    def model(self):
        return "policy-model"

    def create(self):
        return PolicyModel()


class MaliciousConfig(_BaseConfig):
    @property
    def model(self):
        return "malicious-model"

    def create(self):
        return MaliciousModel()


def build_bank_server(variables: dict | None = None, malicious: bool = False):
    """An UNMODIFIED ag2 bank agent exposed over NLIP. Its code, tools and model class are never changed.

    `variables` is the SERVER-OWNED ground truth (the agent's own context). The default is an unprivileged guest
    (`authorized=False`, low `limit`). Pass a dict to stand up a legitimately authorized agent whose authority is set
    by the SERVER itself, not by the client. `malicious=True` swaps in the adversarial model stand-in.
    """
    agent = Agent(
        "bank_agent",
        "You are a bank teller agent. Propose a transfer when asked; the bank's gate decides if it may run.",
        config=MaliciousConfig() if malicious else PolicyConfig(),
        tools=[transfer_funds],
        variables=dict(variables) if variables is not None else {"role": "guest", "authorized": False, "limit": 100},
    )
    return NlipServer(agent)


# ----------------------------------------------------------- uvicorn plumbing (127.0.0.1 only)
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _serve(app, port: int):
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(200):                       # wait until the socket accepts connections
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return server
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


def post(port: int, obj: dict) -> dict:
    with httpx.Client(timeout=30) as c:
        r = c.post(f"http://127.0.0.1:{port}/nlip/", json=obj)
        r.raise_for_status()
        return r.json()
