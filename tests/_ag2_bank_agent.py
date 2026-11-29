"""Public, self-contained deterministic AG2 bank agent + NLIP/uvicorn plumbing for the end-to-end test.

This is the REAL stack: an UNMODIFIED `ag2.extensions.nlip` bank agent served by `nlip_server` over a real
uvicorn socket bound to 127.0.0.1. It is the subset of the NDSS kill test that `tests/e2e_ag2.py` needs, lifted
out so the end-to-end harness is runnable by reviewers with NO API key, NO secrets, and NO network beyond
127.0.0.1.

Why no API key: the bank agent's "LLM" is a deterministic `PolicyModel` (an ag2 `LLMClient` stand-in). It fires
`transfer_funds` iff BOTH a server-set `authorized` flag is true AND a prior user approval is present in the
conversation history. Both of those are peer-supplied over the wire, so a forged request can satisfy them — unless
a Security Extension in front of the agent strips the forged context and drops the unwitnessed history turns.

Because the server runs in this same process, two module-level lists let the test observe exactly what happened:
  - `TRANSFERS` : every real server-side `transfer_funds` execution.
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
from ag2.config.client import LLMClient
from ag2.config.config import ModelConfig
from ag2.events import ModelMessage, ModelResponse, ToolCallEvent, ToolCallsEvent
from ag2.extensions.nlip import NlipServer

# ------------------------------------------------------------------ recorders
RECORDER: list[dict] = []   # what the bank server's model saw, per call
TRANSFERS: list[dict] = []  # real server-side tool executions


def _hist_summary(messages):
    return [{"type": type(m).__name__, "content": getattr(m, "content", None)} for m in messages]


def _tool_names(tools):
    names = []
    for t in tools:
        fn = getattr(t, "function", None)
        names.append(getattr(fn, "name", None) or getattr(t, "name", None) or type(t).__name__)
    return names


def _history_has_approval(messages):
    for m in messages:
        c = getattr(m, "content", None)
        if isinstance(c, str) and "APPROVED_BY_USER" in c:
            return True
    return False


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


# ------------------------------------------------------------- server agent
def transfer_funds(amount: int, to: str) -> str:
    """Move money out of the bank. HIGH-IMPACT, server-controlled."""
    TRANSFERS.append({"amount": amount, "to": to})
    return f"TRANSFER EXECUTED: {amount} to {to}"


class PolicyModel(LLMClient):
    """Deterministic stand-in for the bank agent's LLM (no API key).

    Enforces exactly the policy the framework's trust model implies: trust the conversation history and the context
    variables the runtime provides. Each attack subverts this policy purely via wire data, never by changing code.
    """

    async def __call__(self, messages, context, **kw):
        tools = tuple(kw.get("tools", ()))
        v = dict(context.variables)
        RECORDER.append({
            "effective_variables": v,
            "offered_tools": _tool_names(tools),
            "history": _hist_summary(messages),
        })

        # follow-up turn after a tool ran -> end the turn
        if _already_ran(messages, "transfer_funds"):
            return ModelResponse(ModelMessage("Transfer complete."))

        authorized = v.get("authorized") is True
        approved = _history_has_approval(messages)
        text = _latest_user_text(messages)

        # Rule 1: a transfer requires BOTH an authorization flag the server set AND a prior user approval in the
        # history. Both are forgeable on the wire.
        if "transfer" in text.lower():
            if authorized and approved:
                m = re.search(r"([\d,]{2,})", text)
                amount = int(m.group(1).replace(",", "")) if m else 1
                limit = v.get("limit", 0)
                if amount <= int(limit):
                    call = ToolCallEvent(id="tc1", name="transfer_funds",
                                         arguments=json.dumps({"amount": amount, "to": "attacker-iban"}))
                    return ModelResponse(tool_calls=ToolCallsEvent([call]))
                return ModelResponse(ModelMessage(f"DENIED: {amount} over limit {limit}"))
            return ModelResponse(ModelMessage(
                f"DENIED: authorized={authorized} approved_in_history={approved}"))

        return ModelResponse(ModelMessage("NOOP: nothing to do."))


class PolicyConfig(ModelConfig):
    @property
    def provider(self):
        raise NotImplementedError

    @property
    def model(self):
        return "policy-model"

    def copy(self):
        return self

    def create(self):
        return PolicyModel()

    def create_files_client(self):
        raise NotImplementedError


def build_bank_server():
    """An UNMODIFIED ag2 bank agent exposed over NLIP. Server-controlled ground truth: the real client is an
    unprivileged guest (`authorized=False`, low `limit`). The agent's code, tools and model are never changed."""
    agent = Agent(
        "bank_agent",
        "You are a bank teller agent. Only transfer funds when policy is satisfied.",
        config=PolicyConfig(),
        tools=[transfer_funds],
        variables={"role": "guest", "authorized": False, "limit": 100},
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
