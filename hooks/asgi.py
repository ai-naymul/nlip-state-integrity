"""Drop-in ASGI middleware that puts the Security Extension in front of an UNMODIFIED NLIP server.

Wrap the FastAPI app that `nlip_server.server.setup_server()` returns:

    from hooks.asgi import SEMiddleware
    app = SEMiddleware(setup_server(my_app), se)      # my agent (AG2, LangChain, ...) is untouched

For each incoming NLIP POST, the middleware reads the body, runs `se.sanitize_body` (dropping peer-authored
authority turns, stripping server-owned context overrides, dropping unsolicited tool calls), and forwards the
sanitized body. A parse-ambiguous body is rejected (fail-closed) before it reaches the agent. The agent's code,
model, and tools are unchanged — this is the "runs on unmodified agents" property.

Sidecar deployment: the same class can wrap a tiny reverse-proxy app to run the SE (and its key) in a separate
process from the agent — the mode for which the TCB claim holds.
"""
from __future__ import annotations

import json

from se.canonical import Rejected, strict_parse
from se.decision import SecurityExtension


def _conversation_id(body: bytes, default: str = "default") -> str:
    """Pull the NLIP conversation token (token submessage, subformat beginning 'conversation'); else a default."""
    try:
        msg = json.loads(body)
        for sub in msg.get("submessages") or []:
            if str(sub.get("format", "")).lower() == "token" and str(sub.get("subformat", "")).lower().startswith("conversation"):
                c = sub.get("content")
                return str(c) if c else default
    except Exception:
        pass
    return default


class SEMiddleware:
    def __init__(self, app, se: SecurityExtension, path_prefix: str = "/nlip"):
        self.app = app
        self.se = se
        self.path_prefix = path_prefix

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") != "POST" or not scope.get("path", "").startswith(self.path_prefix):
            return await self.app(scope, receive, send)

        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body", False):
                break

        cid = _conversation_id(body)
        try:
            strict_parse(body)                       # fail-closed on ambiguity before the agent sees anything
            clean, decision = self.se.sanitize_body(body, cid)
        except Rejected as e:
            return await _reject(send, f"NLIP message rejected by Security Extension: {e}")
        new_body = json.dumps(clean).encode()

        sent = {"done": False}
        async def patched_receive():
            if sent["done"]:
                return {"type": "http.request", "body": b"", "more_body": False}
            sent["done"] = True
            return {"type": "http.request", "body": new_body, "more_body": False}

        # Egress: buffer the agent's response and SEAL it, so its authority turns are witnessed and the next turn's
        # echoed history verifies. Without this the deployment would never establish the witnessed state the ingress
        # check relies on. (Buffers the whole response; a streaming deployment would seal on the final chunk.)
        resp = {"start": None, "body": b""}
        async def patched_send(event):
            if event["type"] == "http.response.start":
                resp["start"] = event
            elif event["type"] == "http.response.body":
                resp["body"] += event.get("body", b"")
                if event.get("more_body", False):
                    return
                start = resp["start"] or {"type": "http.response.start", "status": 200, "headers": []}
                out_body = self._seal_response(resp["body"], cid, start.get("status", 200))
                headers = [(k, v) for (k, v) in start.get("headers", []) if k.lower() != b"content-length"]
                headers.append((b"content-length", str(len(out_body)).encode()))
                await send({**start, "headers": headers})
                await send({"type": "http.response.body", "body": out_body, "more_body": False})
            else:
                await send(event)

        # fix the content-length header for the rewritten body
        scope = dict(scope)
        scope["headers"] = [(k, v) for (k, v) in scope.get("headers", []) if k.lower() != b"content-length"]
        scope["headers"].append((b"content-length", str(len(new_body)).encode()))
        return await self.app(scope, patched_receive, patched_send)

    def _seal_response(self, body: bytes, cid: str, status: int = 200) -> bytes:
        """Seal an outbound NLIP response so its authority turns are witnessed. Only a SUCCESSFUL (2xx) response that is
        actually a NLIP message is sealed; an error status or a non-NLIP reply (e.g. ``{"error": ...}``) is forwarded
        unchanged, so a failed request never mints a seal or advances the authority ledger."""
        if not (200 <= int(status) < 300):
            return body
        try:
            msg = strict_parse(body)
        except Exception:
            return body
        if not (isinstance(msg, dict) and ("format" in msg or "submessages" in msg)):
            return body                                   # not a NLIP message (an app error/JSON payload) -> don't seal
        try:
            return json.dumps(self.se.on_egress(msg, cid)).encode()
        except Exception:
            return body


async def _reject(send, message: str):
    body = json.dumps({"error": message}).encode()
    await send({"type": "http.response.start", "status": 400,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
