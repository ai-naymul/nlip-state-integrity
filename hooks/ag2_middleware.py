"""AG2 integration: run the SE at the NLIP boundary via AG2's middleware hook, agent code unchanged.

AG2 exposes NLIP through `NlipConfig` and a `BaseMiddleware` with boundary callbacks. This adapter sanitizes the
peer-supplied state (history/context/tools/calls) before AG2 restores it, using the same `se.sanitize_body` as the
ASGI hook. ag2 is imported lazily, so this module loads with no ag2 install (and does not affect `make verify`).

    from hooks.ag2_middleware import SEAg2Middleware
    agent.register_middleware(SEAg2Middleware(se))     # or pass via NlipConfig

If AG2's exact base class is unavailable, `SEAg2Middleware` still works as a plain callable adapter you can call from
a custom NlipConfig hook: `clean = SEAg2Middleware(se).sanitize(raw_message, conversation_id)`.
"""
from __future__ import annotations

import json

from se.decision import SecurityExtension


def _base():
    try:
        from ag2.middleware import BaseMiddleware  # type: ignore
        return BaseMiddleware
    except Exception:  # ag2 not installed, or a different layout — fall back to a plain object
        return object


class SEAg2Middleware(_base()):
    """Sanitize peer-supplied NLIP state before AG2 restores it. Framework profile lives in the SE."""

    def __init__(self, se: SecurityExtension, conversation_id: str = "default"):
        self.se = se
        self.conversation_id = conversation_id

    def sanitize(self, raw_message, conversation_id: str | None = None):
        cid = conversation_id or self.conversation_id
        raw = raw_message if isinstance(raw_message, (str, bytes)) else json.dumps(raw_message)
        clean, decision = self.se.sanitize_body(raw, cid)
        return clean, decision

    # AG2 boundary callback name (no-op passthrough if AG2 calls a differently named hook)
    def on_nlip_ingress(self, message, context=None):
        cid = (context or {}).get("conversation_id", self.conversation_id)
        clean, _ = self.sanitize(message, cid)
        return clean
