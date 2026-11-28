"""Type-2 (agent-to-agent) hook: seal outbound NLIP state, verify inbound — a thin client subclass.

For the client side of an NLIP hop, the SE seals the state this agent emits (so a peer SE can verify it) and verifies
+ sanitizes the state a peer returns before this agent restores it. This mirrors hooks/asgi.py (the server side) for
the client path. nlip_client is imported lazily so the module (and `make verify`) load with no nlip install.

    from hooks.nlip_client_hook import sealing_client
    client = sealing_client(my_nlip_client, se, conversation_id="c1")
"""
from __future__ import annotations

import json

from se.decision import SecurityExtension


def sealing_client(inner, se: SecurityExtension, conversation_id: str = "default"):
    """Wrap any object with async/sync `send(message)->reply`: seal egress, sanitize ingress. Framework-agnostic."""
    class _Sealing:
        def __init__(self):
            self._inner = inner

        def _seal(self, message: dict) -> dict:
            return se.on_egress(message, conversation_id)

        def _verify(self, reply):
            raw = reply if isinstance(reply, (str, bytes)) else json.dumps(reply)
            clean, decision = se.sanitize_body(raw, conversation_id)
            return clean, decision

        def send(self, message):
            sealed = self._seal(message if isinstance(message, dict) else json.loads(message))
            reply = self._inner.send(sealed)
            clean, _ = self._verify(reply)
            return clean

        async def asend(self, message):
            sealed = self._seal(message if isinstance(message, dict) else json.loads(message))
            reply = await self._inner.asend(sealed)
            clean, _ = self._verify(reply)
            return clean

    return _Sealing()
