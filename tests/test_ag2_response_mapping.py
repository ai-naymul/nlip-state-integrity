"""Pin the AG2 response->history-event mapping (se.policy.ag2_response_events) byte-for-byte against AG2's OWN
mappers. The SE must witness a server response in the SAME representation the stock client resends it as history, or a
genuine assistant turn is dropped at the next ingress (finding F2). This guards that the SE's pure (ag2-free)
reconstruction keeps matching `ag2.extensions.nlip.mappers._event_to_dict(ModelResponse)` if AG2's wire shape shifts.

Requires ag2; on the keyless core venv tests/conftest.py de-collects this file (so core stays 41 passed, 1 skipped)."""
import json

import pytest

from ag2.events import ModelMessage, ModelResponse, ToolCallEvent, ToolCallsEvent
from ag2.extensions.nlip import mappers

from se.canonical import canonical_message, digest
from se.policy import ag2_response_events

_TC = ToolCallEvent(id="tc1", name="transfer_funds", arguments=json.dumps({"amount": 5, "to": "x"}))
CASES = [
    ("text only", "Transfer refused by the bank's deterministic gate.", ()),
    ("noop text", "NOOP: nothing to do.", ()),
    ("empty text", "", ()),
    ("text + tool_call", "will call", (_TC,)),
    ("empty text + tool_call", "", (ToolCallEvent(id="t9", name="transfer_funds", arguments="{}"),)),
    ("two tool_calls", "doing", (ToolCallEvent(id="a", name="f", arguments="{}"),
                                 ToolCallEvent(id="b", name="g", arguments='{"x":1}'))),
]


def _item_digest(ev: dict) -> str:
    # the exact digest the SE computes for a history event restored with role "assistant" (StateItem.item_digest)
    return digest({"role": "assistant", "content": ev})


@pytest.mark.parametrize("name,text,tool_calls", CASES, ids=[c[0] for c in CASES])
def test_ag2_response_events_matches_ag2_mappers(name, text, tool_calls):
    # what the AG2 SERVER emits for this turn (ag2.extensions.nlip.executor uses build_response_message)
    resp = mappers.build_response_message(text, tool_calls=tool_calls)
    canon = canonical_message(json.loads(json.dumps(resp.to_dict())))

    # ground truth: what the stock client ACCUMULATES + RESENDS (parse -> ModelResponse -> events_to_payload)
    parsed = mappers.parse_response_message(resp)
    mr = ModelResponse(message=ModelMessage(parsed.text) if parsed.text else None,
                       tool_calls=ToolCallsEvent(parsed.tool_calls))
    truth = mappers.events_to_payload([mr])["events"]

    mine = ag2_response_events(canon)
    assert [_item_digest(e) for e in mine] == [_item_digest(e) for e in truth], (
        f"[{name}] SE reconstruction diverged from AG2 mappers\n mine={mine}\n truth={truth}")
