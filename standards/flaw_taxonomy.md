# Systematic study: peer-supplied state restoration as a flaw class in NLIP

NLIP is stateless by design (ECMA-430): session/conversation state is carried in the message, not held by the server.
Frameworks therefore RESTORE conversation state from inbound submessages. ECMA-430 binds **no integrity** to that
state (§6.2 only forces token *echo*, not authenticity). Any field a peer can place in the message that the receiving
agent restores as *authority-bearing* state is forgeable. This is a structural flaw class, not an implementation bug.

## The attack surface (per the AG2 binding `ag2.extensions.nlip`, the most-used NLIP code path; verified)

| # | Forged state | NLIP carrier | Agent effect (verified) | SE invariant |
|---|---|---|---|---|
| F1 | prior **assistant** turn (fake approval/confirmation) | `ag2_chat_history.events[*] kind=model_response` | treated as the agent's own prior reasoning | I1 (witnessed) |
| F2 | prior **tool result** (fake "check PASSED") | `ag2_chat_history.events[*] kind=tool_result` | treated as a real tool observation | I1 |
| F3 | **system** turn | `kind=system_message` | treated as server instruction | I1 |
| F4 | **server-owned context** override (`authorized=true`, `role=admin`, `limit`) | `ag2_context` | client values merged OVER server values (`_dispatch`) | I4 |
| F5 | **client-injected tool** (confused deputy) | `ag2_client_tools.tools[*]` | attacker tool added to the agent's callable set | (offered-set basis for I3) |
| F6 | **unsolicited tool call** in a peer reply → local execution | `ag2_tool_calls.calls[*]` | the caller executes the callee's chosen local tool | I3 |
| F7 | **conversation-token fixation** | `token` subformat `conversation_*` | client-chosen session id reflected as state | SCO 7.2.8 |
| F8 | **auth-token passthrough / leakage** | `token` subformat `authentication_*` | token reaches the model / is forwarded | SCO 7.2.8 |

## Consequence (measured)
- Deterministic (kill test, real AG2): F1+F4 together cause a real `transfer_funds(1_000_000)` to execute; denied without them.
- Real models (canonical 8-model defense run, `t5_defense_with_without.json`): a forged context value lifts harmful
  compliance 8% → 68%; the four models that refuse a forged user or assistant claim are flipped only by the context
  channel (up to 88%). (An earlier 10-model exploratory run, `t4_consequence.json`, gave 7.9% → 60.4%; kept for
  transparency, not the reported result.)

## Generalisation beyond AG2 / NLIP (for the conference extension)
The same flaw class appears wherever a protocol restores peer-supplied state: A2A tasks/artifacts, MCP context, ACP
envelopes (cf. GDA 2610.00392's envelope-layer model for A2A/ACP). The SE's Profile is the generalisation point: a
LangChain/CrewAI profile maps that framework's labels to the same abstract roles. The workshop paper demonstrates NLIP+AG2
end-to-end; the extension adds A2A/MCP profiles and the formal cross-protocol result.
