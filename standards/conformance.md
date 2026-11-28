# NLIP SDK conformance findings (verified from source, ag2 1.3.4 / nlip_sdk 0.1.3)

These are concrete, mergeable fixes and paper findings. Each was reproduced by running the installed SDK.

## C1 — Reserved auth-token prefix contradicts ECMA-430 §6.2  [VERIFIED]
`nlip_sdk.nlip.ReservedTokens.auth = 'authorization'`, but ECMA-430 §6.2 reserves the subformat prefix
**`authentication`**. Consequence (reproduced): `ReservedTokens.is_auth('authentication')` returns **False** — a
spec-conformant authentication token is not recognised as an auth token, so §6.2 handling (echo, credential translation)
does not apply to it; and `add_token(..., 'authorization')` is required to hit the auth path, which the spec does not
sanction. **Fix:** reserve `authentication` (keep `authorization` as a deprecated alias for one release).

## C2 — Envelope keys are case-sensitive, contradicting the case-insensitivity rule  [VERIFIED]
ECMA-430 treats envelope field names case-insensitively, and Annex A's informative JSON Schema uses capitalised keys
(`"Format"`). The SDK's Pydantic model requires lower-case (`format`): `NLIP_Message.model_validate({'Format':'text',
...})` raises `ValidationError: format Field required`. Consequence: the **same message parses in one reader and is
rejected by another** — a parser-differential hazard (cf. tool-call smuggling, 2611.30624). **Fix:** normalise envelope
key case on parse (and reject duplicate/case-colliding keys, as the SE's `strict_parse` does).

## C3 — Token echo (§6.2) not honoured for authentication/suffixed tokens  [VERIFIED by research, kill test]
§6.2: "the end-point must include the same submessage … in its response … except when the token was initially created
by the end-point." Reproduced in the kill test: the conversation token is reflected **at the client's chosen value**
(a fixation primitive), while authentication tokens are **dropped** (not echoed). **Fix:** echo all peer-created token
submessages unchanged; never reflect a client-chosen conversation token as server state (see SCO 7.2.8).

## C4 — Peer-supplied conversation state restored without integrity (the main flaw)  [VERIFIED, kill test + e2e]
`ag2.extensions.nlip` restores client-supplied history, context variables, tool schemas and tool calls as trusted
state (`executor.py` history replace + context merge, client over server). This is SCO 7.2.7 (proposed). **Fix:** the
reference Security Extension (this repo) as a `BaseMiddleware`/sidecar; `strip_reserved_variables` should also protect
server-owned keys, not only `ag:`/`a2a:` prefixes.
