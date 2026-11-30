# Proposed upstream patches (reference SDK conformance + the SE hook)

These accompany the responsible-disclosure note to the NLIP/AG2 maintainers. Each maps to a finding in
`../conformance.md`. C1 and C2 are verified, apply-ready unified diffs (each tested: `patch -p1` applies cleanly and the
fix resolves the reproducer). C3–C4 touch session logic / framework internals and are described precisely for
coordination with the maintainers rather than shipped as blind diffs.

## C1 — reserved auth-token subformat (`c1_auth_token_prefix.patch`) — MERGED upstream (nlip_sdk PR #5, 30 Nov 2026)
`nlip_sdk/nlip.py` `ReservedTokens.auth = 'authorization'` → `'authentication'`. ECMA-430 §6.2 names the reserved
subformat `authentication`, and the enum's own docstring says "auth is authentication token", so the current value
makes `is_auth('authentication')` return `False` and a conformant authentication token is neither recognised nor
echoed. One-line change; verified to apply cleanly with `patch -p1` against the installed `nlip_sdk`.

## C2 — case-insensitive envelope keys (`c2_case_insensitive_keys.patch`) — MERGED upstream (nlip_sdk PR #6, 30 Nov 2026)
`nlip_sdk/nlip.py`: the Pydantic message model rejects capitalised envelope keys (e.g. `Format`) with a
`ValidationError`, although ECMA-430 requires field names to be treated case-insensitively. The patch adds a
`model_validator(mode="before")` that lowercases top-level keys on `NLIP_Message` and `NLIP_SubMessage` before
validation. Verified: `patch -p1` applies cleanly, and after it `NLIP_Message(**{"Format":...,"Subformat":...,
"Content":...})` parses. This is a parser-differential hazard (a guard and an executor that disagree on case accept
different messages — cf. tool-call smuggling), and it is the same rule our own SE now enforces on labels (the fuzzer
found us violating it first). Land it with a conformance test asserting `Format`/`FORMAT`/`format` parse identically.

## C3 — token echo / fixation (ECMA-430 §6.2)
`nlip_server` session handling echoes only the conversation token, forced to the client-supplied value, and drops
`authentication`/suffixed tokens. §6.2 requires echoing each received token submessage unchanged except ones the
endpoint itself created. Fix: echo every non-self-issued token submessage verbatim, and never adopt a client-chosen
conversation-token value for a server-minted session (bind it to the server's own session id). Pairs with the new
SCO 7.2.8 (session-credential binding) and its test criterion in `../proposed_sco.md`.

## C4 — peer-supplied state restoration (the main flaw)
`ag2.extensions.nlip` restores client-supplied history/context/tools/calls as trusted state
(`executor._dispatch` merges `{**server, **client}`; `strip_reserved_variables` filters only `ag:`/`a2a:` prefixes).
The structural fix is the Security Extension in this repo (demote I1 / strip I4 / drop I3), offered upstream as the
`extensions=` hook (Annex D.3) + an AG2 `BaseMiddleware` (`../../hooks/`). Disclosed privately before publication.
