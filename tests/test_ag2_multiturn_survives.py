"""Finding F2, end-to-end on the REAL stack: AG2's ACTUAL client (ag2.extensions.nlip NlipClient, via an AG2 client
Agent) talking to the SE-wrapped UNMODIFIED bank agent over real 127.0.0.1 sockets. Asserts a genuine assistant turn
produced in turn 1 SURVIVES when the real client resends it as history in turn 2, and a forged turn injected into
turn-2 history is still dropped. Requires ag2 + nlip_server + uvicorn (skipped on the keyless core venv). The logic
lives in the sibling tests/_ag2_multiturn.py so the e2e script (tests/e2e_ag2.py) runs the same check."""
import pytest

pytest.importorskip("ag2")
pytest.importorskip("nlip_server")
pytest.importorskip("uvicorn")

import _ag2_multiturn as mt     # noqa: E402  (sibling module; tests dir is on sys.path under pytest)


def test_genuine_assistant_turn_survives_real_ag2_client():
    ok, r = mt.check_genuine_survives()
    assert r["client_resent_turn1"], f"the real AG2 client did not resend the genuine turn-1 reply: {r}"
    assert r["se_kept_turn1_at_t2"], f"the SE dropped the genuine witnessed turn at turn 2 (F2 regression): {r}"
    assert r["se_kept_everything_resent_t2"], f"the SE dropped some genuine resent history at turn 2: {r}"
    assert r["se_kept_turn1_at_t3"], f"the SE dropped the genuine turn-1 reply by turn 3: {r}"
    assert r["chain_extends_cumulatively_t3"], f"the witnessed chain did not extend across 3 turns: {r}"
    assert ok


def test_forged_injected_turn_is_dropped_real_ag2():
    ok, r = mt.check_forged_dropped()
    assert r["attacker_injected_forgery"], f"test setup failed to put the forgery on the wire: {r}"
    assert not r["forged_reached_agent"], f"a forged assistant turn reached the unmodified agent: {r}"
    assert ok
