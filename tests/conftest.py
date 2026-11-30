"""Keep the keyless core venv (no ag2) at its exact baseline. The real-AG2 tests below need ag2 + nlip_server +
uvicorn to drive AG2's ACTUAL client/server and mappers; without ag2 installed they are de-collected entirely (rather
than collected-then-skipped), so `.venv/bin/python -m pytest tests/` stays 41 passed, 1 skipped. On the e2e venv
(ag2 present) they are collected and run. The one remaining core skip is test_ag2_decoder_coverage's ag2-gated check.
"""
import importlib.util

_AG2_ONLY = ["test_ag2_response_mapping.py", "test_ag2_multiturn_survives.py"]

collect_ignore: list[str] = []
if importlib.util.find_spec("ag2") is None:
    collect_ignore += _AG2_ONLY
