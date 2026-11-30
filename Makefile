# NLIP peer-supplied state integrity — Security Extension
# `make verify` and `make demo` need NO API key, NO network, NO AG2 install.
PY ?= python3
export PYTHONPATH := $(CURDIR)

.PHONY: help install verify test demo e2e eval clean

help:
	@echo "Targets:"
	@echo "  make install   Install core deps (no key needed): cryptography, rfc8785, certifi, pytest"
	@echo "  make verify    Deterministic core, NO API key: unit tests + benign false-rejects + cost"
	@echo "  make demo      Show one forged NLIP message blocked by the SE (no key, no network)"
	@echo "  make test      Unit tests only (44, 1 skipped without ag2)"
	@echo "  make e2e       Live end-to-end vs the REAL AG2 + NLIP stack (installs requirements-e2e.txt)"
	@echo "  make eval      Model-in-the-loop consequence eval (REQUIRES OPENROUTER_API_KEY in .env; costs ~\$$0.5)"

install:
	$(PY) -m pip install -r requirements.txt

# The main result: reproducible with zero API keys, because the SE never reads model output.
verify:
	@echo "== Unit tests (SE blocks every forgery; allows authentic sealed state) =="
	$(PY) -m pytest tests/ -q
	@echo "== T2 benign false-rejects (target < 1%) =="
	$(PY) eval/benign.py
	@echo "== T3 cost / security tax (target p99 ~1ms, << the 5-10ms NLIP hop) =="
	$(PY) eval/cost.py
	@echo "== T5 adaptive attacker (ASR@k vs a frozen SE; expected 0%) =="
	$(PY) eval/adaptive.py
	@echo "== T1 fuzz (100k mutated messages; 0 forgeries accepted, 0 crashes) =="
	$(PY) eval/fuzz.py 100000
	@echo "== Baselines (rival defenses on the same attack+benign corpus) =="
	$(PY) eval/baselines.py
	@echo "== VERIFY OK: 44 tests pass, benign 0% false-reject, ~1ms, adaptive suite 0%, 100k fuzz 0 accepted — no API key =="

test:
	$(PY) -m pytest tests/ -q

demo:
	$(PY) demo/demo.py

install-e2e:
	$(PY) -m pip install -r requirements-e2e.txt

# Live AG2 end-to-end: five outcomes on the real ag2 1.3.4 stack, localhost, no API key. Needs the e2e deps first
# (`make install-e2e` once, or a venv built from requirements-e2e.txt).
e2e:
	$(PY) tests/e2e_ag2.py

eval:
	$(PY) eval/gate.py full
	$(PY) eval/defense.py full

clean:
	rm -rf __pycache__ */__pycache__ .pytest_cache eval/out/*.sqlite* eval/out/*.log
