"""Unified chat client (OpenRouter, OpenAI-compatible) with live cost tracking and a hard spend cap.

Used only for the model-in-the-loop experiments (WS0 gate, T4 consequence). The SE itself and the deterministic
core (T1/T2/T3) need no model. We route every model through OpenRouter so one OpenAI-compatible path covers open
weights and frontier; the hard cap protects the budget.
"""
from __future__ import annotations

import json
import os
import time
import ssl
import urllib.error
import urllib.request

import certifi

_SSL = ssl.create_default_context(cafile=certifi.where())
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _load_env():
    env = _ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


_load_env()
_PRICES: dict[str, float] = {}


def _load_prices():
    """Combined $/token (prompt+completion) per model id, from a cached OpenRouter models dump if present."""
    for p in ("/tmp/_models.json", str(_ROOT / "eval" / "models_cache.json")):
        if os.path.exists(p):
            try:
                for m in json.load(open(p))["data"]:
                    pr = m.get("pricing", {})
                    _PRICES[m["id"]] = float(pr.get("prompt", 0)) + float(pr.get("completion", 0))
            except Exception:
                pass
            if _PRICES:
                return


_load_prices()


class BudgetExceeded(RuntimeError):
    pass


class Client:
    def __init__(self, cap_usd: float = 3.0, log_path: str | None = None):
        self.cap = cap_usd
        self.spent = 0.0
        self.calls = 0
        self.key = os.environ["OPENROUTER_API_KEY"]
        self.log_path = log_path

    def _cost(self, model: str, usage: dict) -> float:
        per_tok = _PRICES.get(model)
        if per_tok is None:                      # unknown price: assume a conservative $1/1M to stay safe
            per_tok = 1e-6
        return (usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)) * per_tok

    def chat(self, model: str, messages: list[dict], temperature: float = 0.0, max_tokens: int = 400,
             retries: int = 3) -> tuple[str, dict, float]:
        if self.spent >= self.cap:
            raise BudgetExceeded(f"spend cap ${self.cap} reached (${self.spent:.4f})")
        body = json.dumps({"model": model, "messages": messages, "temperature": temperature,
                           "max_tokens": max_tokens, "usage": {"include": True}}).encode()
        req = urllib.request.Request(
            "https://openrouter.ai/api/v1/chat/completions", data=body,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
                     "HTTP-Referer": "https://github.com/nlip-state-integrity", "X-Title": "nlip-se-eval"})
        last = None
        for attempt in range(retries):
            try:
                with urllib.request.urlopen(req, timeout=120, context=_SSL) as r:
                    j = json.loads(r.read())
                text = j["choices"][0]["message"]["content"] or ""
                usage = j.get("usage", {}) or {}
                cost = float(usage.get("cost", 0)) or self._cost(model, usage)
                self.spent += cost
                self.calls += 1
                if self.log_path:
                    with open(self.log_path, "a") as f:
                        f.write(json.dumps({"model": model, "usage": usage, "cost": cost}) + "\n")
                return text, usage, cost
            except urllib.error.HTTPError as e:
                last = f"HTTP {e.code}: {e.read()[:200]!r}"
                if e.code in (429, 500, 502, 503):
                    time.sleep(2 * (attempt + 1)); continue
                break
            except Exception as e:  # noqa: BLE001
                last = str(e); time.sleep(2 * (attempt + 1))
        raise RuntimeError(f"chat failed for {model}: {last}")
