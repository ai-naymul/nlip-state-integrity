"""Ingress probe — check that the SE-guarded NLIP endpoint is the ONLY way peer-supplied state reaches the agent.

The soundness argument (formal/theorem.md) assumes complete mediation: every path that can place state in agent memory
passes through the SE. That is a DEPLOYMENT property, not something the crypto can enforce, so we ship a probe the
operator runs against their composed ASGI app. It enumerates the app's HTTP routes and flags any state-mutating route
that is not behind the SE path prefix — a potential bypass. No model, no network; pure route introspection.

    from hooks.probe import ingress_report, assert_single_ingress
    assert_single_ingress(app, se_prefix="/nlip")     # raises if a bypass route exists
"""
from __future__ import annotations

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _collect_routes(app, _seen=None) -> list[tuple[str, str]]:
    """Duck-typed walk of Starlette/FastAPI routes (handles Mount/sub-apps). Returns (method, path) pairs."""
    _seen = _seen if _seen is not None else set()
    if id(app) in _seen:
        return []
    _seen.add(id(app))
    out: list[tuple[str, str]] = []
    routes = getattr(app, "routes", None)
    # an SEMiddleware (or any ASGI wrapper) exposes the inner app as .app
    inner = getattr(app, "app", None)
    if routes is None and inner is not None:
        return _collect_routes(inner, _seen)
    for r in routes or []:
        path = getattr(r, "path", getattr(r, "path_format", ""))
        methods = getattr(r, "methods", None)
        sub = getattr(r, "app", None)
        if sub is not None and getattr(sub, "routes", None) is not None:   # Mount / sub-app
            out += [(m, path.rstrip("/") + p) for (m, p) in _collect_routes(sub, _seen)]
        elif methods:
            for m in methods:
                out.append((m, path))
    return out


def ingress_report(app, se_prefix: str = "/nlip") -> dict:
    """Classify every mutating route as guarded (behind se_prefix) or a bypass (reaches the agent another way)."""
    routes = _collect_routes(app)
    guarded, bypass = [], []
    for method, path in routes:
        if method not in MUTATING:
            continue
        (guarded if path.startswith(se_prefix) else bypass).append((method, path))
    wrapped = type(app).__name__ == "SEMiddleware" or getattr(app, "app", None) is not None
    return {"ok": not bypass, "se_wrapped": wrapped, "guarded": sorted(set(guarded)),
            "bypass": sorted(set(bypass)), "n_routes": len(routes)}


def assert_single_ingress(app, se_prefix: str = "/nlip") -> dict:
    rep = ingress_report(app, se_prefix)
    if rep["bypass"]:
        raise AssertionError(
            f"Ingress probe FAILED: {len(rep['bypass'])} state-mutating route(s) bypass the SE "
            f"(not under '{se_prefix}'): {rep['bypass']}. The complete-mediation assumption does not hold until "
            f"every such route is removed or routed through the SE.")
    return rep


if __name__ == "__main__":   # tiny self-check with a fake app (no web framework needed)
    class _R:
        def __init__(self, path, methods): self.path, self.methods = path, methods
    class _App:
        def __init__(self, routes): self.routes = routes
    good = _App([_R("/nlip", {"POST"}), _R("/health", {"GET"})])
    bad = _App([_R("/nlip", {"POST"}), _R("/admin/state", {"POST"})])
    print("guarded app:", ingress_report(good))
    print("bypass app :", ingress_report(bad))
    assert ingress_report(good)["ok"] and not ingress_report(bad)["ok"]
    print("probe self-check OK")
