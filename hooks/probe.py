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


def _find_se(app):
    """Walk the ASGI wrapper chain; if an SEMiddleware guards it, return (path_prefix, methods it actually mediates).

    The middleware mediates POST under its prefix only (see hooks/asgi.py). A mutating route that is NOT a mediated
    (prefix, method) pair is a bypass, even a PUT to the guarded prefix. An app with no SEMiddleware in the chain is
    NOT certified, however its routes are named."""
    seen, cur = set(), app
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if type(cur).__name__ == "SEMiddleware":
            return getattr(cur, "path_prefix", "/nlip"), frozenset({"POST"})
        cur = getattr(cur, "app", None)
    return None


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


def ingress_report(app, se_prefix: str | None = None) -> dict:
    """Classify every mutating route as guarded (actually mediated by an SE in the chain) or a bypass. A route is
    guarded only if an SEMiddleware wraps the app AND the route is a (prefix, method) pair the middleware mediates;
    an unwrapped app certifies nothing, and a PUT/PATCH/DELETE to the guarded prefix is a bypass."""
    se = _find_se(app)
    prefix = se[0] if se else (se_prefix or "/nlip")
    mediated = se[1] if se else frozenset()
    routes = _collect_routes(app)
    guarded, bypass = [], []
    for method, path in routes:
        if method not in MUTATING:
            continue
        (guarded if (se and path.startswith(prefix) and method in mediated) else bypass).append((method, path))
    return {"ok": bool(se) and not bypass, "se_wrapped": bool(se), "se_prefix": prefix,
            "guarded": sorted(set(guarded)), "bypass": sorted(set(bypass)), "n_routes": len(routes)}


def assert_single_ingress(app, se_prefix: str = "/nlip") -> dict:
    rep = ingress_report(app, se_prefix)
    if rep["bypass"]:
        raise AssertionError(
            f"Ingress probe FAILED: {len(rep['bypass'])} state-mutating route(s) bypass the SE "
            f"(not under '{se_prefix}'): {rep['bypass']}. The complete-mediation assumption does not hold until "
            f"every such route is removed or routed through the SE.")
    return rep


if __name__ == "__main__":   # tiny self-check with a fake app (no web framework needed)
    from hooks.asgi import SEMiddleware
    class _R:
        def __init__(self, path, methods): self.path, self.methods = path, methods
    class _App:
        def __init__(self, routes): self.routes = routes
    good = SEMiddleware(_App([_R("/nlip", {"POST"}), _R("/health", {"GET"})]), se=None)
    bad = SEMiddleware(_App([_R("/nlip", {"POST"}), _R("/admin/state", {"POST"})]), se=None)
    unwrapped = _App([_R("/nlip", {"POST"})])
    print("guarded app:", ingress_report(good))
    print("bypass app :", ingress_report(bad))
    print("unwrapped  :", ingress_report(unwrapped))
    assert ingress_report(good)["ok"] and not ingress_report(bad)["ok"] and not ingress_report(unwrapped)["ok"]
    print("probe self-check OK")
