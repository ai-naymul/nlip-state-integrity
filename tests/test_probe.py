"""The ingress probe backs the complete-mediation assumption: it certifies a deployment only when an SE actually
mediates the single mutating ingress, and flags every bypass. It must NOT certify an unwrapped app, and it must treat
a non-mediated method on the guarded prefix (the middleware mediates POST only) as a bypass. No web framework needed."""
import pytest

from hooks.asgi import SEMiddleware
from hooks.probe import assert_single_ingress, ingress_report


class _Route:
    def __init__(self, path, methods):
        self.path, self.methods = path, methods


class _App:
    def __init__(self, routes):
        self.routes = routes


def _guarded(routes):
    return SEMiddleware(_App(routes), se=None)      # se is unused for route introspection


def test_single_guarded_ingress_passes():
    app = _guarded([_Route("/nlip", {"POST"}), _Route("/health", {"GET"})])
    rep = assert_single_ingress(app)
    assert rep["ok"] and rep["bypass"] == [] and rep["se_wrapped"]


def test_bypass_route_is_flagged():
    app = _guarded([_Route("/nlip", {"POST"}), _Route("/admin/state", {"POST"})])
    rep = ingress_report(app)
    assert not rep["ok"] and ("POST", "/admin/state") in rep["bypass"]
    with pytest.raises(AssertionError):
        assert_single_ingress(app)


def test_get_routes_are_not_bypasses():
    app = _guarded([_Route("/nlip", {"POST"}), _Route("/docs", {"GET"}), _Route("/metrics", {"GET"})])
    assert ingress_report(app)["ok"]


def test_unwrapped_app_is_not_certified():
    """Astra C8: a /nlip route on an app with no SE in the chain is NOT guarded — nothing mediates it."""
    app = _App([_Route("/nlip", {"POST"})])
    rep = ingress_report(app)
    assert not rep["ok"] and not rep["se_wrapped"] and ("POST", "/nlip") in rep["bypass"]


def test_non_post_on_guarded_prefix_is_a_bypass():
    """Astra C8: the middleware mediates POST only, so a PUT to the guarded prefix bypasses it."""
    app = _guarded([_Route("/nlip", {"POST"}), _Route("/nlip", {"PUT"})])
    rep = ingress_report(app)
    assert not rep["ok"] and ("PUT", "/nlip") in rep["bypass"] and ("POST", "/nlip") in rep["guarded"]
