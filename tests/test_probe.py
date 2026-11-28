"""The ingress probe backs the complete-mediation assumption: it must flag any state-mutating route that bypasses the
SE, and pass a deployment where the only mutating ingress is the guarded NLIP endpoint. No web framework needed."""
import pytest

from hooks.probe import assert_single_ingress, ingress_report


class _Route:
    def __init__(self, path, methods):
        self.path, self.methods = path, methods


class _App:
    def __init__(self, routes):
        self.routes = routes


def test_single_guarded_ingress_passes():
    app = _App([_Route("/nlip", {"POST"}), _Route("/health", {"GET"})])
    rep = assert_single_ingress(app, se_prefix="/nlip")
    assert rep["ok"] and rep["bypass"] == []


def test_bypass_route_is_flagged():
    app = _App([_Route("/nlip", {"POST"}), _Route("/admin/state", {"POST"})])
    rep = ingress_report(app, se_prefix="/nlip")
    assert not rep["ok"] and ("POST", "/admin/state") in rep["bypass"]
    with pytest.raises(AssertionError):
        assert_single_ingress(app, se_prefix="/nlip")


def test_get_routes_are_not_bypasses():
    app = _App([_Route("/nlip", {"POST"}), _Route("/docs", {"GET"}), _Route("/metrics", {"GET"})])
    assert ingress_report(app, se_prefix="/nlip")["ok"]
