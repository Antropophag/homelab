"""Offline owner-render and fail-closed adapter checks."""

import copy

import pytest
import yaml

from ci.quality.closed_root_owners import CATALOG, owner_render
from services.public_entry.routes.format_quorum import compile_route


def test_owner_render_and_drift():
    objects = owner_render(owner="format-quorum")
    catalog = yaml.safe_load(CATALOG.read_text())
    result = compile_route(objects, catalog)
    router = result["http"]["routers"]["format_quorum-web"]
    assert router["entryPoints"] == ["websecure"]
    assert router["tls"] == {}
    # Native Prefix / has no method restriction: POST /api/format is retained.
    assert router["rule"] == "Host(`fq.alchemmist.xyz`) && PathPrefix(`/`)"
    assert result["http"]["services"]["format_quorum-native"]["loadBalancer"][
        "servers"
    ] == [{"url": "http://format-quorum.format-quorum.svc.cluster.local:80"}]
    drift = copy.deepcopy(objects)
    next(o for o in drift if o["kind"] == "Ingress")["spec"]["rules"][0]["http"][
        "paths"
    ][0]["path"] = "/api/format"
    with pytest.raises(ValueError):
        compile_route(drift, catalog)
    with pytest.raises(ValueError):
        compile_route(objects, {"hosts": {}})


def test_formatter_resource_inventory_and_deployment_pin_are_independent():
    objects = owner_render(owner="format-quorum")
    catalog = yaml.safe_load(CATALOG.read_text())
    missing = [o for o in objects if o["metadata"]["name"] != "format-quorum-tests"]
    with pytest.raises(ValueError, match="unreviewed formatter owner set"):
        compile_route(missing, catalog)
    deployment = next(o for o in objects if o["kind"] == "Deployment")
    deployment["metadata"].setdefault("annotations", {})["test.invalid/drift"] = "1"
    with pytest.raises(ValueError, match="unsupported Format Quorum owner render"):
        compile_route(objects, catalog)
