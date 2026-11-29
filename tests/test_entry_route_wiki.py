"""Owner-render admission and fail-closed drift for the wiki adapter."""

from copy import deepcopy

import pytest
import yaml

from ci.quality.closed_root_owners import CATALOG, owner_render
from services.public_entry.routes.wiki import compile_route


def test_owner_render_and_drift():
    objects = owner_render(owner="wiki-runtime")
    catalog = yaml.safe_load(CATALOG.read_text())
    result = compile_route(objects, catalog)["http"]
    assert result["routers"]["wiki-root"]["tls"] == {}
    assert result["services"]["wiki-native"]["loadBalancer"]["servers"] == [
        {"url": "http://wiki-runtime-wiki.wiki.svc.cluster.local:8080"}
    ]
    changed = deepcopy(objects)
    ingress = next(o for o in changed if o["kind"] == "Ingress")
    ingress["spec"]["rules"][0]["http"]["paths"][0]["path"] = "/subset"
    with pytest.raises(ValueError):
        compile_route(changed, catalog)
    with pytest.raises(ValueError):
        compile_route([], catalog)
