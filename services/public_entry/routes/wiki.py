"""Offline adapter for the reviewed anonymous wiki owner (native auth unchanged)."""

from ci.quality.closed_root_owners import eligible


def compile_route(objects: list[dict], catalog: dict) -> dict:
    """Translate only the complete reviewed root; never accept discovered URLs."""
    try:
        accepted = eligible(objects, catalog, owner="wiki-runtime")
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError("invalid wiki owner observations") from exc
    if not accepted:
        raise ValueError("unsupported wiki owner semantics")
    return {
        "http": {
            "routers": {
                "wiki-root": {
                    "entryPoints": ["websecure"],
                    "tls": {},
                    "rule": 'Host(`wiki.socrat.alchemmist.xyz`) && PathPrefix(`/`)',
                    "priority": 100,
                    "service": "wiki-native",
                }
            },
            "services": {
                "wiki-native": {
                    "loadBalancer": {
                        "passHostHeader": True,
                        "servers": [{"url": "http://wiki-runtime-wiki.wiki.svc.cluster.local:8080"}],
                    }
                }
            },
        }
    }
