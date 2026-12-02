"""File-provider translation of the reviewed Format Quorum native root route."""

import hashlib
import json

from ci.quality.closed_root_owners import HOST, eligible


def compile_route(objects: list[dict], catalog: dict) -> dict:
    """Preserve the native all-method Prefix / route, including formatter POSTs.

    Admission comes from the owner validator, not hostname discovery. TLS material
    remains the caller's existing responsibility; this fragment grants none.
    """
    try:
        admitted = eligible(objects, catalog, owner="format-quorum")
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise ValueError("unsupported Format Quorum owner render") from exc
    expected = [
        ("Deployment", "format-quorum"),
        ("Ingress", "format-quorum"),
        ("Service", "format-quorum"),
        ("ServiceAccount", "format-quorum"),
        *(
            ("PersistentVolumeClaim", "format-quorum-" + suffix)
            for suffix in ("clang-versions", "config-history", "tests")
        ),
    ]
    if not admitted or sorted(
        (o["kind"], o["metadata"]["name"]) for o in objects
    ) != sorted(expected):
        raise ValueError("unreviewed formatter owner set")
    # Pin the complete Deployment returned by owner_render(owner="format-quorum").
    # Recompute only after reviewing the Git/Helm workload diff, using the
    # sorted compact JSON UTF-8 bytes below (no live/defaulted API fields).
    (deployment,) = [o for o in objects if o["kind"] == "Deployment"]
    if (
        hashlib.sha256(
            json.dumps(deployment, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        != "f285adf091035ae63bec5aa09f04c74f0ce9ad55e2e8d9d4d9525256aae76cf9"
    ):
        raise ValueError("unsupported Format Quorum owner render")
    rule = f"Host(`{HOST}`) && PathPrefix(`/`)"
    return {
        "http": {
            "routers": {
                "format_quorum-web": {
                    "entryPoints": ["websecure"],
                    "rule": rule,
                    "priority": len(rule.encode()),
                    "tls": {},
                    "service": "format_quorum-native",
                }
            },
            "services": {
                "format_quorum-native": {
                    "loadBalancer": {
                        "passHostHeader": True,
                        "servers": [
                            {
                                "url": "http://format-quorum.format-quorum.svc.cluster.local:80"
                            }
                        ],
                    }
                }
            },
        }
    }
