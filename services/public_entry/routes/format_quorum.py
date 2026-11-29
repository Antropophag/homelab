"""File-provider translation of the reviewed Format Quorum native root route."""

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
    if not admitted:
        raise ValueError("unsupported Format Quorum owner render")
    return {"http": {
        "routers": {"format_quorum-web": {
            "entryPoints": ["websecure"],
            "rule": f"Host(`{HOST}`) && PathPrefix(`/`)",
            "priority": 100,
            "tls": {},
            "service": "format_quorum-native",
        }},
        "services": {"format_quorum-native": {"loadBalancer": {
            "passHostHeader": True,
            "servers": [{"url": "http://format-quorum.format-quorum.svc.cluster.local:80"}],
        }}},
    }}
