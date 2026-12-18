# dpi_tracker/lib/dns_checker/resolvers.py
from urllib.parse import urlparse, parse_qs
from .models import ResolverSpec, ResolverKind

DEFAULT_PORTS = {
    ResolverKind.UDP: 53,
    ResolverKind.TCP: 53,
    ResolverKind.DOT: 853,
}

def parse_resolver_uri(uri: str) -> ResolverSpec:
    parsed = urlparse(uri)
    kind_str = parsed.scheme.lower()

    if kind_str == "https" or kind_str == "doh":
        url = uri if kind_str == "https" else f"https://{parsed.netloc}{parsed.path}"
        url_parsed = urlparse(url)
        return ResolverSpec(
            name=url_parsed.netloc or "doh-resolver",
            kind=ResolverKind.DOH,
            address=url,
            port=443,
        )

    if kind_str in ("udp", "tcp", "dot"):
        kind = ResolverKind(kind_str)
        host = parsed.hostname
        if not host:
            raise ValueError(f"Invalid host in {kind.value} URI: {uri}")

        port = parsed.port or DEFAULT_PORTS[kind]
        query_params = parse_qs(parsed.query)
        sni = query_params.get("sni", [None])[0]

        if kind == ResolverKind.DOT and not sni:
            raise ValueError(f"DOT resolver requires '?sni=...' parameter, got: {uri}")

        return ResolverSpec(
            name=f"{kind.value}-{host}",
            kind=kind,
            address=host,
            port=port,
            sni=sni,
        )

    raise ValueError(f"Unsupported resolver scheme: {kind_str}")

def parse_resolvers(uris: list[str]) -> list[ResolverSpec]:
    return [parse_resolver_uri(uri) for uri in uris]
