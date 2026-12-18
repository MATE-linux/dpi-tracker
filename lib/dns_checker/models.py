from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

class ResolverKind(str, Enum):
    UDP = "udp"
    TCP = "tcp"
    DOH = "doh"
    DOT = "dot"

class DNSStatus(str, Enum):
    OK = "ok"
    NXDOMAIN = "nxdomain"
    SERVFAIL = "servfail"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    CONNECTION_RESET = "connection_reset"
    TLS_ERROR = "tls_error"
    ERROR = "error"

@dataclass
class ResolverSpec:
    name: str
    kind: ResolverKind
    address: str
    port: int
    sni: Optional[str] = None
    timeout: float = 3.0

    @property
    def uri(self) -> str:
        if self.kind == ResolverKind.DOH:
            return f"doh://{self.address}"
        elif self.kind == ResolverKind.DOT and self.sni:
            return f"dot://{self.address}?sni={self.sni}"
        return f"{self.kind.value}://{self.address}:{self.port}"

@dataclass
class DNSResult:
    domain: str
    resolver_name: str
    resolver_uri: str
    status: DNSStatus
    ips: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    error_msg: Optional[str] = None
    raw_response: Optional[bytes] = None
