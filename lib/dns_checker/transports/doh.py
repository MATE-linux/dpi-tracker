import asyncio, time, logging, dns.message
import httpx
from ..models import ResolverSpec, DNSStatus, DNSResult

logger = logging.getLogger("dpi_tracker.dns_checker.doh")


class DoHTransport:
    def __init__(self, spec: ResolverSpec):
        self.spec = spec
        # http2=True включает ALPN h2 — без него Quad9 отдаёт 505.
        # trust_env=False — игнорим HTTPS_PROXY/ALL_PROXY, они ломают версию HTTP.
        self._client = httpx.AsyncClient(
            http2=True,
            timeout=httpx.Timeout(self.spec.timeout),
            trust_env=False,
            headers={"Accept": "application/dns-message"},
        )

    async def query(self, domain: str, qtype: str = "A") -> DNSResult:
        start_time = time.monotonic()
        try:
            query_msg = dns.message.make_query(domain, qtype)
            query_bytes = query_msg.to_wire()

            headers = {
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            }

            resp = await self._client.post(
                self.spec.address, content=query_bytes, headers=headers
            )
            latency = (time.monotonic() - start_time) * 1000

            if resp.status_code != 200:
                return DNSResult(
                    domain=domain,
                    resolver_name=self.spec.name,
                    resolver_uri=self.spec.uri,
                    status=DNSStatus.ERROR,
                    error_msg=f"HTTP {resp.status_code}",
                )

            # 200 с HTML/JSON — подмена или captive portal, не DoH wire.
            # Без этой проверки from_wire() упадёт с BadLabelType.
            ct = resp.headers.get("content-type", "")
            if "application/dns-message" not in ct:
                return DNSResult(
                    domain=domain,
                    resolver_name=self.spec.name,
                    resolver_uri=self.spec.uri,
                    status=DNSStatus.ERROR,
                    error_msg=f"not DoH wire: content-type={ct!r}",
                )

            response_bytes = resp.content
            response_msg = dns.message.from_wire(response_bytes)

            status = DNSStatus.OK
            if response_msg.rcode() == dns.rcode.NXDOMAIN:
                status = DNSStatus.NXDOMAIN

            ips = [
                item.address
                for record in response_msg.answer
                for item in record
                if hasattr(item, "address")
            ]

            return DNSResult(
                domain=domain,
                resolver_name=self.spec.name,
                resolver_uri=self.spec.uri,
                status=status,
                ips=ips,
                latency_ms=latency,
                raw_response=response_bytes,
            )

        except httpx.TimeoutException:
            logger.warning(
                f"DoH Timeout for {domain} on {self.spec.address} "
                f"(Possible TSPU drop after Client Hello)"
            )
            return DNSResult(
                domain=domain,
                resolver_name=self.spec.name,
                resolver_uri=self.spec.uri,
                status=DNSStatus.TIMEOUT,
                error_msg="DoH timeout (possible drop)",
            )
        except Exception as e:
            logger.error(
                f"DoH Unexpected Error for {domain} on {self.spec.address}: "
                f"{type(e).__name__}: {e}"
            )
            return DNSResult(
                domain=domain,
                resolver_name=self.spec.name,
                resolver_uri=self.spec.uri,
                status=DNSStatus.ERROR,
                error_msg=f"{type(e).__name__}: {e}",
            )

    async def close(self):
        await self._client.aclose()
