import asyncio, time, logging, dns.asyncquery, dns.message
from ..models import ResolverSpec, DNSStatus, DNSResult

logger = logging.getLogger("dpi_tracker.dns_checker.udp")

class UDPTransport:
    def __init__(self, spec: ResolverSpec):
        self.spec = spec

    async def query(self, domain: str, qtype: str = "A") -> DNSResult:
        start_time = time.monotonic()
        try:
            query_msg = dns.message.make_query(domain, qtype)
            response_msg = await dns.asyncquery.udp(
                query_msg, self.spec.address, port=self.spec.port, timeout=self.spec.timeout
            )
            latency = (time.monotonic() - start_time) * 1000

            status = DNSStatus.OK
            if response_msg.rcode() == dns.rcode.NXDOMAIN:
                status = DNSStatus.NXDOMAIN
            elif response_msg.rcode() == dns.rcode.SERVFAIL:
                status = DNSStatus.SERVFAIL
            elif response_msg.rcode() == dns.rcode.REFUSED:
                status = DNSStatus.REFUSED

            ips = [item.address for record in response_msg.answer for item in record if hasattr(item, 'address')]

            # Отладка: если статус OK, но IP нет, это подозрительно
            if status == DNSStatus.OK and not ips:
                logger.debug(f"UDP {domain} returned OK (rcode={response_msg.rcode()}) but no IPs. Possible empty answer blocking.")

            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=status, ips=ips, latency_ms=latency, raw_response=response_msg.to_wire()
            )
        except asyncio.TimeoutError:
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.TIMEOUT, error_msg="UDP timeout"
            )
        except Exception as e:
            logger.error(f"UDP Error for {domain}: {e}")
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.ERROR, error_msg=str(e)
            )
