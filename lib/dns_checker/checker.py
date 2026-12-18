import asyncio
import logging
from typing import List
from .models import DNSResult, ResolverSpec
from .resolvers import parse_resolvers
from .transports.udp import UDPTransport
from .transports.doh import DoHTransport
from .transports.dot import DoTTransport

logger = logging.getLogger("dpi_tracker.dns_checker")

class DNSChecker:
    def __init__(self, domains: List[str], resolver_uris: List[str], concurrency: int = 50, qtype: str = "A"):
        self.domains = domains
        self.resolver_specs = parse_resolvers(resolver_uris)
        self.concurrency = concurrency
        self.qtype = qtype
        self.transports = {}
        self._init_transports()

    def _init_transports(self):
        for spec in self.resolver_specs:
            if spec.kind.value == "udp":
                self.transports[spec.name] = UDPTransport(spec)
            elif spec.kind.value == "doh":
                self.transports[spec.name] = DoHTransport(spec)
            elif spec.kind.value == "dot":
                self.transports[spec.name] = DoTTransport(spec)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def check(self) -> List[DNSResult]:
        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = [
            self._safe_query(semaphore, domain, spec.name)
            for domain in self.domains for spec in self.resolver_specs
        ]

        raw_results = await asyncio.gather(*tasks, return_exceptions=True)

        valid_results: List[DNSResult] = []
        for res in raw_results:
            if isinstance(res, Exception):
                logger.error(f"Task failed: {res}")
                continue
            valid_results.append(res)

        return valid_results

    async def _safe_query(self, semaphore: asyncio.Semaphore, domain: str, resolver_name: str) -> DNSResult:
        async with semaphore:
            transport = self.transports[resolver_name]
            return await transport.query(domain, self.qtype)

    async def close(self):
        for transport in self.transports.values():
            if hasattr(transport, 'close'):
                await transport.close()
