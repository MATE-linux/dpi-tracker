import asyncio
import time
from typing import Dict, Sequence

from .analyzers.dns_analyzer import DnsAnalyzer
from .analyzers.tcp_analyzer import TCPAnalyzer
from .analyzers.tls_analyzer import TLSAnalyzer
from .config import SiteCheckerConfig
from .models import BatchTestResult, BlockType, QuickStatus, QuickTestResult


class BatchChecker:
    def __init__(self, config: SiteCheckerConfig | None = None, dns_checker_instance=None):
        self.config = config or SiteCheckerConfig.quick()
        self.dns_analyzer = DnsAnalyzer(self.config, dns_checker_instance)
        self.tcp_analyzer = TCPAnalyzer(self.config)
        self.tls_analyzer = TLSAnalyzer(self.config)
        self._semaphore = asyncio.Semaphore(self.config.concurrency.max_domains)

    async def check_domains(self, domains: Sequence[str]) -> BatchTestResult:
        """Асинхронная проверка списка доменов с ограничением параллелизма."""
        start_time = time.perf_counter()
        tasks = [self._check_single_domain_safe(domain) for domain in domains]

        results_raw = await asyncio.gather(*tasks)

        results_dict: Dict[str, QuickTestResult] = {
            domain: result for domain, result in zip(domains, results_raw)
        }

        total_elapsed = (time.perf_counter() - start_time) * 1000
        return BatchTestResult(results=results_dict, total_elapsed_ms=total_elapsed)

    async def _check_single_domain_safe(self, domain: str) -> QuickTestResult:
        async with self._semaphore:
            try:
                return await asyncio.wait_for(
                    self._check_single_domain(domain),
                    timeout=self.config.timeouts.domain_quick,
                )
            except asyncio.TimeoutError:
                return QuickTestResult(
                    domain=domain,
                    status=QuickStatus.TIMEOUT,
                    error_message="Quick check timeout",
                )
            except Exception as e:
                return QuickTestResult(
                    domain=domain,
                    status=QuickStatus.ERROR,
                    error_message=str(e),
                )

    async def _check_single_domain(self, domain: str) -> QuickTestResult:
        start_time = time.perf_counter()

        # 1. DNS
        dns_res = await self.dns_analyzer.analyze(domain)

        # Несуществующий домен не является заблокированным
        if dns_res.block_type == BlockType.DOMAIN_NONEXISTENT:
            return QuickTestResult(
                domain=domain,
                status=QuickStatus.ERROR,
                block_type=BlockType.DOMAIN_NONEXISTENT,
                confidence=dns_res.confidence,
                error_message="Домен не существует (NXDOMAIN)",
                elapsed_ms=(time.perf_counter() - start_time) * 1000,
            )

        if (
            dns_res.block_type not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
            and dns_res.confidence >= self.config.min_confidence
        ):
            return QuickTestResult(
                domain=domain,
                status=QuickStatus.BLOCKED,
                block_type=dns_res.block_type,
                confidence=dns_res.confidence,
                elapsed_ms=(time.perf_counter() - start_time) * 1000,
            )

        ref_ips = dns_res.details.get("raw_data", {}).get("reference", {}).get("ips", list())

        # 2–3. Проверяем до 3 IP параллельно (быстро, но позволяет выявить PARTIALLY_BLOCKED)
        if (self.config.tcp.enabled or self.config.tls.enabled) and ref_ips:
            ips_to_check = ref_ips[:3]
            cross_sni_res = None
            if self.config.tls.enabled and self.config.tls.cross_sni_enabled:
                cross_sni_res = await self.tls_analyzer.cross_sni_test(domain)

            async def _probe_ip(ip: str):
                if self.config.tcp.enabled:
                    tcp_res = await self.tcp_analyzer.analyze(
                        ip, self.config.tcp.primary_port, domain
                    )
                    if (
                        tcp_res.block_type not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
                        and tcp_res.confidence >= self.config.min_confidence
                    ):
                        return False, tcp_res

                if self.config.tls.enabled:
                    tls_res = await self.tls_analyzer.analyze_for_ip(
                        domain, ip, cross_sni_res
                    )
                    if (
                        tls_res.block_type not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
                        and tls_res.confidence >= self.config.min_confidence
                    ):
                        if (
                            tls_res.block_type == BlockType.TLS_HANDSHAKE_TIMEOUT
                            and cross_sni_res is not None
                            and not cross_sni_res.get("blocked")
                        ):
                            tls_res.block_type = BlockType.TLS_IP_SPECIFIC_BLOCK
                        return False, tls_res

                return True, None

            ip_outcomes = await asyncio.gather(*(_probe_ip(ip) for ip in ips_to_check))
            working_count = sum(1 for ok, _ in ip_outcomes if ok)
            failed_results = [res for ok, res in ip_outcomes if not ok and res is not None]

            if working_count == 0 and failed_results:
                primary = max(failed_results, key=lambda r: r.confidence)
                return QuickTestResult(
                    domain=domain,
                    status=QuickStatus.BLOCKED,
                    block_type=primary.block_type,
                    confidence=primary.confidence,
                    elapsed_ms=(time.perf_counter() - start_time) * 1000,
                )

            if working_count > 0 and failed_results:
                primary = max(failed_results, key=lambda r: r.confidence)
                return QuickTestResult(
                    domain=domain,
                    status=QuickStatus.PARTIALLY_BLOCKED,
                    block_type=primary.block_type,
                    confidence=primary.confidence,
                    elapsed_ms=(time.perf_counter() - start_time) * 1000,
                )

        # Fallback: ни один уровень не выявил явной блокировки
        if dns_res.block_type == BlockType.NO_BLOCK:
            status = QuickStatus.ACCESSIBLE
            block_type = BlockType.NO_BLOCK
            confidence = 0.9
            error_message = None
        elif dns_res.block_type == BlockType.UNKNOWN:
            status = QuickStatus.UNKNOWN
            block_type = BlockType.UNKNOWN
            confidence = dns_res.confidence
            error_message = "Статус не определён (недостаточно данных)"
        else:
            status = QuickStatus.ERROR
            block_type = dns_res.block_type
            confidence = dns_res.confidence
            error_message = "Домен не существует или статус не определён"

        return QuickTestResult(
            domain=domain,
            status=status,
            block_type=block_type,
            confidence=confidence,
            error_message=error_message,
            elapsed_ms=(time.perf_counter() - start_time) * 1000,
        )
