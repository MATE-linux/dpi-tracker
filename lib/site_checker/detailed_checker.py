# dpi-tracker/lib/site_checker/detailed_checker.py
import asyncio
import time
from typing import List
from .models import (
    DetailedTestResult, QuickStatus, DiagnosticResult, BlockType, PerIPResult,
)
from .config import SiteCheckerConfig
from .analyzers.dns_analyzer import DnsAnalyzer
from .analyzers.tcp_analyzer import TCPAnalyzer
from .analyzers.tls_analyzer import TLSAnalyzer
from .analyzers.quic_analyzer import QUICAnalyzer
from .analyzers.throttling_analyzer import ThrottlingAnalyzer


class DetailedChecker:
    def __init__(self, config: SiteCheckerConfig, dns_checker_instance=None):
        self.config = config
        self.dns_analyzer = DnsAnalyzer(config, dns_checker_instance)
        self.tcp_analyzer = TCPAnalyzer(config)
        self.tls_analyzer = TLSAnalyzer(config)
        self.quic_analyzer = QUICAnalyzer(config)
        self.throttling_analyzer = ThrottlingAnalyzer(config)

    def _deduplicate_verdicts(self, blocks: list) -> list:
        sni_filtered_domains = set()
        for block in blocks:
            if block.block_type == BlockType.TLS_SNI_FILTERING:
                tested_domain = block.details.get(
                    "tested_domain", block.details.get("domain", "")
                )
                sni_filtered_domains.add(tested_domain)

        deduplicated = []
        for block in blocks:
            if block.block_type == BlockType.TLS_HANDSHAKE_TIMEOUT:
                tested_domain = block.details.get("tested_domain", "")
                if tested_domain in sni_filtered_domains:
                    continue
            deduplicated.append(block)
        return deduplicated

    async def check_domain(self, domain: str) -> DetailedTestResult:
        start_time = time.perf_counter()
        result = DetailedTestResult(domain=domain, quick_status=QuickStatus.ERROR)
        block_types: List[DiagnosticResult] = []
        ref_ips: List[str] = []

        # === ШАГ 1: DNS ===
        if self.config.dns.enabled:
            dns_res = await self.dns_analyzer.analyze(domain)
            result.dns_results = {
                "status": dns_res.block_type.value,
                "details": dns_res.details,
            }
            ref_ips = (
                dns_res.details.get("raw_data", {})
                .get("reference", {})
                .get("ips", [])
            )

            if (
                dns_res.block_type not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
                and dns_res.confidence >= self.config.min_confidence
            ):
                block_types.append(dns_res)
                if self.config.fail_fast:
                    return self._finalize(result, block_types, start_time)

        # === ШАГ 2: Cross-SNI тест (ОДИН раз на домен) ===
        cross_sni_result = None
        if self.config.tls.enabled and self.config.tls.cross_sni_enabled and ref_ips:
            cross_sni_result = await self.tls_analyzer.cross_sni_test(domain)
            result.cross_sni_result = cross_sni_result

            # Если Cross-SNI заблокирован — это глобальная SNI-фильтрация,
            # нет смысла проверять каждый IP по TLS
            if cross_sni_result.get("blocked"):
                block_types.append(
                    DiagnosticResult(
                        BlockType.TLS_SNI_FILTERING,
                        0.95,
                        {"cross_sni_details": cross_sni_result, "domain": domain},
                    )
                )
                if self.config.fail_fast:
                    return self._finalize(result, block_types, start_time)

        # === ШАГ 3: Параллельная проверка ВСЕХ IP ===
        if ref_ips and (
            self.config.tcp.enabled
            or self.config.tls.enabled
            or self.config.quic.enabled
        ):
            tasks = [
                self._check_single_ip(ip, domain, cross_sni_result)
                for ip in ref_ips
            ]
            ip_results = await asyncio.gather(*tasks, return_exceptions=True)

            working_ips: List[str] = []
            blocked_ips: List[str] = []

            for ip, ip_result in zip(ref_ips, ip_results):
                if isinstance(ip_result, Exception):
                    # Полная ошибка проверки IP — считаем заблокированным
                    per_ip = PerIPResult(ip=ip, error=str(ip_result))
                    blocked_ips.append(ip)
                else:
                    per_ip = ip_result
                    if per_ip.is_working:
                        working_ips.append(ip)
                    else:
                        blocked_ips.append(ip)

                result.per_ip_results[ip] = per_ip

            # Заполняем старые поля из первого IP (обратная совместимость)
            if ref_ips:
                first_ip_result = result.per_ip_results.get(ref_ips[0])
                if first_ip_result:
                    if first_ip_result.tcp:
                        result.tcp_results = {
                            "status": first_ip_result.tcp.block_type.value,
                            "details": first_ip_result.tcp.details,
                        }
                    if first_ip_result.tls:
                        result.tls_results = {
                            "status": first_ip_result.tls.block_type.value,
                            "details": first_ip_result.tls.details,
                        }
                    if first_ip_result.quic:
                        result.quic_results = {
                            "status": first_ip_result.quic.block_type.value,
                            "details": first_ip_result.quic.details,
                        }

            # === ШАГ 4: Агрегация вердиктов по IP ===
            if working_ips and blocked_ips:
                # Частичная блокировка: часть IP работает, часть нет
                block_types.append(
                    DiagnosticResult(
                        BlockType.PARTIAL_IP_BLOCK,
                        0.95,
                        {
                            "working_ips": working_ips,
                            "blocked_ips": blocked_ips,
                            "total_ips": len(ref_ips),
                            "blocked_count": len(blocked_ips),
                            "working_count": len(working_ips),
                            "diagnosis": (
                                f"Partial IP blocking detected: "
                                f"{len(blocked_ips)}/{len(ref_ips)} IPs blocked"
                            ),
                        },
                    )
                )
            elif not working_ips and ref_ips:
                # IP_BLACKHOLE ставим только если на всех IP упал сам TCP (L3/L4),
                # а не когда TCP прошёл и сработала фильтрация на уровне TLS/HTTP.
                all_tcp_failed = all(
                    per_ip.error is not None
                    or (per_ip.tcp is not None and per_ip.tcp.block_type != BlockType.NO_BLOCK)
                    for per_ip in result.per_ip_results.values()
                )
                if all_tcp_failed:
                    block_types.append(
                        DiagnosticResult(
                            BlockType.IP_BLACKHOLE,
                            0.9,
                            {
                                "all_ips_blocked": True,
                                "total_ips": len(ref_ips),
                                "blocked_ips": blocked_ips,
                            },
                        )
                    )


            # Добавляем индивидуальные вердикты по IP (для детального отчёта)
            for ip, per_ip in result.per_ip_results.items():
                for proto_result in (per_ip.tcp, per_ip.tls, per_ip.quic):
                    if (
                        proto_result
                        and proto_result.block_type
                        not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
                        and proto_result.confidence >= self.config.min_confidence
                    ):
                        # Помечаем, к какому IP относится
                        proto_result.details["ip"] = ip
                        proto_result.details["tested_domain"] = domain
                        block_types.append(proto_result)

        # === ШАГ 5: Throttling ===
        _TERMINAL_BLOCK_TYPES = {
            BlockType.DNS_BLOCK_SPOOFING_TO_STUB,
            BlockType.DNS_BLOCK_SPOOFING,
            BlockType.IP_BLACKHOLE,
            BlockType.TCP_RST_INJECTION,
            BlockType.TCP_SILENT_DROP,
            BlockType.TCP_RST_SNI,
            BlockType.TLS_SNI_FILTERING,
            BlockType.TLS_IP_SPECIFIC_BLOCK,
            BlockType.TLS_HANDSHAKE_TIMEOUT,
            BlockType.HTTP_STUB_PAGE,
            BlockType.PARTIAL_IP_BLOCK,  # если уже есть частичная — throttling не нужен
        }

        if self.config.throttling.enabled and not any(
            b.block_type in _TERMINAL_BLOCK_TYPES for b in block_types
        ):
            targets = [domain] + self.config.throttling.throttle_targets.get(domain, [])
            for t in targets:
                thr_res = await self.throttling_analyzer.analyze(t, ref_ips=ref_ips)
                thr_res.details["tested_domain"] = t
                result.performance_metrics[f"handshake_ratio_{t}"] = thr_res.details.get(
                    "handshake_ratio", 0.0
                )
                if (
                    thr_res.block_type not in (BlockType.NO_BLOCK, BlockType.UNKNOWN)
                    and thr_res.confidence >= self.config.min_confidence
                ):
                    block_types.append(thr_res)

        block_types = self._refine_verdicts(result, block_types)
        block_types = self._deduplicate_verdicts(block_types)
        return self._finalize(result, block_types, start_time)

    async def _check_single_ip(
        self,
        ip: str,
        domain: str,
        cross_sni_result: dict | None,
    ) -> PerIPResult:
        """Проверяет один IP по всем протоколам (TCP + TLS + QUIC)."""
        per_ip = PerIPResult(ip=ip)

        # TCP
        if self.config.tcp.enabled:
            try:
                per_ip.tcp = await self.tcp_analyzer.analyze(
                    ip, self.config.tcp.primary_port, domain
                )
            except Exception as e:
                per_ip.tcp = DiagnosticResult(
                    BlockType.UNKNOWN, 0.0, {"error": str(e), "ip": ip}
                )

        # TLS (с уже готовым Cross-SNI результатом)
        if self.config.tls.enabled:
            try:
                per_ip.tls = await self.tls_analyzer.analyze_for_ip(
                    domain, ip, cross_sni_result
                )
            except Exception as e:
                per_ip.tls = DiagnosticResult(
                    BlockType.UNKNOWN, 0.0, {"error": str(e), "ip": ip}
                )

        # QUIC
        if self.config.quic.enabled:
            try:
                per_ip.quic = await self.quic_analyzer.analyze(domain, ip)
            except Exception as e:
                per_ip.quic = DiagnosticResult(
                    BlockType.UNKNOWN, 0.0, {"error": str(e), "ip": ip}
                )

        return per_ip

    def _refine_verdicts(self, result: DetailedTestResult, blocks: list) -> list:
        """
        Пост-обработка вердиктов.
        Теперь смотрим на cross_sni_result, а не на tls_results первого IP.
        """
        tls_timeout_blocks = [
            b for b in blocks if b.block_type == BlockType.TLS_HANDSHAKE_TIMEOUT
        ]
        if not tls_timeout_blocks:
            return blocks

        # Cross-SNI прошёл → IP-специфичная блокировка
        cross_sni_passed = (
            result.cross_sni_result is not None
            and not result.cross_sni_result.get("blocked")
        )

        if cross_sni_passed:
            for block in tls_timeout_blocks:
                block.block_type = BlockType.TLS_IP_SPECIFIC_BLOCK
                block.confidence = 0.9
                block.details["diagnosis"] = (
                    "Cross-SNI test passed, but connection to real IP times out. "
                    "IP-specific TLS filtering detected."
                )
        return blocks

    def _finalize(
        self,
        result: DetailedTestResult,
        blocks: list,
        start_time: float,
    ) -> DetailedTestResult:
        result.block_types = blocks
        result.elapsed_ms = (time.perf_counter() - start_time) * 1000

        # 1. Проверяем, работает ли фундаментальный стек (TCP/TLS) хотя бы на одном IP.
        # Если да, сайт не может считаться полностью заблокированным, так как
        # браузеры автоматически откатятся к TCP/TLS при сбое QUIC.
        has_working_tcp_tls = any(
            (per_ip.tcp and per_ip.tcp.block_type == BlockType.NO_BLOCK) or
            (per_ip.tls and per_ip.tls.block_type == BlockType.NO_BLOCK)
            for per_ip in result.per_ip_results.values()
        )

        # 2. Проверяем, являются ли ВСЕ обнаруженные блокировки проблемами только QUIC
        only_quic_blocks = all(
            b.block_type in (
                BlockType.QUIC_UDP_BLOCKED,
                BlockType.QUIC_SNI_BLOCKED,
                BlockType.QUIC_VERSION_BLOCKED
            )
            for b in blocks
        )

        if not blocks:
            if result.dns_results.get("status") == BlockType.NO_BLOCK.value:
                result.quick_status = QuickStatus.ACCESSIBLE
            elif result.dns_results.get("status") == BlockType.DOMAIN_NONEXISTENT.value:
                result.quick_status = QuickStatus.ERROR
            else:
                result.quick_status = QuickStatus.UNKNOWN

        elif any(b.block_type == BlockType.DOMAIN_NONEXISTENT for b in blocks):
            result.quick_status = QuickStatus.ERROR

        elif any(b.block_type == BlockType.DNS_DOH_DOT_BLOCKED for b in blocks):
            result.quick_status = QuickStatus.ERROR

        elif has_working_tcp_tls and only_quic_blocks:
            # Сайт работает по TCP/TLS, проблемы только с QUIC.
            # Это деградация качества (частичная блокировка), но не полный блок.
            result.quick_status = QuickStatus.PARTIALLY_BLOCKED

        elif any(
            b.block_type
            in (
                BlockType.PARTIAL_IP_BLOCK,
                BlockType.THROTTLING,
                BlockType.DATA_LIMIT,
            )
            for b in blocks
        ):
            result.quick_status = QuickStatus.PARTIALLY_BLOCKED

        else:
            result.quick_status = QuickStatus.BLOCKED

        return result
