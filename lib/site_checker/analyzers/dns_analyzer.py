# dpi-tracker/lib/site_checker/analyzers/dns_analyzer.py
"""
Анализатор DNS-уровня с эшелонированной защитой.
Если все эталонные DoH/DoT заблокированы — переходит на косвенную диагностику.
"""
import asyncio
import ipaddress
import json
import ssl
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse, quote

import dns.resolver
import dns.exception
import dns.query
import dns.message
import aiohttp

from ..models import BlockType, DiagnosticResult
from ..config import SiteCheckerConfig

KNOWN_STUB_IPS = {
    "188.186.146.208", "194.67.105.32", "193.232.193.162",
}


def is_bogon_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_unspecified
    except ValueError:
        return False


def parse_resolver_uri(uri: str) -> Dict[str, Any]:
    """Парсит URI резолвера в структуру для запроса."""
    if uri.startswith("https://"):
        return {"type": "doh", "url": uri}
    elif uri.startswith("dot://"):
        # dot://1.1.1.1?sni=cloudflare-dns.com
        parsed = urlparse("https://" + uri[6:])
        return {
            "type": "dot",
            "host": parsed.hostname,
            "port": 853,
            "sni": parsed.params.get("sni", parsed.hostname),
        }
    raise ValueError(f"Unsupported resolver URI: {uri}")


class DnsAnalyzer:
    def __init__(self, config: SiteCheckerConfig, dns_checker_instance=None):
        self.config = config
        self.dns_checker = dns_checker_instance

    async def analyze(self, domain: str) -> DiagnosticResult:
        # КРИТИЧЕСКОЕ ИСПРАВЛЕНИЕ: Конвертируем кириллические и другие IDN-домены
        # в формат Punycode (ASCII). DNS-протокол не понимает сырой Unicode.
        try:
            ascii_domain = domain.encode('idna').decode('ascii')
        except Exception:
            ascii_domain = domain

        # Передаём в запросы безопасный ASCII-домен
        sys_result = await self._get_system_dns(ascii_domain)
        ref_result, ref_stats = await self._get_reference_dns(ascii_domain)

        # В отчёт возвращаем оригинальный домен для читаемости логов
        return self._compare(domain, sys_result, ref_result, ref_stats)

    async def _get_system_dns(self, domain: str) -> Dict[str, Any]:
        result = {"status": "ok", "ips": list(), "error_msg": None, "source": "unknown"}

        # Попытка 1: dnspython в отдельном потоке (не блокирует UI / event loop)
        try:
            result["ips"] = await asyncio.to_thread(self._resolve_system_sync, domain)
            result["source"] = "dnspython"
            return result
        except Exception:
            pass

        # Попытка 2: системный getaddrinfo
        try:
            loop = asyncio.get_running_loop()
            addrinfo = await loop.getaddrinfo(
                domain,
                80,
                family=ipaddress.AF_INET if hasattr(ipaddress, "AF_INET") else 2,
            )
            result["ips"] = list(set([info[4][0] for info in addrinfo]))
            result["source"] = "os_getaddrinfo"
            return result
        except Exception as e:
            result["status"] = "error"
            result["error_msg"] = f"All system resolvers failed: {e}"
            result["source"] = "failed"
            return result

    async def _get_reference_dns(self, domain: str) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Пробует эталонные резолверы по очереди.
        Возвращает (лучший_результат, статистика_по_всем).
        """
        if not self.config.reference_dns.enabled:
            return {"status": "error", "ips": [], "error_msg": "Reference DNS disabled", "resolver_name": "disabled"}, {}

        ref_stats = {"total": 0, "ok": 0, "failed": 0, "failed_resolvers": []}
        best_result = None

        for uri in self.config.reference_dns.resolvers:
            ref_stats["total"] += 1
            try:
                spec = parse_resolver_uri(uri)
                if spec["type"] == "doh":
                    result = await self._query_doh(domain, spec["url"], uri)
                else:
                    result = await self._query_dot(domain, spec["host"], spec["port"], spec.get("sni"), uri)
            except Exception as e:
                result = {"status": "error", "ips": [], "error_msg": str(e), "resolver_name": uri}

            ref_stats["failed_resolvers"].append({"uri": uri, "status": result["status"]})

            # Считаем валидным ответом: OK с IP или NXDOMAIN
            if result["status"] in ("ok", "nxdomain"):
                ref_stats["ok"] += 1
                if best_result is None:
                    best_result = result
                # Если получили IP — дальше не проверяем, этого достаточно
                if result["ips"]:
                    break
            else:
                ref_stats["failed"] += 1

        if best_result is None:
            # Все эталоны недоступны
            best_result = {
                "status": "error",
                "ips": [],
                "error_msg": "All reference resolvers blocked or unavailable",
                "resolver_name": "all_failed",
            }

        return best_result, ref_stats

    async def _query_doh(self, domain: str, url: str, name: str) -> Dict[str, Any]:
        result = {"status": "ok", "ips": [], "error_msg": None, "resolver_name": name}

        # domain уже в ASCII (Punycode), но дополнительно кодируем его для безопасности в URL
        safe_domain = quote(domain)
        full_url = f"{url}?name={safe_domain}&type=A"

        headers = {"accept": "application/dns-json"}

        try:
            timeout = aiohttp.ClientTimeout(total=self.config.reference_dns.per_resolver_timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(full_url, headers=headers) as response:
                    if response.status == 200:
                        text = await response.text()
                        try:
                            data = json.loads(text)
                            if data.get("Status") == 0:
                                result["ips"] = [ans["data"] for ans in data.get("Answer", []) if ans["type"] == 1]
                            elif data.get("Status") == 3:
                                result["status"] = "nxdomain"
                            else:
                                result["status"] = "servfail"
                        except json.JSONDecodeError:
                            result["status"] = "error"
                            result["error_msg"] = f"Invalid JSON from {name}"
                    elif response.status == 451:
                        result["status"] = "error"
                        result["error_msg"] = f"DoH blocked (451) at {name}"
                    else:
                        result["status"] = "error"
                        result["error_msg"] = f"HTTP {response.status} from {name}"
        except (asyncio.TimeoutError, aiohttp.ClientError) as e:
            result["status"] = "timeout"
            result["error_msg"] = f"{name} unreachable: {type(e).__name__}"

        return result

    async def _query_dot(
        self, domain: str, host: str, port: int, sni: str, name: str
    ) -> Dict[str, Any]:
        result = {"status": "ok", "ips": list(), "error_msg": None, "resolver_name": name}
        try:
            query = dns.message.make_query(domain, "A")
            response = await asyncio.to_thread(
                dns.query.tls,
                query,
                host,
                port=port,
                timeout=self.config.reference_dns.per_resolver_timeout,
                server_hostname=sni,
            )
            if response.rcode() == dns.rcode.NXDOMAIN:
                result["status"] = "nxdomain"
            elif response.rcode() == dns.rcode.NOERROR:
                result["ips"] = (
                    [
                        str(rdata)
                        for rdata in response.answer[0].items
                        if hasattr(rdata, "address")
                    ]
                    if response.answer
                    else list()
                )
            else:
                result["status"] = "servfail"
        except Exception as e:
            result["status"] = "timeout"
            result["error_msg"] = f"{name} DoT failed: {type(e).__name__}"

        return result


    def _compare(
        self, domain: str, sys: Dict[str, Any], ref: Dict[str, Any], ref_stats: Dict[str, Any]
    ) -> DiagnosticResult:

        details = {"raw_data": {"system": sys, "reference": ref}}

        # Если оба резолвера вернули NXDOMAIN — домен реально не существует
        if sys["status"] == "nxdomain" and ref["status"] == "nxdomain":
            details["reason"] = "Both system and reference DNS returned NXDOMAIN — domain does not exist"
            return DiagnosticResult(BlockType.DOMAIN_NONEXISTENT, 0.95, details)

        # === Сценарий 1: Все эталоны заблокированы ===
        all_blocked = (
            ref["status"] == "error"
            and ref.get("resolver_name") == "all_failed"
        )
        if all_blocked:
            details["reason"] = "All reference DoH/DoT resolvers blocked — cannot compare"
            details["failed_resolvers"] = ref_stats.get("failed_resolvers", [])

            # Косвенная диагностика по bogon/stub IP
            if self.config.reference_dns.fallback_to_indirect:
                indirect = self._indirect_heuristics(sys)
                if indirect:
                    # Понижаем уверенность, т.к. нет эталона
                    indirect.confidence = max(0.5, indirect.confidence - 0.3)
                    indirect.details.update(details)
                    return indirect

            return DiagnosticResult(
                block_type=BlockType.DNS_DOH_DOT_BLOCKED,
                confidence=0.7,
                details=details,
            )

        # === Сценарий 2: Эталон не смог разрешить домен ===
        if ref["status"] in ("nxdomain", "servfail") or not ref["ips"]:
            if sys["status"] == "nxdomain" and ref["status"] == "nxdomain":
                details["reason"] = "Both system and reference DNS returned NXDOMAIN — domain does not exist"
                return DiagnosticResult(BlockType.DOMAIN_NONEXISTENT, 0.95, details)

            details["reason"] = "Reference failed"
            details["ref_status"] = ref["status"]
            return DiagnosticResult(BlockType.UNKNOWN, 0.3, details)

        # === Сценарий 3: Системный DNS вернул ошибку, эталон ОК ===
        if sys["status"] in ("nxdomain", "servfail", "timeout", "error"):
            btype = (
                BlockType.DNS_BLOCK_NXDOMAIN if sys["status"] == "nxdomain"
                else BlockType.DNS_BLOCK_DROP if sys["status"] == "timeout"
                else BlockType.DNS_BLOCK_REFUSED
            )
            details["system_status"] = sys["status"]
            details["reference_ips"] = ref["ips"]
            return DiagnosticResult(block_type=btype, confidence=0.95, details=details)

        # === Сценарий 4: Оба вернули IP ===
        if sys["status"] == "ok" and sys["ips"] and ref["ips"]:
            sys_ips = set(sys["ips"])
            ref_ips = set(ref["ips"])

            if sys_ips.intersection(ref_ips):
                details["matched_ips"] = list(sys_ips.intersection(ref_ips))
                return DiagnosticResult(block_type=BlockType.NO_BLOCK, confidence=0.95, details=details)

            spoofed = [
                ip for ip in sys["ips"]
                if is_bogon_ip(ip) or ip in KNOWN_STUB_IPS or ip in self.config.signatures.extra_stub_ips
            ]
            if spoofed:
                details["spoofed_ips"] = spoofed
                details["real_ips"] = ref["ips"]
                return DiagnosticResult(block_type=BlockType.DNS_BLOCK_SPOOFING_TO_STUB, confidence=0.98, details=details)

            details["system_ips"] = sys["ips"]
            details["reference_ips"] = ref["ips"]
            details["reason"] = "IP mismatch, but not bogon (likely Geo-CDN)"
            return DiagnosticResult(block_type=BlockType.NO_BLOCK, confidence=0.7, details=details)

        return DiagnosticResult(block_type=BlockType.UNKNOWN, confidence=0.2, details=details)

    def _indirect_heuristics(self, sys: Dict[str, Any]) -> Optional[DiagnosticResult]:
        """
        Косвенная диагностика, когда эталон недоступен.
        Работает только с пониженной уверенностью.
        """
        if sys["status"] == "ok" and sys["ips"]:
            spoofed = [ip for ip in sys["ips"] if is_bogon_ip(ip) or ip in KNOWN_STUB_IPS]
            if spoofed:
                return DiagnosticResult(
                    block_type=BlockType.DNS_BLOCK_SPOOFING_TO_STUB,
                    confidence=0.8,
                    details={
                        "spoofed_ips": spoofed,
                        "reason": "Indirect: stub/bogon IP detected (no reference available)",
                    },
                )
        return None
