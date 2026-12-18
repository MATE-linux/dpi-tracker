# dpi-tracker/lib/site_checker/analyzers/tls_analyzer.py
import asyncio
import re
import ssl
from typing import Any, Dict, Optional

import aiohttp

from ..config import SiteCheckerConfig
from ..models import BlockType, DiagnosticResult


class _SingleIPResolver(aiohttp.abc.AbstractResolver):
    """Принудительно направляет aiohttp на конкретный IP с сохранением SNI и Host."""

    def __init__(self, target_ip: str):
        self.target_ip = target_ip

    async def resolve(self, host: str, port: int = 0, family: int = 0):
        return [
            {
                "hostname": host,
                "host": self.target_ip,
                "port": port,
                "family": 0,
                "proto": 0,
                "flags": 0,
            }
        ]

    async def close(self):
        pass


class TLSAnalyzer:
    def __init__(self, config: SiteCheckerConfig):
        self.config = config
        self.stub_markers = [
            r"доступ\s+ограничен",
            r"решени[е|ем]\s+роскомнадзора",
            r"reestr.rkn.gov.ru",
            r"uniform\s+resource\s+locator",
            r"blocked\s+by\s+decision\s+of\s+roskomnadzor",
        ]

    async def analyze(self, domain: str, target_ip: str) -> DiagnosticResult:
        """Старый API — для обратной совместимости."""
        cross_sni_result = None
        if self.config.tls.cross_sni_enabled:
            cross_sni_result = await self.cross_sni_test(domain)
        return await self.analyze_for_ip(domain, target_ip, cross_sni_result)

    async def cross_sni_test(self, blocked_domain: str) -> Dict[str, Any]:
        """Публичный метод Cross-SNI теста. Делается ОДИН раз на домен."""
        return await self._cross_sni_test(blocked_domain)

    async def analyze_for_ip(
        self,
        domain: str,
        target_ip: str,
        cross_sni_result: Optional[Dict[str, Any]] = None,
    ) -> DiagnosticResult:
        """Проверка TLS/HTTP для конкретного IP с настоящим SNI."""
        if cross_sni_result is not None and cross_sni_result.get("blocked"):
            return DiagnosticResult(
                BlockType.TLS_SNI_FILTERING,
                0.95,
                {"cross_sni_details": cross_sni_result, "ip": target_ip},
            )

        probe = await self._probe_tls_http_for_ip(domain, target_ip)

        if probe["error_type"] == "timeout":
            return DiagnosticResult(
                BlockType.TLS_HANDSHAKE_TIMEOUT,
                0.9,
                {
                    "reason": probe["error"],
                    "ip": target_ip,
                    "tested_domain": domain,
                },
            )

        if probe["error_type"] == "reset":
            return DiagnosticResult(
                BlockType.TCP_RST_SNI,
                0.9,
                {
                    "reason": probe["error"],
                    "ip": target_ip,
                    "tested_domain": domain,
                },
            )

        if probe["error_type"] == "ssl_error":
            return DiagnosticResult(
                BlockType.TLS_SNI_FILTERING,
                0.85,
                {
                    "reason": probe["error"],
                    "ip": target_ip,
                    "tested_domain": domain,
                },
            )

        if probe["is_stub"]:
            return DiagnosticResult(
                BlockType.HTTP_STUB_PAGE,
                0.98,
                {
                    "matched_markers": probe["markers"],
                    "status_code": probe["status_code"],
                    "ip": target_ip,
                },
            )

        return DiagnosticResult(
            BlockType.NO_BLOCK,
            0.9,
            {
                "tls_ok": True,
                "http_ok": probe["http_ok"],
                "status_code": probe["status_code"],
                "ip": target_ip,
            },
        )

    async def _cross_sni_test(self, blocked_domain: str) -> Dict[str, Any]:
        """Попытка установить TLS с чистым IP, но с SNI заблокированного домена."""
        for target in self.config.tls.cross_sni_targets:
            writer = None
            try:
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        target.ip,
                        target.port,
                        ssl=ssl_ctx,
                        server_hostname=blocked_domain,
                    ),
                    timeout=self.config.timeouts.tls_handshake,
                )
                return {"blocked": False, "target_ip": target.ip}
            except (ConnectionResetError, asyncio.TimeoutError, ssl.SSLError) as e:
                return {
                    "blocked": True,
                    "target_ip": target.ip,
                    "error": f"{type(e).__name__}: {e}",
                }
            finally:
                if writer is not None:
                    try:
                        if writer.transport is not None:
                            writer.transport.abort()
                        else:
                            writer.close()
                    except Exception:
                        pass
        return {"blocked": False, "reason": "no_targets"}

    async def _probe_tls_http_for_ip(self, domain: str, ip: str) -> Dict[str, Any]:
        """
        Подключается строго к `ip`, но через URL `https://{domain}/`,
        благодаря чему отправляется корректный TLS SNI и HTTP Host.
        """
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        total_timeout = self.config.timeouts.tls_handshake + self.config.timeouts.http_headers
        timeout = aiohttp.ClientTimeout(
            total=total_timeout,
            connect=self.config.timeouts.tls_handshake,
            sock_connect=self.config.timeouts.tls_handshake,
            sock_read=self.config.timeouts.http_headers,
        )
        connector = aiohttp.TCPConnector(
            resolver=_SingleIPResolver(ip),
            ssl=ssl_ctx,
            force_close=True,
        )

        url = f"https://{domain}/"
        headers = {
            "User-Agent": self.config.http.user_agent,
            "Accept": "text/html,application/xhtml+xml,*/*",
        }

        try:
            async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
                async with session.get(url, headers=headers, allow_redirects=False) as response:
                    if response.status in self.config.http.stub_status_codes:
                        return {
                            "error_type": None,
                            "http_ok": False,
                            "is_stub": True,
                            "status_code": response.status,
                            "markers": [f"status_{response.status}"],
                        }

                    try:
                        body = await asyncio.wait_for(
                            response.content.read(self.config.http.max_body_bytes),
                            timeout=self.config.timeouts.http_body,
                        )
                    except asyncio.TimeoutError:
                        return {
                            "error_type": "timeout",
                            "error": "HTTP body read timeout after TLS handshake",
                            "http_ok": False,
                            "is_stub": False,
                            "status_code": response.status,
                            "markers": list(),
                        }

                    text = body.decode("utf-8", errors="ignore").lower()
                    matched = [
                        marker
                        for marker in self.stub_markers
                        if re.search(marker, text, re.IGNORECASE)
                    ]
                    if matched:
                        return {
                            "error_type": None,
                            "http_ok": False,
                            "is_stub": True,
                            "status_code": response.status,
                            "markers": matched,
                        }

                    return {
                        "error_type": None,
                        "http_ok": True,
                        "is_stub": False,
                        "status_code": response.status,
                        "markers": list(),
                    }

        except (asyncio.TimeoutError, aiohttp.ServerTimeoutError) as e:
            return {
                "error_type": "timeout",
                "error": f"TLS/HTTP timeout to {ip} (SNI={domain}): {e}",
                "http_ok": False,
                "is_stub": False,
                "status_code": None,
                "markers": list(),
            }
        except (ConnectionResetError, aiohttp.ClientConnectorError) as e:
            err_str = str(e)
            is_reset = isinstance(e, ConnectionResetError) or "reset" in err_str.lower()
            return {
                "error_type": "reset" if is_reset else "timeout",
                "error": f"{type(e).__name__}: {err_str}",
                "http_ok": False,
                "is_stub": False,
                "status_code": None,
                "markers": list(),
            }
        except (ssl.SSLError, aiohttp.ClientSSLError) as e:
            return {
                "error_type": "ssl_error",
                "error": f"{type(e).__name__}: {e}",
                "http_ok": False,
                "is_stub": False,
                "status_code": None,
                "markers": list(),
            }

        except Exception as e:
            return {
                "error_type": "timeout",
                "error": f"{type(e).__name__}: {e}",
                "http_ok": False,
                "is_stub": False,
                "status_code": None,
                "markers": list(),
            }
