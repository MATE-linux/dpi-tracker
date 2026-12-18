# dpi-tracker/lib/site_checker/analyzers/throttling_analyzer.py
"""
Анализатор замедления трафика (Throttling).
Измеряет время TLS handshake и сравнивает с эталоном.
Также детектирует "заморозку" потока после N КБ (сигнатура ТСПУ ~15-20 КБ).
"""
import asyncio
import ssl
import time

import aiohttp

from ..models import BlockType, DiagnosticResult
from ..config import SiteCheckerConfig


class ThrottlingAnalyzer:
    def __init__(self, config: SiteCheckerConfig):
        self.config = config

    async def analyze(self, domain: str, ref_ips: list[str] | None = None) -> DiagnosticResult:
        """Основной метод анализа замедления для одного домена."""
        if not self.config.throttling.enabled:
            return DiagnosticResult(BlockType.NO_BLOCK, 0.0, {"reason": "disabled"})

        # Если нет IP-адресов — домен не существует или не резолвится
        if ref_ips is not None and not ref_ips:
            return DiagnosticResult(
                BlockType.NO_BLOCK,
                0.0,
                {"reason": "No reference IPs — domain likely does not exist"},
            )

        details = {}
        target_connect_host = ref_ips[0] if ref_ips else domain

        # --- 1. Измерение TLS handshake time ---
        target_hs, target_err = await self._measure_tls_handshake(
            connect_host=target_connect_host,
            sni_host=domain,
        )
        details["target_handshake_ms"] = round(target_hs, 1) if target_hs else None
        if target_err:
            details["target_error"] = target_err

        # --- 2. Измерение TLS handshake time для эталона ---
        baseline_host = self.config.throttling.baseline_host
        baseline_hs, baseline_err = await self._measure_tls_handshake(
            connect_host=baseline_host,
            sni_host=baseline_host,
        )
        details["baseline_handshake_ms"] = round(baseline_hs, 1) if baseline_hs else None
        if baseline_err:
            details["baseline_error"] = baseline_err

        # --- 3. Проверка валидности замеров ---
        # Не возвращаем TLS_HANDSHAKE_TIMEOUT: это зона ответственности TLSAnalyzer.
        # Если замер сорвался, возвращаем UNKNOWN с нулевой уверенностью.
        if not target_hs or not baseline_hs:
            details["reason"] = (
                f"Handshake timing unavailable ({target_err or baseline_err or 'unknown error'})"
            )
            return DiagnosticResult(BlockType.UNKNOWN, 0.0, details)

        # --- 4. Вычисление ratio ---
        ratio = target_hs / baseline_hs if baseline_hs > 0 else 0.0
        details["handshake_ratio"] = round(ratio, 2)

        # --- 5. Тест скачивания (если включён) ---
        if self.config.throttling.download_bytes > 0:
            dl = await self._measure_download(
                domain=domain,
                connect_ip=ref_ips[0] if ref_ips else None,
            )
            details.update(dl)

            # Сигнатура ТСПУ: поток встал на малом объёме данных
            if (
                dl["stalled_at"] is not None
                and dl["stalled_at"] > 0
                and dl["stalled_at"] <= max(self.config.throttling.data_limit_thresholds)
            ):
                return DiagnosticResult(BlockType.DATA_LIMIT, 0.9, details)

            # Экстремальное замедление по абсолютной скорости
            if (
                dl["speed_kbps"] > 0
                and dl["speed_kbps"] < self.config.throttling.min_speed_kbps
            ):
                return DiagnosticResult(BlockType.THROTTLING, 0.85, details)

        # --- 6. Эвристика: handshake ratio ---
        if ratio > 0 and ratio >= self.config.throttling.handshake_time_ratio:
            return DiagnosticResult(BlockType.THROTTLING, 0.6, details)

        return DiagnosticResult(BlockType.NO_BLOCK, 0.8, details)

    async def _measure_tls_handshake(
        self,
        connect_host: str,
        sni_host: str,
        port: int = 443,
    ) -> tuple[float | None, str | None]:
        """Измеряет время полного TLS handshake (без HTTP)."""
        writer = None
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # важен тайминг, не сертификат

            start = time.perf_counter()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    connect_host,
                    port,
                    ssl=ctx,
                    server_hostname=sni_host,
                ),
                timeout=10.0,
            )
            elapsed = (time.perf_counter() - start) * 1000
            return elapsed, None
        except asyncio.TimeoutError:
            return None, "Timeout"
        except Exception as e:
            return None, f"{type(e).__name__}: {e}"
        finally:
            if writer is not None:
                try:
                    # abort() закрывает транспорт мгновенно без ожидания TLS close_notify,
                    # что предотвращает [SSL: APPLICATION_DATA_AFTER_CLOSE_NOTIFY]
                    # при получении TLS 1.3 NewSessionTicket от серверов вроде GitHub.
                    if writer.transport is not None:
                        writer.transport.abort()
                    else:
                        writer.close()
                except Exception:
                    pass

    async def _measure_download(self, domain: str, connect_ip: str | None = None) -> dict:
        """Скачивает ограниченный объём и ловит stall."""
        bytes_received = 0
        stalled_at = None
        elapsed = 0.0
        url = f"https://{domain}/"
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "*/*",
        }

        connector = None
        if connect_ip:
            class _StaticResolver(aiohttp.abc.AbstractResolver):
                async def resolve(self, host, port=0, family=0):
                    return [
                        {
                            "hostname": host,
                            "host": connect_ip,
                            "port": port,
                            "family": 0,
                            "proto": 0,
                            "flags": 0,
                        }
                    ]

                async def close(self):
                    pass

            connector = aiohttp.TCPConnector(resolver=_StaticResolver(), ssl=False)

        try:
            timeout = aiohttp.ClientTimeout(total=self.config.throttling.max_duration)
            async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
                async with session.get(
                    url,
                    ssl=False,
                    allow_redirects=False,
                    headers=headers,
                ) as response:
                    start = time.perf_counter()
                    async for chunk in response.content.iter_chunked(4096):
                        bytes_received += len(chunk)
                        if bytes_received >= self.config.throttling.download_bytes:
                            break
                    elapsed = time.perf_counter() - start
        except asyncio.TimeoutError:
            stalled_at = bytes_received
            elapsed = self.config.throttling.max_duration
        except Exception:
            pass

        speed_kbps = (bytes_received * 8 / 1024 / elapsed) if elapsed > 0 else 0.0
        return {
            "bytes": bytes_received,
            "speed_kbps": round(speed_kbps, 1),
            "stalled_at": stalled_at,
        }
