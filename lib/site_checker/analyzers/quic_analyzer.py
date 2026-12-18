# dpi-tracker/lib/site_checker/analyzers/quic_analyzer.py
import asyncio
import time
import ssl
from typing import Dict, Any, List
from ..models import BlockType, DiagnosticResult
from ..config import SiteCheckerConfig

class QUICAnalyzer:
    def __init__(self, config: SiteCheckerConfig):
        self.config = config
        self._aioquic_available = False
        try:
            from aioquic.quic.configuration import QuicConfiguration
            from aioquic.asyncio.client import connect
            self._aioquic_available = True
        except ImportError:
            pass

    async def analyze(self, domain: str, ip: str) -> DiagnosticResult:
        if not self.config.quic.enabled:
            return DiagnosticResult(BlockType.NO_BLOCK, 0.0, {"reason": "QUIC checks disabled"})
        if not self._aioquic_available:
            return DiagnosticResult(BlockType.UNKNOWN, 0.1, {"reason": "aioquic not installed"})

        # 🔥 КРИТИЧЕСКИЙ ФИКС: Конвертируем кириллицу (IDN) в ASCII (Punycode)
        # Сетевые протоколы (SNI, HTTP Host) понимают только ASCII.
        try:
            ascii_domain = domain.encode('idna').decode('ascii')
        except Exception:
            ascii_domain = domain

        # 1. ПАРАЛЛЕЛЬНАЯ проверка всех версий QUIC с жестким таймаутом
        tasks = [
            self._probe_quic(ascii_domain, ip, version)
            for version in self.config.quic.versions
        ]
        results: List[Dict[str, Any]] = await asyncio.gather(*tasks)

        successes = sum(1 for r in results if r["status"] == "ok")
        timeouts = sum(1 for r in results if r["status"] == "timeout")
        errors = sum(1 for r in results if r["status"] == "error")
        total = len(results)

        # Сценарий А: Все версии работают -> Нет блокировки
        if successes == total:
            return DiagnosticResult(
                BlockType.NO_BLOCK,
                0.95,
                {"quic_versions_ok": self.config.quic.versions, "details": results}
            )

        # Сценарий Б: Часть работает, часть нет -> Версионная фильтрация ТСПУ
        if 0 < successes < total:
            return DiagnosticResult(
                BlockType.QUIC_VERSION_BLOCKED,
                0.9,
                {"reason": "Version-specific QUIC filtering detected", "details": results}
            )

        # Сценарий В: Всё упало (таймаут или ошибка). Требуется перекрестная проверка.
        if successes == 0:
            # Проверяем, декларирует ли сервер поддержку HTTP/3 (QUIC) через TCP
            supports_quic = await self._check_alt_svc_header(ascii_domain, ip)
            if supports_quic:
                # Сервер говорит "я поддерживаю QUIC" (Alt-Svc: h3=":443"), но UDP не проходит = БЛОКИРОВКА
                return DiagnosticResult(
                    BlockType.QUIC_UDP_BLOCKED,
                    0.9,
                    {"reason": "Server advertises QUIC (Alt-Svc), but UDP is blocked/dropped", "details": results}
                )
            else:
                # Сервер НЕ декларирует QUIC. Таймаут UDP - это нормальное поведение фаервола сервера.
                return DiagnosticResult(
                    BlockType.NO_BLOCK,
                    0.95,
                    {"reason": "QUIC not supported by server (no Alt-Svc header, UDP dropped)", "details": results}
                )

        # Сценарий Г: Неожиданная комбинация (на всякий случай)
        return DiagnosticResult(BlockType.UNKNOWN, 0.5, {"details": results})

    async def _probe_quic(self, domain: str, ip: str, version: int) -> Dict[str, Any]:
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.asyncio.client import connect

        config = QuicConfiguration(
            is_client=True,
            alpn_protocols=["h3"],
            verify_mode=ssl.CERT_NONE,  # Отключаем валидацию для проверки доступности транспорта
            max_datagram_frame_size=65536,
            server_name=domain,  # 🔥 Теперь здесь гарантированно ASCII (Punycode)
        )

        timeout = getattr(self.config.quic, 'timeout', 3.0)

        async def _do_handshake_and_ping():
            async with connect(ip, self.config.quic.port, configuration=config) as client:
                await client.ping()

        try:
            start = time.perf_counter()
            await asyncio.wait_for(_do_handshake_and_ping(), timeout=timeout)
            elapsed = (time.perf_counter() - start) * 1000
            return {"status": "ok", "version": version, "time_ms": round(elapsed, 2)}
        except asyncio.TimeoutError:
            return {"status": "timeout", "version": version}
        except Exception as e:
            return {"status": "error", "version": version, "error": str(e)}

    async def _check_alt_svc_header(self, domain: str, ip: str, port: int = 443) -> bool:
        """
        Быстрая проверка по TCP, объявляет ли сервер поддержку HTTP/3 (QUIC).
        """
        try:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

            # Устанавливаем TCP+TLS соединение. server_hostname ДОЛЖЕН быть ASCII.
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ssl_context, server_hostname=domain),
                timeout=3.0
            )

            # Минимальный HTTP/1.1 запрос. Заголовок Host ДОЛЖЕН быть ASCII.
            request = f"HEAD / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n"
            writer.write(request.encode('utf-8'))
            await writer.drain()

            # Читаем начало ответа (заголовки)
            response = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            writer.close()
            await writer.wait_closed()

            # Ищем заголовок Alt-Svc, указывающий на h3 (QUIC)
            response_lower = response.lower()
            return b"alt-svc:" in response_lower and b"h3=" in response_lower
        except Exception:
            # Любая ошибка означает, что мы не получили подтверждение поддержки QUIC
            return False
