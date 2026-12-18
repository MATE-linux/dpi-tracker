# dpi-tracker/lib/site_checker/analyzers/tcp_analyzer.py
import asyncio
import time
from typing import Dict, Any, List
from ..models import BlockType, DiagnosticResult
from ..config import SiteCheckerConfig

class TCPAnalyzer:
    def __init__(self, config: SiteCheckerConfig):
        self.config = config

    async def analyze(self, ip: str, port: int, domain: str) -> DiagnosticResult:
        """Проверка TCP-соединения и детекция RST/Blackhole."""
        results = []
        for _ in range(self.config.tcp.samples):
            results.append(await self._probe(ip, port))

        # Анализируем результаты
        timeouts = sum(1 for r in results if r["status"] == "timeout")
        resets = sum(1 for r in results if r["status"] == "reset")
        successes = sum(1 for r in results if r["status"] == "ok")

        avg_time = sum(r["time_ms"] for r in results if r["status"] == "ok") / max(successes, 1)

        # Логика вердикта
        if successes == len(results):
            return DiagnosticResult(BlockType.NO_BLOCK, 0.9, {"avg_handshake_ms": avg_time})

        if resets >= self.config.tcp.samples // 2 + 1:
            # Высокая вероятность RST-инъекции (для точного определения TTL нужен scapy, здесь эвристика)
            return DiagnosticResult(BlockType.TCP_RST_INJECTION, 0.85, {"resets": resets, "samples": len(results)})

        if timeouts >= self.config.tcp.samples // 2 + 1:
            return DiagnosticResult(BlockType.IP_BLACKHOLE, 0.8, {"timeouts": timeouts, "samples": len(results)})

        return DiagnosticResult(BlockType.UNKNOWN, 0.4, {"mixed_results": results})

    async def _probe(self, ip: str, port: int) -> Dict[str, Any]:
        """Одна попытка TCP-соединения."""
        try:
            start = time.perf_counter()
            # asyncio.open_connection не делает TLS, только TCP handshake
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=self.config.timeouts.tcp_connect
            )
            elapsed = (time.perf_counter() - start) * 1000
            writer.close()
            await writer.wait_closed()
            return {"status": "ok", "time_ms": elapsed}
        except asyncio.TimeoutError:
            return {"status": "timeout", "time_ms": self.config.timeouts.tcp_connect * 1000}
        except ConnectionResetError:
            return {"status": "reset", "time_ms": 0.0}
        except OSError as e:
            return {"status": "error", "error": str(e), "time_ms": 0.0}
