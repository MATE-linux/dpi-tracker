import asyncio
import ssl
import logging
import time
import dns.message
from typing import Dict, Optional
from ..models import ResolverSpec, DNSStatus, DNSResult

logger = logging.getLogger("dpi_tracker.dns_checker.dot")

class DoTTransport:
    def __init__(self, spec: ResolverSpec):
        self.spec = spec
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.pending: Dict[int, asyncio.Future] = {}
        self._lock = asyncio.Lock()          # Блокировка записи (pipelining)
        self._connect_lock = asyncio.Lock()  # Блокировка переподключения (FIX race condition)
        self._reader_task: Optional[asyncio.Task] = None
        self._connected = False

    async def connect(self):
        if self._connected:
            return
        logger.debug(f"[DoT] Connecting to {self.spec.address}:{self.spec.port} SNI={self.spec.sni}")

        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

        try:
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.spec.address,
                    self.spec.port,
                    ssl=ssl_context,
                    server_hostname=self.spec.sni
                ),
                timeout=self.spec.timeout
            )
            self._connected = True
            self._reader_task = asyncio.create_task(self._reader_loop())
        except asyncio.TimeoutError:
            logger.warning(f"[DoT] Timeout connecting to {self.spec.address}")
            raise
        except ConnectionResetError:
            logger.warning(f"[DoT] Connection reset (RST) by {self.spec.address} (TSPU signature)")
            raise
        except ssl.SSLError as e:
            logger.warning(f"[DoT] TLS Error: {e}")
            raise

    async def _reader_loop(self):
        try:
            while self._connected and self.reader and not self.reader.at_eof():
                try:
                    length_bytes = await self.reader.readexactly(2)
                    length = int.from_bytes(length_bytes, 'big')
                    response_bytes = await self.reader.readexactly(length)
                except asyncio.IncompleteReadError:
                    logger.debug("[DoT] Server closed connection (IncompleteReadError)")
                    break
                except ConnectionError:
                    break

                msg_id = int.from_bytes(response_bytes[0:2], 'big')
                if msg_id in self.pending:
                    future = self.pending.pop(msg_id)
                    if not future.done():
                        future.set_result(response_bytes)
        except asyncio.CancelledError:
            logger.debug("[DoT] Reader loop cancelled")
            return
        except ssl.SSLError as e:
            logger.debug(f"[DoT] SSL error in reader loop: {e}")
        except Exception as e:
            logger.error(f"[DoT] Reader loop failed: {e}")
        finally:
            self._connected = False
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(ConnectionError("DoT connection lost"))
            self.pending.clear()

    async def query(self, domain: str, qtype: str = "A") -> DNSResult:
        start_time = time.monotonic()
        msg_id = 0
        try:
            await self._ensure_connected()

            query_msg = dns.message.make_query(domain, qtype)
            query_bytes = query_msg.to_wire()
            msg_id = query_msg.id

            future = asyncio.Future()
            async with self._lock:
                self.pending[msg_id] = future
                length_bytes = len(query_bytes).to_bytes(2, 'big')
                self.writer.write(length_bytes + query_bytes)
                await self.writer.drain()

            response_bytes = await asyncio.wait_for(future, timeout=self.spec.timeout)
            response_msg = dns.message.from_wire(response_bytes)

            latency = (time.monotonic() - start_time) * 1000
            ips = [item.address for record in response_msg.answer for item in record if hasattr(item, 'address')]

            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.OK, ips=ips, latency_ms=latency, raw_response=response_bytes
            )

        except asyncio.TimeoutError:
            if msg_id > 0: self.pending.pop(msg_id, None)
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.TIMEOUT, error_msg="Query timeout"
            )
        except ConnectionResetError:
            await self.close()
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.CONNECTION_RESET, error_msg="TCP RST received (TSPU signature)"
            )
        except ConnectionError as e:
            # Ловим разрывы из _reader_loop
            await self.close()
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.CONNECTION_RESET, error_msg=f"Connection lost (likely RST): {e}"
            )
        except Exception as e:
            await self.close()
            return DNSResult(
                domain=domain, resolver_name=self.spec.name, resolver_uri=self.spec.uri,
                status=DNSStatus.ERROR, error_msg=str(e)
            )

    async def _ensure_connected(self):
        # FIX: Защищаем переподключение от состояний гонки
        async with self._connect_lock:
            if not self._connected or not self.writer or self.writer.is_closing():
                await self.close()
                await self.connect()

    async def close(self):
        self._connected = False
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass

        if self.writer:
            try:
                self.writer.close()
            except Exception:
                pass
            self.writer = None
        self.reader = None
