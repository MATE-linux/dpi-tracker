# dpi-tracker/lib/site_checker/models.py
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from time import time


class BlockType(Enum):
    """Типы обнаруженных блокировок по уровням."""
    # DNS уровень
    DNS_BLOCK_SPOOFING = "dns_spoofing"
    DNS_BLOCK_SPOOFING_TO_STUB = "dns_spoofing_to_stub"
    DNS_BLOCK_NXDOMAIN = "dns_nxdomain"
    DNS_BLOCK_REFUSED = "dns_refused"
    DNS_BLOCK_DROP = "dns_drop"
    DNS_DOH_DOT_BLOCKED = "dns_doh_dot_blocked"

    # TCP/IP уровень
    IP_BLACKHOLE = "ip_blackhole"
    TCP_RST_INJECTION = "tcp_rst_injection"
    TCP_RST_SNI = "tcp_rst_sni"
    TCP_SILENT_DROP = "tcp_silent_drop"

    # TLS/DPI уровень
    TLS_SNI_FILTERING = "tls_sni_filtering"
    TLS_IP_SPECIFIC_BLOCK = "tls_ip_specific_block"
    HTTP_STUB_PAGE = "http_stub_page"
    TLS_HANDSHAKE_TIMEOUT = "tls_handshake_timeout"

    # Специальные протоколы
    QUIC_UDP_BLOCKED = "quic_udp_blocked"
    QUIC_SNI_BLOCKED = "quic_sni_blocked"
    QUIC_VERSION_BLOCKED = "quic_version_blocked"
    ECH_BLOCKED = "ech_blocked"

    # VPN протоколы
    VPN_WIREGUARD_BLOCKED = "vpn_wireguard_blocked"
    VPN_OPENVPN_BLOCKED = "vpn_openvpn_blocked"

    # Производительность
    THROTTLING = "throttling"
    DATA_LIMIT = "data_limit"

    # НОВОЕ: частичная блокировка IP
    PARTIAL_IP_BLOCK = "partial_ip_block"

    # Итоговые статусы
    NO_BLOCK = "no_block"
    DOMAIN_NONEXISTENT = "domain_nonexistent"
    UNKNOWN = "unknown"


class QuickStatus(Enum):
    """Упрощённый статус для batch-проверки."""
    ACCESSIBLE = "accessible"
    BLOCKED = "blocked"
    PARTIALLY_BLOCKED = "partially_blocked"
    ERROR = "error"
    UNKNOWN = "unknown"
    TIMEOUT = "timeout"


@dataclass
class DiagnosticResult:
    """Результат одной конкретной проверки."""
    block_type: BlockType
    confidence: float = 0.0
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time)

    def __post_init__(self):
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")


# НОВОЕ: результат проверки одного IP
@dataclass
class PerIPResult:
    """Результат проверки одного IP-адреса по всем протоколам."""
    ip: str
    tcp: Optional[DiagnosticResult] = None
    tls: Optional[DiagnosticResult] = None
    quic: Optional[DiagnosticResult] = None
    error: Optional[str] = None  # если вся проверка IP упала с исключением

    @property
    def is_working(self) -> bool:
        """
        IP работает, если основной транспорт (TCP + TLS) не заблокирован.
        Блокировка только QUIC не делает IP нерабочим (браузер откатится на TLS/TCP).
        """
        if self.error:
            return False

        # Если проверялся TCP и он упал — IP точно не работает
        if self.tcp is not None and self.tcp.block_type != BlockType.NO_BLOCK:
            return False

        # Если проверялся TLS и он упал — HTTPS на этом IP заблокирован (DPI/SNI)
        if self.tls is not None and self.tls.block_type != BlockType.NO_BLOCK:
            return False

        # Хотя бы одна из проверок (TCP, TLS или QUIC) должна была пройти
        results = [r for r in (self.tcp, self.tls, self.quic) if r is not None]
        return any(r.block_type == BlockType.NO_BLOCK for r in results)


    @property
    def status(self) -> str:
        return "ok" if self.is_working else "blocked"

    @property
    def primary_block_type(self) -> Optional[BlockType]:
        """Основной тип блокировки для этого IP (если заблокирован)."""
        if self.is_working:
            return None
        results = [r for r in (self.tcp, self.tls, self.quic) if r is not None]
        if not results:
            return None
        # Приоритет: TLS > TCP > QUIC (по информативности)
        for r in (self.tls, self.tcp, self.quic):
            if r and r.block_type != BlockType.NO_BLOCK:
                return r.block_type
        return results[0].block_type


@dataclass
class QuickTestResult:
    """Результат быстрой проверки одного домена."""
    domain: str
    status: QuickStatus
    block_type: Optional[BlockType] = None
    confidence: float = 0.0
    error_message: Optional[str] = None
    elapsed_ms: float = 0.0


@dataclass
class DetailedTestResult:
    """Полный результат детальной проверки."""
    domain: str
    quick_status: QuickStatus
    block_types: List[DiagnosticResult] = field(default_factory=list)

    # Результаты по уровням (для первого IP — обратная совместимость)
    dns_results: Dict[str, Any] = field(default_factory=dict)
    tcp_results: Dict[str, Any] = field(default_factory=dict)
    tls_results: Dict[str, Any] = field(default_factory=dict)
    quic_results: Optional[Dict[str, Any]] = None
    performance_metrics: Dict[str, float] = field(default_factory=dict)

    # НОВОЕ: результаты по каждому IP
    per_ip_results: Dict[str, PerIPResult] = field(default_factory=dict)

    # НОВОЕ: общий Cross-SNI результат (делается один раз на домен)
    cross_sni_result: Optional[Dict[str, Any]] = None

    # Сырые данные для дальнейшего анализа
    raw_data: Dict[str, Any] = field(default_factory=dict)

    # Метаданные
    elapsed_ms: float = 0.0
    timestamp: float = field(default_factory=time)

    @property
    def is_blocked(self) -> bool:
        return self.quick_status in (QuickStatus.BLOCKED, QuickStatus.PARTIALLY_BLOCKED)

    @property
    def primary_block_type(self) -> Optional[BlockType]:
        """Основной тип блокировки (с наибольшей уверенностью)."""
        if not self.block_types:
            return None
        return max(self.block_types, key=lambda x: x.confidence).block_type

    @property
    def working_ips(self) -> List[str]:
        return [ip for ip, r in self.per_ip_results.items() if r.is_working]

    @property
    def blocked_ips(self) -> List[str]:
        return [ip for ip, r in self.per_ip_results.items() if not r.is_working]


@dataclass
class BatchTestResult:
    """Результат пакетной проверки."""
    results: Dict[str, QuickTestResult] = field(default_factory=dict)
    total_elapsed_ms: float = 0.0
    stats: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self):
        self._update_stats()

    def _update_stats(self):
        self.stats = {status.value: 0 for status in QuickStatus}
        for result in self.results.values():
            self.stats[result.status.value] += 1
