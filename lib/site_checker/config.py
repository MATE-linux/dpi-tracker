# dpi-tracker/lib/site_checker/config.py
"""
Конфигурация библиотеки site_checker.

Принципы:
  * все параметры имеют разумные дефолты — SiteCheckerConfig() работает без настройки;
  * два готовых пресета: .quick() для массового сканирования, .full() для глубокой диагностики;
  * любая секция переопределяется словарём (из UI, JSON/TOML/YAML, env);
  * конфиг — обычный dataclass, его легко сериализовать в отчёт рядом с результатами.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


class ConfigError(ValueError):
    """Ошибка валидации конфигурации."""


class CheckProfile(str, Enum):
    QUICK = "quick"        # быстрый batch-режим: минимум проб, максимум доменов
    FULL = "full"          # полная диагностика одного домена
    CUSTOM = "custom"      # пресет не применялся / переопределён вручную


# --------------------------------------------------------------------------- #
# Таймауты
# --------------------------------------------------------------------------- #
@dataclass
class TimeoutConfig:
    dns_query: float = 3.0            # один DNS-запрос к одному резолверу
    dns_phase: float = 8.0            # вся DNS-фаза (все резолверы параллельно)
    tcp_connect: float = 4.0          # TCP handshake (SYN -> SYN/ACK)
    tls_handshake: float = 5.0        # ClientHello -> Finished
    http_headers: float = 8.0         # ответ до заголовков включительно
    http_body: float = 10.0           # чтение тела (stub page / замер скорости)
    quic_handshake: float = 4.0
    udp_probe: float = 3.0            # одиночный UDP-зонд (WireGuard и т.п.)
    probe: float = 15.0               # жёсткий потолок на одну пробу
    domain_quick: float = 12.0        # потолок на домен в batch-режиме
    domain_full: float = 120.0        # потолок на полный тест домена


# --------------------------------------------------------------------------- #
# Параллелизм и повторы
# --------------------------------------------------------------------------- #
@dataclass
class ConcurrencyConfig:
    max_domains: int = 50             # сколько доменов проверяем одновременно
    max_probes_per_domain: int = 4    # параллельных проб внутри одного домена
    max_sockets_total: int = 200      # глобальный предохранитель по сокетам
    per_host_limit: int = 3           # не долбим один хост больше N соединений
    dns_concurrency: int = 20         # пробрасывается в DNSChecker(concurrency=...)


@dataclass
class RetryConfig:
    attempts: int = 2                 # всего попыток (1 = без повторов)
    backoff_base: float = 0.3
    backoff_max: float = 2.0
    retry_on_timeout: bool = True
    retry_on_reset: bool = False      # RST — это сигнал блокировки, а не сбой сети
    retry_on_dns_servfail: bool = True


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
@dataclass
class DNSConfig:
    enabled: bool = True

    # Пустой список -> берём системные резолверы из /etc/resolv.conf
    system_resolvers: List[str] = field(default_factory=list)

    # "Целевые" резолверы — те, что использует пользователь/провайдер (UDP)
    target_resolvers: List[str] = field(default_factory=lambda: [
        "udp://8.8.8.8",
        "udp://1.1.1.1",
    ])

    # "Эталонные" — шифрованные, их ответ считаем золотым стандартом
    reference_resolvers: List[str] = field(default_factory=lambda: [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "dot://1.1.1.1?sni=cloudflare-dns.com",
    ])

    query_types: Tuple[str, ...] = ("A", "AAAA")
    check_ipv6: bool = False          # AAAA-запросы удваивают время, в quick выключены

    verify_resolver_identity: bool = True   # whoami-проверка на transparent proxy
    identity_check_timeout: float = 3.0

    use_cache: bool = True
    cache_ttl: float = 300.0

    # Разрешать ли домен через системный getaddrinfo (то, что реально видит браузер)
    use_system_resolver: bool = True

    @property
    def all_resolvers(self) -> List[str]:
        seen, out = set(), []
        for uri in (*self.system_resolvers, *self.target_resolvers, *self.reference_resolvers):
            if uri not in seen:
                seen.add(uri)
                out.append(uri)
        return out

@dataclass
class ReferenceDNSConfig:
    """
    Эталонные резолверы — "золотой стандарт" для сравнения.
    Пробуются по порядку, пока один не ответит.
    """
    enabled: bool = True

    # Список эталонов в порядке приоритета.
    # Поддерживаемые схемы: https://... (DoH), dot://host?sni=... (DoT)
    resolvers: List[str] = field(default_factory=lambda: [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
        "https://dns.quad9.net/dns-query",
        "dot://1.1.1.1?sni=cloudflare-dns.com",
        "dot://9.9.9.9?sni=dns.quad9.net",
    ])

    # Сколько резолверов должно ответить, чтобы считать эталон "живым"
    min_working: int = 1

    # Таймаут на один резолвер (отдельно от основного dns_query)
    per_resolver_timeout: float = 3.0

    # Если все эталоны недоступны — использовать косвенную диагностику
    fallback_to_indirect: bool = True

# --------------------------------------------------------------------------- #
# TCP / IP
# --------------------------------------------------------------------------- #
@dataclass
class TCPConfig:
    enabled: bool = True
    ports: Tuple[int, ...] = (443, 80)
    primary_port: int = 443
    samples: int = 2                  # повторов замера (медиана по времени handshake)
    measure_handshake_time: bool = True

    # --- анализ RST (требует raw socket / scapy и прав) ---
    capture_packets: bool = False     # по умолчанию выключено: нужен root/CAP_NET_RAW
    capture_interface: Optional[str] = None
    capture_settle_time: float = 0.3  # сколько слушать эфир после закрытия сокета
    ttl_anomaly_delta: int = 2        # |TTL(rst) - TTL(данных)| >= delta -> инъекция
    suspicious_ttls: Tuple[int, ...] = (254, 255)
    rst_ip_id_signatures: Tuple[int, ...] = (13330,)   # 0x3412 — PacketLogic и клоны

    # Контрольная точка: если и она недоступна — проблема в сети, а не в блокировке
    control_host: str = "1.1.1.1"
    control_port: int = 443
    check_control_host: bool = True

    # Сколько IP из DNS-ответа проверять (у CDN их бывает десяток)
    max_ips_per_domain: int = 3


# --------------------------------------------------------------------------- #
# TLS / DPI
# --------------------------------------------------------------------------- #
@dataclass
class SNITarget:
    """Точка для Cross-SNI теста: чистый IP + подставляемый SNI."""
    ip: str
    port: int = 443
    control_sni: str = "www.cloudflare.com"   # заведомо не блокируемое имя
    note: str = ""


@dataclass
class TLSConfig:
    enabled: bool = True
    handshake_samples: int = 2
    alpn_protocols: Tuple[str, ...] = ("h2", "http/1.1")
    min_version: str = "TLSv1.2"
    max_version: Optional[str] = None

    # При Cross-SNI сертификат заведомо не совпадёт — валидацию выключаем намеренно
    verify_certificates: bool = False
    capture_handshake: bool = False    # сохранять ClientHello/ServerHello в raw_data

    cross_sni_enabled: bool = True
    cross_sni_targets: List[SNITarget] = field(default_factory=lambda: [
        SNITarget(ip="1.1.1.1", note="Cloudflare"),
        SNITarget(ip="8.8.8.8", note="Google"),
    ])

    # Проверка реакции фильтра на отсутствие SNI (актуально для VLESS+REALITY)
    test_empty_sni: bool = False
    # Проверка блокировки расширения ECH
    test_ech: bool = False
    ech_config_domain: str = "cloudflare-ech.com"


# --------------------------------------------------------------------------- #
# HTTP (заглушки провайдера)
# --------------------------------------------------------------------------- #
@dataclass
class HTTPConfig:
    enabled: bool = True
    schemes: Tuple[str, ...] = ("https", "http")
    method: str = "GET"               # HEAD не годится: тело заглушки нужно читать
    path: str = "/"
    user_agent: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    headers: Dict[str, str] = field(default_factory=dict)
    follow_redirects: bool = True
    max_redirects: int = 5
    max_body_bytes: int = 65_536      # заглушка всегда влезает, качать сайт целиком не нужно
    verify_ssl: bool = True
    check_stub_markers: bool = True
    stub_status_codes: Tuple[int, ...] = (451,)
    # Если ответ меньше этого размера — маркеры ищем особенно внимательно
    stub_max_size: int = 32_768


# --------------------------------------------------------------------------- #
# QUIC / HTTP3
# --------------------------------------------------------------------------- #
@dataclass
class QUICConfig:
    enabled: bool = False             # включается в .full(), требует aioquic
    port: int = 443
    versions: Tuple[int, ...] = (1, 2)   # версионная фильтрация: v1 vs v2
    test_sni_filtering: bool = True
    test_udp_reachability: bool = True   # голый UDP-зонд без валидного TLS
    idle_timeout: float = 5.0
    samples: int = 2


# --------------------------------------------------------------------------- #
# Замедление и лимит объёма
# --------------------------------------------------------------------------- #
@dataclass
class ThrottlingConfig:
    enabled: bool = False             # дорогая проверка, только .full()
    samples: int = 3
    download_bytes: int = 512 * 1024  # методология OONI: ограниченный объём
    max_duration: float = 20.0
    slowdown_ratio: float = 10.0      # >= 10x медленнее эталона -> extreme throttling
    min_speed_kbps: float = 128.0     # абсолютный порог «практически не работает»
    handshake_time_ratio: float = 3.0 # во сколько раз TLS handshake медленнее эталона

    # Эталоны: заведомо не блокируемые ресурсы того же класса
    baseline_urls: List[str] = field(default_factory=lambda: [
        "https://speed.cloudflare.com/__down?bytes=524288",
    ])
    # Куда ходить за телом целевого сайта (None -> path из HTTPConfig)
    target_url_path: Optional[str] = None

    # «Заморозка» соединения после N КБ (сигнатура ТСПУ ~15-20 КБ)
    test_data_limit: bool = True
    data_limit_thresholds: Tuple[int, ...] = (16_384, 20_480, 65_536, 262_144)
    data_limit_stall_timeout: float = 8.0
        # Хост для эталонного замера (с ним сравниваем handshake и скорость)
    baseline_host: str = "speed.cloudflare.com"

    # "Дочерние" домены, которые нужно мерить вместе с основным.
    # YouTube блокируется через googlevideo.com — провайдер сам скажет, что
    # главная страница youtube.com жива, а вот видео-домен замедлен.
    throttle_targets: Dict[str, List[str]] = field(default_factory=lambda: {
        "youtube.com": ["googlevideo.com"],
        "twitter.com": ["video.twimg.com"],
    })

    # Прямые URL для теста скачивания (если для домена есть стабильный
    # тестовый эндпоинт). Без них используется только handshake-эвристика.
    probe_urls: Dict[str, str] = field(default_factory=dict)

# --------------------------------------------------------------------------- #
# Сигнатуры
# --------------------------------------------------------------------------- #
@dataclass
class SignaturesConfig:
    # Внешние файлы позволяют обновлять базу без релиза библиотеки
    stub_ips_file: Optional[Path] = None
    stub_markers_file: Optional[Path] = None
    stub_domains_file: Optional[Path] = None

    extra_stub_ips: Set[str] = field(default_factory=set)
    extra_stub_markers: List[str] = field(default_factory=list)
    extra_stub_domains: Set[str] = field(default_factory=set)

    check_bogon_ips: bool = True      # 10.x, 192.168.x, 127.x, неанонсированные сети
    marker_min_hits: int = 1          # сколько маркеров достаточно для вердикта
    case_sensitive_markers: bool = False


# --------------------------------------------------------------------------- #
# Корневой конфиг
# --------------------------------------------------------------------------- #
@dataclass
class SiteCheckerConfig:
    profile: CheckProfile = CheckProfile.QUICK

    timeouts: TimeoutConfig = field(default_factory=TimeoutConfig)
    concurrency: ConcurrencyConfig = field(default_factory=ConcurrencyConfig)
    retry: RetryConfig = field(default_factory=RetryConfig)
    dns: DNSConfig = field(default_factory=DNSConfig)
    tcp: TCPConfig = field(default_factory=TCPConfig)
    tls: TLSConfig = field(default_factory=TLSConfig)
    http: HTTPConfig = field(default_factory=HTTPConfig)
    quic: QUICConfig = field(default_factory=QUICConfig)
    throttling: ThrottlingConfig = field(default_factory=ThrottlingConfig)
    signatures: SignaturesConfig = field(default_factory=SignaturesConfig)

    # Поведение оркестратора
    fail_fast: bool = True            # berhenti на первом достоверном вердикте
    collect_raw_data: bool = True     # сырые факты в отчёт (для последующего анализа)
    min_confidence: float = 0.6       # ниже — считаем гипотезой, а не блокировкой
    check_network_baseline: bool = True  # перед сканом убедиться, что сеть вообще жива

    # ---------------------- пресеты ---------------------- #
    @classmethod
    def quick(cls, **overrides: Any) -> "SiteCheckerConfig":
        cfg = cls(profile=CheckProfile.QUICK)
        cfg.timeouts.domain_quick = 12.0
        cfg.concurrency.max_domains = 50
        cfg.retry.attempts = 1
        cfg.dns.query_types = ("A",)
        cfg.dns.check_ipv6 = False
        cfg.dns.verify_resolver_identity = False   # дорого для массового режима
        cfg.dns.reference_resolvers = ["https://cloudflare-dns.com/dns-query"]
        cfg.tcp.ports = (443,)
        cfg.tcp.samples = 1
        cfg.tcp.max_ips_per_domain = 1
        cfg.tcp.capture_packets = False
        cfg.tls.cross_sni_enabled = False
        cfg.tls.handshake_samples = 1
        cfg.http.schemes = ("https",)
        cfg.http.max_body_bytes = 32_768
        cfg.quic.enabled = False
        cfg.throttling.enabled = False
        cfg.fail_fast = True
        cfg.collect_raw_data = False
        if overrides:
            cfg.apply(overrides)
        cfg.validate()
        return cfg

    @classmethod
    def full(cls, **overrides: Any) -> "SiteCheckerConfig":
        cfg = cls(profile=CheckProfile.FULL)
        cfg.concurrency.max_domains = 1
        cfg.concurrency.max_probes_per_domain = 4
        cfg.retry.attempts = 3
        cfg.dns.query_types = ("A", "AAAA")
        cfg.dns.check_ipv6 = True
        cfg.dns.verify_resolver_identity = True
        cfg.tcp.ports = (443, 80)
        cfg.tcp.samples = 3
        cfg.tcp.max_ips_per_domain = 3
        cfg.tls.cross_sni_enabled = True
        cfg.tls.test_empty_sni = True
        cfg.tls.test_ech = True
        cfg.tls.capture_handshake = True
        cfg.http.schemes = ("https", "http")
        cfg.quic.enabled = True
        cfg.throttling.enabled = True
        cfg.fail_fast = False           # собираем все слои, а не только первый
        cfg.collect_raw_data = True
        if overrides:
            cfg.apply(overrides)
        cfg.validate()
        return cfg

    # ---------------------- переопределения ---------------------- #
    def apply(self, overrides: Dict[str, Any]) -> "SiteCheckerConfig":
        """Рекурсивно применяет словарь вида {"tcp": {"ports": [443, 8443]}}."""
        _apply_overrides(self, overrides)
        if overrides:
            self.profile = CheckProfile.CUSTOM
        return self

    def to_dict(self) -> Dict[str, Any]:
        return _plain(asdict(self))

    def copy(self) -> "SiteCheckerConfig":
        return SiteCheckerConfig.from_dict(self.to_dict())

    # ---------------------- загрузка ---------------------- #
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SiteCheckerConfig":
        base = cls.full() if data.get("profile") == CheckProfile.FULL.value else cls.quick()
        base.apply(data)
        base.validate()
        return base

    @classmethod
    def from_file(cls, path: str | Path) -> "SiteCheckerConfig":
        path = Path(path)
        text = path.read_text(encoding="utf-8")
        suffix = path.suffix.lower()
        if suffix == ".json":
            data = json.loads(text)
        elif suffix == ".toml":
            import tomllib
            data = tomllib.loads(text)
        elif suffix in (".yaml", ".yml"):
            import yaml
            data = yaml.safe_load(text)
        else:
            raise ConfigError(f"Неподдерживаемый формат конфига: {suffix}")
        return cls.from_dict(data)

    @classmethod
    def from_env(cls, prefix: str = "DPI_TRACKER__") -> "SiteCheckerConfig":
        """DPI_TRACKER__TCP__PORTS='[443,8443]' -> cfg.tcp.ports = (443, 8443)."""
        cfg = cls.quick()
        patch: Dict[str, Any] = {}
        for key, raw in os.environ.items():
            if not key.startswith(prefix):
                continue
            parts = key[len(prefix):].lower().split("__")
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                value = raw
            node = patch
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
        cfg.apply(patch)
        cfg.validate()
        return cfg

    # ---------------------- валидация ---------------------- #
    def validate(self) -> None:
        for section in (self.timeouts,):
            for f, v in vars(section).items():
                if isinstance(v, (int, float)) and v <= 0:
                    raise ConfigError(f"timeouts.{f} должен быть > 0, получено {v}")

        if self.concurrency.max_domains < 1:
            raise ConfigError("concurrency.max_domains должен быть >= 1")
        if self.concurrency.dns_concurrency < 1:
            raise ConfigError("concurrency.dns_concurrency должен быть >= 1")
        if self.retry.attempts < 1:
            raise ConfigError("retry.attempts должен быть >= 1")
        if not 0.0 <= self.min_confidence <= 1.0:
            raise ConfigError("min_confidence должен быть в диапазоне [0, 1]")

        for port in (*self.tcp.ports, self.tcp.primary_port, self.quic.port):
            if not 1 <= port <= 65535:
                raise ConfigError(f"Некорректный порт: {port}")
        if self.tcp.primary_port not in self.tcp.ports:
            raise ConfigError("tcp.primary_port должен входить в tcp.ports")

        if self.dns.enabled and not self.dns.all_resolvers and not self.dns.use_system_resolver:
            raise ConfigError("Не задан ни один резолвер и отключён системный DNS")
        if self.dns.enabled and not self.dns.reference_resolvers:
            raise ConfigError("Нужен хотя бы один эталонный (DoH/DoT) резолвер")

        if self.tls.cross_sni_enabled and not self.tls.cross_sni_targets:
            raise ConfigError("cross_sni_enabled=True, но cross_sni_targets пуст")

        if self.http.max_body_bytes < 1024:
            raise ConfigError("http.max_body_bytes слишком мал для детекции заглушек")
        if self.throttling.enabled and not self.throttling.baseline_urls:
            raise ConfigError("Для детекции замедления нужны эталонные URL")
        if self.throttling.slowdown_ratio <= 1.0:
            raise ConfigError("throttling.slowdown_ratio должен быть > 1")

        if self.http.method.upper() == "HEAD" and self.http.check_stub_markers:
            raise ConfigError("HEAD не позволяет читать тело заглушки — используйте GET")
    reference_dns: ReferenceDNSConfig = field(default_factory=ReferenceDNSConfig)


# --------------------------------------------------------------------------- #
# Вспомогательное
# --------------------------------------------------------------------------- #
def _apply_overrides(obj: Any, data: Dict[str, Any]) -> None:
    for key, value in data.items():
        if not hasattr(obj, key):
            raise ConfigError(f"Неизвестный параметр конфигурации: {key}")
        current = getattr(obj, key)

        if is_dataclass(current) and isinstance(value, dict):
            _apply_overrides(current, value)
        elif isinstance(current, Enum):
            setattr(obj, key, type(current)(value))
        elif isinstance(current, tuple) and isinstance(value, (list, tuple)):
            setattr(obj, key, tuple(value))
        elif isinstance(current, set) and isinstance(value, (list, set, tuple)):
            setattr(obj, key, set(value))
        elif isinstance(current, list) and isinstance(value, (list, tuple)):
            # список SNITarget задаётся словарями
            if current and is_dataclass(current[0]):
                setattr(obj, key, [
                    item if is_dataclass(item) else type(current[0])(**item)
                    for item in value
                ])
            else:
                setattr(obj, key, list(value))
        elif isinstance(current, Path) or (current is None and key.endswith("_file")):
            setattr(obj, key, Path(value) if value else None)
        else:
            setattr(obj, key, value)


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(v) for v in value]
    if is_dataclass(value):
        return _plain(asdict(value))
    return value
