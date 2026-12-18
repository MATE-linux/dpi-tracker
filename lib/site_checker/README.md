# 🛡️ site_checker

Многоуровневая асинхронная библиотека для диагностики сетевых блокировок, DPI-фильтрации и замедления трафика.

Библиотека разработана как "мозг" системы мониторинга цензуры. Она анализирует сетевые факты, собранные на разных уровнях стека (DNS, TCP, TLS, QUIC), сравнивает их с эталонными значениями и выносит точный вердикт о типе вмешательства — от подмены DNS до IP-специфичной SNI-фильтрации ТСПУ.

## 💡 Принцип работы

Библиотека следует принципу Separation of Concerns. Модули сбора фактов (например, `dns_checker`) только выполняют сетевые запросы, а `site_checker` анализирует результаты, ищет сигнатуры и ставит диагноз.

## ✨ Возможности

- 🚀 **Высокая производительность**: Полностью асинхронная архитектура (`asyncio`). Режим `BatchChecker` позволяет проверять сотни доменов параллельно за секунды.
- 🎯 **Многоуровневая диагностика**: Последовательная проверка DNS → TCP → TLS/SNI → (опционально) QUIC и Throttling.
- 🧠 **Устойчивость к блокировке эталонов**: Эшелонированная защита — если Cloudflare DoH заблокирован, библиотека автоматически пробует Google, Quad9, DoT. Если все эталоны недоступны — переходит на косвенную диагностику с пониженной уверенностью.
- 🌐 **Умный fallback DNS**: Если прямой UDP-запрос к системному резолверу зависает (частая проблема в NixOS и некоторых дистрибутивах), библиотека автоматически переключается на асинхронный `socket.getaddrinfo`, имитируя поведение браузера.
- 🔬 **Cross-SNI тест**: Активное зондирование для выявления фильтрации на уровне DPI по заголовку SNI, а не по IP-адресу.
- 🎯 **Уточнённые вердикты**: Пост-обработка различает классическую SNI-фильтрацию (Cross-SNI тоже падает) и IP-специфичную блокировку (Cross-SNI проходит, но реальный IP таймаутит).
- 🌐 **Проверка всех IP-адресов**: Детальная проверка каждого IP из DNS-ответа параллельно. Выявляет частичную блокировку IP (когда одни IP работают, другие нет — типично для CDN и YouTube).
- 📊 **Автоматическая проверка дочерних доменов**: При проверке `youtube.com` автоматически меряется `googlevideo.com` через `throttle_targets`.
- ⚙️ **Гибкая конфигурация**: Готовые пресеты `quick()` и `full()`, с возможностью точечного переопределения любых параметров через словарь, файл (JSON/TOML/YAML) или переменные окружения.

## 📦 Установка

```bash
pip install dnspython>=2.4.0 aiohttp>=3.9.0
```

Опционально: Для проверки QUIC (HTTP/3) установите `aioquic`:
```bash
pip install aioquic>=1.2.0
```

## 🚀 Быстрый старт

### 1. Массовая проверка (Batch Checker)

```python
import asyncio
from lib.site_checker import BatchChecker, SiteCheckerConfig, QuickStatus

async def main():
    domains = ["meduza.io", "youtube.com", "cloudflare.com"]
    config = SiteCheckerConfig.quick(
        concurrency={"max_domains": 20},
        tls={"cross_sni_enabled": True}  # включаем поиск SNI-фильтрации
    )
    checker = BatchChecker(config=config)
    results = await checker.check_domains(domains)
    
    print(f"Проверено за {results.total_elapsed_ms:.0f} мс\n")
    for domain, res in results.results.items():
        icon = "✅" if res.status == QuickStatus.ACCESSIBLE else "❌"
        block_info = res.block_type.value if res.block_type else "—"
        print(f"{icon} {domain:<30} | {res.status.value:<18} | {block_info}")

asyncio.run(main())
```

### 2. Глубокая диагностика (Detailed Checker)

```python
import asyncio
from lib.site_checker import DetailedChecker, SiteCheckerConfig

async def main():
    config = SiteCheckerConfig.full(
        tcp={"capture_packets": False},
        throttling={"enabled": True},
    )
    checker = DetailedChecker(config=config)
    result = await checker.check_domain("youtube.com")
    
    print(f"🔍 Отчет для: {result.domain}")
    print(f"Статус: {result.quick_status.value}")
    
    for block in result.block_types:
        print(f"  - {block.block_type.value} ({block.confidence:.0%})")
        if "diagnosis" in block.details:
            print(f"    → {block.details['diagnosis']}")

asyncio.run(main())
```

### 3. Проверка всех IP-адресов (Multi-IP Analysis)

Библиотека автоматически проверяет **все IP-адреса** из DNS-ответа параллельно. Это позволяет выявить частичную блокировку IP (когда одни IP работают, другие нет).

```python
import asyncio
from lib.site_checker import DetailedChecker, SiteCheckerConfig, BlockType

async def main():
    config = SiteCheckerConfig.full()
    checker = DetailedChecker(config=config)
    result = await checker.check_domain("pypi.org")
    
    print(f"Статус: {result.quick_status.value}")
    print(f"✅ Работают: {result.working_ips}")
    print(f"❌ Заблокированы: {result.blocked_ips}\n")
    
    # Детальная информация по каждому IP
    for ip, per_ip in result.per_ip_results.items():
        status = "✅" if per_ip.is_working else "❌"
        print(f"{status} {ip}")
        
        if per_ip.tcp:
            print(f"   TCP: {per_ip.tcp.block_type.value}")
        if per_ip.tls:
            print(f"   TLS: {per_ip.tls.block_type.value}")
        if per_ip.quic:
            print(f"   QUIC: {per_ip.quic.block_type.value}")
    
    # Информация о частичной блокировке
    for block in result.block_types:
        if block.block_type == BlockType.PARTIAL_IP_BLOCK:
            print(f"\n🚨 Частичная блокировка:")
            print(f"   Работают: {', '.join(block.details['working_ips'])}")
            print(f"   Заблокированы: {', '.join(block.details['blocked_ips'])}")

asyncio.run(main())
```

**Пример вывода для PyPI (частичная блокировка):**
```
Статус: partially_blocked
✅ Работают: ['151.101.128.223']
❌ Заблокированы: ['151.101.0.223', '151.101.64.223', '151.101.192.223']

✅ 151.101.128.223
   TCP: no_block
   TLS: no_block
❌ 151.101.0.223
   TCP: ip_blackhole
❌ 151.101.64.223
   TCP: ip_blackhole
❌ 151.101.192.223
   TCP: ip_blackhole

🚨 Частичная блокировка:
   Работают: 151.101.128.223
   Заблокированы: 151.101.0.223, 151.101.64.223, 151.101.192.223
```

### 4. Кастомные эталонные резолверы

Если ваш провайдер блокирует Cloudflare DoH — укажите альтернативные:

```python
config = SiteCheckerConfig.full(
    reference_dns={
        "resolvers": [
            "https://dns.google/dns-query",
            "https://dns.quad9.net/dns-query",
            "dot://1.1.1.1?sni=cloudflare-dns.com",
        ],
        "per_resolver_timeout": 5.0,
    }
)
```

## 🏗️ Архитектура и алгоритм

Библиотека проверяет домен последовательно, уровень за уровнем. Если на каком-то этапе обнаруживается блокировка с высокой уверенностью (`confidence >= min_confidence`), дальнейшие дорогие проверки могут быть пропущены (в режиме `fail_fast`).

### Шаг 1: DNS-уровень

Сравнивает ответ системного резолвера (с fallback на OS `getaddrinfo`) с эталонным DoH/DoT. Ищет расхождения, NXDOMAIN, таймауты или возврат IP-адресов из базы известных заглушек (bogon/stub IPs).

**Эшелонированная защита эталона**: если первый DoH таймаутит — пробует следующий из списка. Если все эталоны заблокированы — переходит на косвенную диагностику с пониженной уверенностью.

### Шаг 2: Cross-SNI тест (один раз на домен)

Выполняется **один раз** для домена (не для каждого IP). Попытка установить TLS с "чистым" IP (например, 1.1.1.1), но с SNI проверяемого домена. Если соединение рвётся — это прямое доказательство SNI-фильтрации.

### Шаг 3: Параллельная проверка всех IP

**Все IP-адреса** из DNS-ответа проверяются параллельно через `asyncio.gather()`. Для каждого IP выполняется:
- **TCP handshake** — базовая проверка доступности
- **TLS handshake** — проверка TLS-уровня (с общим Cross-SNI результатом)
- **QUIC** — проверка UDP 443 (если включено)

Результаты агрегируются:
- Если **все IP работают** → `NO_BLOCK`
- Если **все IP заблокированы** → `IP_BLACKHOLE`
- Если **часть IP работает, часть нет** → `PARTIAL_IP_BLOCK` (частичная блокировка)

### Шаг 4: Throttling (опционально)

Детекция замедления трафика через сравнение времени TLS-handshake с эталоном и обрыва соединения после лимита данных (~15–20 КБ, сигнатура ТСПУ).

### Шаг 5: Пост-обработка вердиктов

Уточняет тип блокировки на основе перекрёстного анализа. Например, если Cross-SNI тест прошёл, но реальный IP таймаутит — это `TLS_IP_SPECIFIC_BLOCK`, а не `TLS_SNI_FILTERING`.

## ⚙️ Конфигурация

Библиотека управляется через датакласс `SiteCheckerConfig`. Вы можете использовать готовые пресеты или переопределять любые значения через словарь.

```python
from lib.site_checker import SiteCheckerConfig

# 1. Готовый пресет для скорости
cfg = SiteCheckerConfig.quick()

# 2. Готовый пресет для максимальной глубины
cfg = SiteCheckerConfig.full()

# 3. Кастомизация пресета
cfg = SiteCheckerConfig.quick(
    timeouts={"tcp_connect": 2.0, "domain_quick": 10.0},
    dns={
        "target_resolvers": ["udp://77.88.8.8"],
        "verify_resolver_identity": True,
    },
    reference_dns={
        "resolvers": [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
            "dot://1.1.1.1?sni=cloudflare-dns.com",
        ],
        "per_resolver_timeout": 5.0,
    },
    signatures={
        "extra_stub_ips": {"10.0.0.1", "192.168.0.1"},
    },
    throttling={
        "enabled": True,
        "throttle_targets": {"youtube.com": ["googlevideo.com"]},
    },
)

# 4. Загрузка из файла (JSON, TOML, YAML)
cfg = SiteCheckerConfig.from_file("config.toml")

# 5. Из переменных окружения (DPI_TRACKER__TCP__PORTS='[443,8443]')
cfg = SiteCheckerConfig.from_env()
```

## 🔍 Поддерживаемые сигнатуры детекции

| Сигнатура (`BlockType`) | Описание |
| --- | --- |
| `DNS_BLOCK_SPOOFING_TO_STUB` | Системный DNS вернул IP, совпадающий с известной базой заглушек провайдеров или bogon-диапазоном. |
| `DNS_BLOCK_NXDOMAIN` | Системный DNS возвращает "домен не существует", в то время как эталонный резолвер успешно его разрешает. |
| `DNS_BLOCK_REFUSED` | Системный DNS возвращает REFUSED/SERVFAIL, эталон — OK. |
| `DNS_BLOCK_DROP` | Системный DNS игнорирует запрос (таймаут), а эталонный отвечает. |
| `DNS_DOH_DOT_BLOCKED` | Все эталонные DoH/DoT резолверы заблокированы провайдером. |
| `DOMAIN_NONEXISTENT` | Домен реально не существует (оба резолвера вернули NXDOMAIN). |
| `TCP_RST_INJECTION` | Соединение сбрасывается поддельным RST-пакетом (эвристически или через анализ TTL). |
| `IP_BLACKHOLE` | Попытка TCP-соединения зависает до таймаута (пакеты выбрасываются). |
| `TLS_SNI_FILTERING` | Cross-SNI тест: Соединение с "чистым" IP (напр., 1.1.1.1) с подставленным SNI целевого домена тоже блокируется. Классическая SNI-фильтрация. |
| `TLS_IP_SPECIFIC_BLOCK` | IP-специфичная блокировка: Cross-SNI тест проходит, но соединение с реальным IP домена таймаутится. Блокировка зависит от IP, а не только от SNI (характерно для YouTube в РФ). |
| `HTTP_STUB_PAGE` | TLS прошел, но HTTP-ответ содержит код 451 или текстовые маркеры ("доступ ограничен", "решению роскомнадзора"). |
| `PARTIAL_IP_BLOCK` | **Частичная блокировка IP**: часть IP-адресов из DNS-ответа работает, часть заблокирована. Типично для CDN и YouTube. |
| `THROTTLING` | Скорость загрузки значительно ниже эталонной (>10x замедление). |
| `DATA_LIMIT` | Соединение "зависает" после получения ~15–20 КБ данных (сигнатура ТСПУ). |
| `QUIC_UDP_BLOCKED` | Невозможность установить QUIC-соединение (UDP порт 443). |
| `QUIC_VERSION_BLOCKED` | Одна версия QUIC работает, другая блокируется. |

## 🔗 Интеграция с `dns_checker`

`site_checker` может работать автономно, но для максимальной эффективности вы можете передать ему экземпляр вашего `DNSChecker`. Это позволит переиспользовать настройки резолверов и использовать функцию `verify_resolver_identity` для детекции Transparent DNS Proxy.

```python
from lib.dns_checker import DNSChecker
from lib.site_checker import DetailedChecker, SiteCheckerConfig

async def main():
    dns_checker = DNSChecker(
        resolver_uris=["udp://8.8.8.8", "https://cloudflare-dns.com/dns-query"],
        concurrency=10,
    )
    config = SiteCheckerConfig.full()
    checker = DetailedChecker(config=config, dns_checker_instance=dns_checker)
    result = await checker.check_domain("example.com")
```

## ⚠️ Примечания и ограничения

- **Анализ TTL для RST-пакетов**: Точное определение поддельных RST-пакетов по TTL требует захвата сырых пакетов (`scapy`), что нуждается в правах `root` или `CAP_NET_RAW`. По умолчанию `capture_packets=False`, и библиотека использует эвристические методы.
- **Системный DNS**: Если прямой UDP-запрос к системному резолверу зависает, библиотека автоматически и бесшовно переключается на асинхронный `socket.getaddrinfo`.
- **Замедление (Throttling)**: Проверка замедления требует скачивания тестовых данных. Отключена в пресете `quick()` для экономии трафика и времени.
- **Косвенная диагностика**: Если все эталонные DoH/DoT заблокированы, библиотека использует косвенные признаки (bogon/stub IP) с пониженной уверенностью (0.5–0.8 вместо 0.95).
- **IP-специфичная блокировка**: Некоторые провайдеры блокируют не только по SNI, но и по IP-адресу. Библиотека различает эти случаи через пост-обработку вердиктов.
- **Частичная блокировка IP**: Библиотека автоматически проверяет все IP из DNS-ответа и выявляет случаи, когда часть IP работает, а часть заблокирована (типично для CDN и YouTube).

## 📄 Лицензия

MIT License. Свободно используйте, модифицируйте и распространяйте. Основано на методологиях открытых проектов мониторинга цензуры (OONI Probe, TSPU Checker).
