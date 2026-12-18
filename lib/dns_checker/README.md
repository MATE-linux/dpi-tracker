# 🛡️ dns_checker

Асинхронная библиотека для сбора сетевых фактов о DNS-резолверах: UDP, DoH (HTTP/2), DoT с pipelining. Не выносит вердиктов о блокировках — только возвращает структурированные `DNSResult`.

Библиотека разработана как **сборщик фактов** для `site_checker`. Она отвечает исключительно за сетевое взаимодействие: парсит URI, устанавливает соединения, обрабатывает таймауты и возвращает сырые результаты. Вся логика анализа и классификации блокировок живёт в `lib/site_checker/analyzers/`.

## ✨ Возможности

- 🚀 **Высокая производительность:** Полностью асинхронная архитектура (`asyncio`) с конкурентными запросами и **pipelining** для DoT (один TLS-сокет на множество запросов).
- 🔐 **HTTP/2 для DoH:** DoH-транспорт работает по HTTP/2 через ALPN (`httpx[http2]`), что обеспечивает мультиплексирование запросов и совместимость с резолверами, требующими h2 (например, `dns.quad9.net`).
- 🎯 **Умная конфигурация:** Простой URI-синтаксис для задания резолверов:
  - `udp://8.8.8.8`
  - `https://cloudflare-dns.com/dns-query`
  - `dot://1.1.1.1?sni=cloudflare-dns.com`
- 🕵️ **Детекция прозрачных прокси:** Встроенная функция `verify_resolver_identity` разоблачает подмену DNS-серверов провайдером (Transparent DNS Proxy) с помощью whoami-запросов.
- 🧩 **Модульная архитектура:** Чёткое разделение ответственности: ядро (`dns_checker`) только собирает сырые сетевые факты, а модуль анализа (`lib/site_checker/analyzers/`) выносит вердикты. Это позволяет легко адаптировать логику под любые задачи.

## 📦 Установка

```bash
pip install 'dnspython>=2.4.0' 'httpx[http2]>=0.27'
```

> **Примечание:** `httpx[http2]` обязателен — без него `dns.quad9.net/dns-query` отвечает `HTTP 505` (Quad9 не принимает DoH по HTTP/1.1). `aiohttp` больше не используется в DoH-транспорте; если он нужен другим модулям вашего проекта — оставьте его в зависимостях.

## 🚀 Быстрый старт

Минимальный пример, который проверяет домены и сразу выявляет подмену резолвера провайдером:

```python
import asyncio
from itertools import groupby
from dpi_tracker.lib.dns_checker import DNSChecker, verify_resolver_identity

async def main():
    domains = ["youtube.com", "meduza.io"]
    resolvers = [
        "udp://8.8.8.8",
        "https://cloudflare-dns.com/dns-query",
        "dot://1.1.1.1?sni=cloudflare-dns.com",
    ]

    # 1. Проверяем, не подменяет ли провайдер сам резолвер (Transparent Proxy)
    print("🔍 Проверка подлинности резолверов...")
    identity = await verify_resolver_identity("8.8.8.8")
    if not identity["is_genuine"]:
        print(f"⚠️ ВНИМАНИЕ: {identity['error']}")

    # 2. Запускаем массовую проверку
    print("\n🚀 Запуск сканирования...")
    async with DNSChecker(domains=domains, resolver_uris=resolvers, concurrency=20) as checker:
        results = await checker.check()

    # 3. Вывод результатов (группировка по доменам)
    results.sort(key=lambda x: x.domain)
    for domain, group in groupby(results, key=lambda x: x.domain):
        print(f"\n🔍 {domain}:")
        for res in group:
            status_icon = "✅" if res.status.value == "ok" else "❌"
            print(f"  {status_icon} [{res.status.value.upper()}] {res.resolver_uri}")
            if res.ips:
                print(f"      IPs: {', '.join(res.ips)}")
            if res.error_msg:
                print(f"      Error: {res.error_msg}")

if __name__ == "__main__":
    asyncio.run(main())
```

## 🏗️ Архитектура

Библиотека следует принципу **Separation of Concerns** (Разделение ответственности):

1. **`lib.dns_checker` (Сборщик фактов):**
   Отвечает исключительно за сетевое взаимодействие. Он парсит URI, устанавливает соединения (UDP, DoH по HTTP/2, DoT с pipelining), обрабатывает таймауты и возвращает структурированные объекты `DNSResult`. Он *не знает* о том, что такое «блокировка».
2. **`lib.site_checker.analyzers` (Мозг приложения):**
   Находится на уровне вашего приложения. Принимает плоский список `DNSResult`, сравнивает ответы целевых резолверов с эталонными (Reference), проверяет IP-адреса по базе известных заглушек (Stub IPs) и выносит итоговый вердикт.

## 📊 Статусы `DNSResult`

| Статус | Описание |
| :--- | :--- |
| `OK` | Резолвер вернул валидный ответ |
| `NXDOMAIN` | Домен не существует (RCODE = 3) |
| `TIMEOUT` | Резолвер не ответил за отведённое время |
| `ERROR` | Сетевая ошибка, HTTP 4xx/5xx, или ответ не является DNS-wire (`content-type` ≠ `application/dns-message`) |

> Полный список сигнатур блокировок (`DNS_BLOCK_SPOOFING_TO_STUB`, `DOH_TRANSPORT_BLOCKED`, `TCP_RST_INJECTION` и др.) — в `lib/site_checker/README.md`. `dns_checker` этих сигнатур не знает.

## 🛠️ Расширение функционала

Вы можете легко расширить библиотеку для ваших задач:
- Добавьте свои IP-адреса заглушек в словарь `KNOWN_STUB_IPS` в `lib/site_checker/analyzers/dns_analyzer.py`.
- Используйте модуль `verify_resolver_identity` для автоматической валидации любых UDP/TCP резолверов перед основным сканированием.
- Интегрируйте `DNSChecker` в графические интерфейсы (например, **Flet** или **PyQt**), так как он полностью асинхронен и поддерживает контекстные менеджеры (`async with`).

## 📚 Источники и вдохновение

Архитектура и логика детекции основаны на актуальных исследованиях эволюции инфраструктуры ТСПУ и методов обхода цензуры:
- Анализ эволюции блокировок от IP-фильтрации до DPI и ML-анализа.
- Методики обнаружения RST-инъекций и SNI-фильтрации.
- Практики проектов OONI Probe и открытых сканеров блокировок.

## 📄 Лицензия

MIT License. Свободно используйте, модифицируйте и распространяйте.
