# lib/user_settings.py
"""
Единое хранилище пользовательских настроек в директории приложения (~/.config/dpi-tracker/settings.json)
и фабрика для сборки SiteCheckerConfig.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Dict, List

from .paths import get_app_dir
from .site_checker.config import SiteCheckerConfig

DEFAULT_USER_SETTINGS: Dict[str, Any] = {
    "resolvers": {
        "reference_resolvers": [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
            "https://dns.quad9.net/dns-query",
            "dot://1.1.1.1?sni=cloudflare-dns.com",
            "dot://9.9.9.9?sni=dns.quad9.net",
        ],
        "target_resolvers": [
            "udp://8.8.8.8",
            "udp://1.1.1.1",
        ],
        "per_resolver_timeout": 5.0,
        "fallback_to_indirect": True,
        "verify_resolver_identity": True,
        "check_ipv6": False,
    },
    "signatures": {
        "extra_stub_ips": [],
        "check_bogon_ips": True,
        "min_confidence": 0.6,
    },
    "network": {
        "dns_query": 3.0,
        "tcp_connect": 4.0,
        "tls_handshake": 5.0,
        "domain_quick": 12.0,
        "max_domains": 50,
        "cross_sni_enabled": True,
        "quic_enabled": True,
        "throttling_enabled": True,
        "capture_packets": False,
    },
    "presets": {
        # ── 1. Контроль: должны работать всегда ────────────────────────────
        # Если тут ERROR/TIMEOUT — проблема не в DPI, а в сканере/сети/прокси.
        # Проверять ПЕРВЫМ при любом расследовании.
        "Контроль (доступны)": [
            "ya.ru",
            "vk.com",
            "gosuslugi.ru",
            "sberbank.ru",
            "ozon.ru",
            "wildberries.ru",
            "avito.ru",
            "mail.ru",
            "kinopoisk.ru",
            "rutube.ru",
            "wikipedia.org",
            "cloudflare.com",
            "python.org",
            "example.com",
        ],

        # ── 2. Заблокированы/замедлены в РФ ────────────────────────────────
        # Разные механизмы: throttle (youtube, x), полный блок (instagram,
        # facebook, discord), DNS-spoofing (rutracker), реестр (linkedin),
        # гибрид (telegram). Хороший набор для демонстрации разных сигнатур.
        "Заблокированы и замедлены": [
            "youtube.com",
            "discord.com",
            "instagram.com",
            "x.com",
            "facebook.com",
            "telegram.org",
            "linkedin.com",
            "rutracker.org",
            "meduza.io",
            "bbc.com",
            "dw.com",
            "svoboda.org",
            "huggingface.co",
            "soundcloud.com",
            "signal.org",
            "protonmail.com",
            "torproject.org",
            "whatsapp.com",
            "threads.net",
            "medium.com",
        ],

        # ── 3. IT + DNS-инфраструктура ─────────────────────────────────────
        # IT: почти всё должно работать, кроме github (throttle).
        # DNS: проверка SNI/TLS на самих DoH/DoT-эндпоинтах — режут ли
        # именно DNS-домены. Это ключевая фича твоего трекера.
        "IT и DNS-инфраструктура": [
            "github.com",
            "gitlab.com",
            "pypi.org",
            "npmjs.com",
            "docker.com",
            "rust-lang.org",
            "golang.org",
            "dns.google",
            "cloudflare-dns.com",
            "dns.quad9.net",
            "dns.adguard-dns.com",
            "doh.opendns.com",
            "dns.mullvad.net",
            "dns.nextdns.io",
        ],
    },
}

def get_settings_path() -> Path:
    return get_app_dir() / "settings.json"

def _deep_merge(base: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in incoming.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out

def load_user_settings() -> Dict[str, Any]:
    """Читает settings.json из директории приложения, дополняя отсутствующие ключи дефолтами."""
    path = get_settings_path()
    if not path.exists():
        return copy.deepcopy(DEFAULT_USER_SETTINGS)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return _deep_merge(DEFAULT_USER_SETTINGS, raw)
    except Exception as err:
        print(f"⚠️ Ошибка чтения {path}: {err}", flush=True)
    return copy.deepcopy(DEFAULT_USER_SETTINGS)

def save_user_settings(data: Dict[str, Any]) -> None:
    """Атомарно сохраняет пользовательские настройки в settings.json."""
    path = get_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)

def get_domain_presets() -> Dict[str, List[str]]:
    settings = load_user_settings()
    presets = settings.get("presets", {})
    return presets if isinstance(presets, dict) else {}

def build_site_checker_config(
    mode: str = "quick",
    **extra_overrides: Any,
) -> SiteCheckerConfig:
    """Собирает SiteCheckerConfig с учётом сохранённых настроек пользователя."""
    s = load_user_settings()
    res_cfg = s["resolvers"]
    sig_cfg = s["signatures"]
    net_cfg = s["network"]

    ref_list = res_cfg.get("reference_resolvers") or [
        "https://cloudflare-dns.com/dns-query"
    ]

    overrides: Dict[str, Any] = {
        "min_confidence": float(sig_cfg.get("min_confidence", 0.6)),
        "timeouts": {
            "dns_query": float(net_cfg.get("dns_query", 3.0)),
            "tcp_connect": float(net_cfg.get("tcp_connect", 4.0)),
            "tls_handshake": float(net_cfg.get("tls_handshake", 5.0)),
            "domain_quick": float(net_cfg.get("domain_quick", 12.0)),
        },
        "concurrency": {
            "max_domains": int(net_cfg.get("max_domains", 50)),
        },
        "dns": {
            "target_resolvers": list(res_cfg.get("target_resolvers", [])),
            "reference_resolvers": list(ref_list),
            "check_ipv6": bool(res_cfg.get("check_ipv6", False)),
            "verify_resolver_identity": bool(res_cfg.get("verify_resolver_identity", True)),
        },
        "reference_dns": {
            "resolvers": list(ref_list),
            "per_resolver_timeout": float(res_cfg.get("per_resolver_timeout", 5.0)),
            "fallback_to_indirect": bool(res_cfg.get("fallback_to_indirect", True)),
        },
        "signatures": {
            "extra_stub_ips": set(sig_cfg.get("extra_stub_ips", [])),
            "check_bogon_ips": bool(sig_cfg.get("check_bogon_ips", True)),
        },
        "tcp": {
            "capture_packets": bool(net_cfg.get("capture_packets", False)),
        },
        "tls": {
            "cross_sni_enabled": bool(net_cfg.get("cross_sni_enabled", True)),
        },
    }

    if mode == "full":
        overrides["quic"] = {"enabled": bool(net_cfg.get("quic_enabled", True))}
        overrides["throttling"] = {"enabled": bool(net_cfg.get("throttling_enabled", True))}
        cfg = SiteCheckerConfig.full(**overrides)
    else:
        cfg = SiteCheckerConfig.quick(**overrides)

    if extra_overrides:
        cfg.apply(extra_overrides)
        cfg.validate()

    return cfg
