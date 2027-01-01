import asyncio
import json
import flet as ft
import enum
from typing import Optional, Any
from ui.app_state import AppState
from lib.site_checker import DetailedChecker, SiteCheckerConfig, QuickStatus, BlockType
from lib.rkn_registry import RKNRegistry
from lib.geoip_helper import get_country_summary
from lib.user_settings import build_site_checker_config

# Цветовая схема для типов блокировок (Material 3)
# Ключи строго в ВЕРХНЕМ регистре для надёжного поиска!
BLOCK_TYPE_COLORS = {
    "DNS_BLOCK_SPOOFING_TO_STUB": ft.Colors.ORANGE,
    "DNS_BLOCK_SPOOFING": ft.Colors.ORANGE,
    "DNS_BLOCK_NXDOMAIN": ft.Colors.ORANGE,
    "DNS_BLOCK_REFUSED": ft.Colors.ORANGE,
    "DNS_BLOCK_DROP": ft.Colors.ORANGE,
    "DNS_DOH_DOT_BLOCKED": ft.Colors.PINK,
    "DOMAIN_NONEXISTENT": ft.Colors.GREY_500,
    "TCP_RST_INJECTION": ft.Colors.RED,
    "TCP_RST_SNI": ft.Colors.RED,
    "TCP_SILENT_DROP": ft.Colors.RED,
    "IP_BLACKHOLE": ft.Colors.RED,
    "TLS_SNI_FILTERING": ft.Colors.RED,
    "TLS_IP_SPECIFIC_BLOCK": ft.Colors.RED,
    "TLS_HANDSHAKE_TIMEOUT": ft.Colors.RED,
    "HTTP_STUB_PAGE": ft.Colors.ORANGE,
    "ECH_BLOCKED": ft.Colors.PURPLE,
    "VPN_OPENVPN_BLOCKED": ft.Colors.DEEP_PURPLE,
    "VPN_WIREGUARD_BLOCKED": ft.Colors.DEEP_PURPLE,
    "QUIC_UDP_BLOCKED": ft.Colors.PURPLE,
    "QUIC_SNI_BLOCKED": ft.Colors.PURPLE,
    "QUIC_VERSION_BLOCKED": ft.Colors.PURPLE,
    "THROTTLING": ft.Colors.AMBER,
    "DATA_LIMIT": ft.Colors.AMBER,
    "PARTIAL_IP_BLOCK": ft.Colors.ORANGE,
    "NO_BLOCK": ft.Colors.GREEN,
    "UNKNOWN": ft.Colors.GREY_500,
}

# Русскоязычные описания
BLOCK_TYPE_LABELS = {
    "DNS_BLOCK_SPOOFING_TO_STUB": "DNS-спуфинг на IP-заглушку",
    "DNS_BLOCK_SPOOFING": "DNS-спуфинг (подмена ответа)",
    "DNS_BLOCK_NXDOMAIN": "DNS вернул NXDOMAIN",
    "DNS_BLOCK_REFUSED": "DNS вернул REFUSED/SERVFAIL",
    "DNS_BLOCK_DROP": "DNS-запрос потерян (drop)",
    "DNS_DOH_DOT_BLOCKED": "Все эталонные DoH/DoT заблокированы",
    "DOMAIN_NONEXISTENT": "Домен не существует",
    "TCP_RST_INJECTION": "RST-инъекция (поддельный сброс)",
    "TCP_RST_SNI": "RST после SNI-анализа",
    "TCP_SILENT_DROP": "Молчаливый дроп TCP-пакетов",
    "IP_BLACKHOLE": "IP заблокирован (blackhole)",
    "TLS_SNI_FILTERING": "SNI-фильтрация (DPI)",
    "TLS_IP_SPECIFIC_BLOCK": "IP-специфичная блокировка",
    "TLS_HANDSHAKE_TIMEOUT": "TLS handshake таймаут",
    "HTTP_STUB_PAGE": "Блокирующая HTTP-страница",
    "ECH_BLOCKED": "ECH (Encrypted Client Hello) заблокирован",
    "VPN_OPENVPN_BLOCKED": "OpenVPN заблокирован",
    "VPN_WIREGUARD_BLOCKED": "WireGuard заблокирован",
    "QUIC_UDP_BLOCKED": "QUIC (UDP 443) заблокирован",
    "QUIC_SNI_BLOCKED": "QUIC заблокирован по SNI",
    "QUIC_VERSION_BLOCKED": "QUIC заблокирован по версии",
    "THROTTLING": "Замедление трафика",
    "DATA_LIMIT": "Обрыв после ~15–20 КБ данных",
    "PARTIAL_IP_BLOCK": "Частичная блокировка IP (часть адресов работает, часть нет)",
    "registry": "Единый реестр РКН",
    "NO_BLOCK": "Блокировок не обнаружено",
    "UNKNOWN": "Неизвестный тип блокировки",
}


class SingleCheckScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.registry = getattr(state, "rkn_registry", None) or RKNRegistry()
        self.domain_input = ft.TextField(
            label="Домен",
            hint_text="example.com",
            expand=True,
            on_submit=self._on_check,
        )
        self.check_button = ft.Button(
            content="Проверить",
            icon=ft.Icons.SEARCH,
            on_click=self._on_check,
        )
        self.progress = ft.ProgressRing(width=20, height=20, stroke_width=2)
        self.progress_text = ft.Text("Выполняется проверка...", size=14, italic=True)
        self._progress_row = ft.Row(
            [self.progress, self.progress_text],
            visible=False,
            spacing=10,
        )
        self.result_container = ft.Container()
        self._is_checking = False

    def build(self):
        return ft.Column(
            [
                ft.Text("Проверка домена", size=28, weight=ft.FontWeight.BOLD),
                ft.Text(
                    "Глубокая диагностика: DNS → TCP → TLS/SNI → QUIC",
                    size=14,
                    color=ft.Colors.GREY_500,
                ),
                ft.Divider(),
                # ВАЖНО: БЕЗ wrap=True, т.к. у domain_input стоит expand=True
                ft.Row([self.domain_input, self.check_button], spacing=10),
                self._progress_row,
                ft.Divider(),
                self.result_container,
            ],
            spacing=20,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    async def _on_check(self, e):
        if self._is_checking:
            return
        domain = self.domain_input.value.strip().lower()
        if not domain:
            self._show_error("Введите домен для проверки")
            return
        for prefix in ["https://", "http://", "www."]:
            if domain.startswith(prefix):
                domain = domain[len(prefix):]
        if "/" in domain:
            domain = domain.split("/")[0]
        self.domain_input.value = domain
        self._set_loading(True)
        self.result_container.content = None
        self.page.update()
        try:
            config = build_site_checker_config(mode="full")
            checker = DetailedChecker(config=config)
            result = await checker.check_domain(domain)
            registry_data = None
            if getattr(self.registry, "enabled", True):
                try:
                    registry_data = await self.registry.check_domain(domain)
                except Exception as reg_err:
                    print(f"⚠️ Реестр РКН недоступен: {type(reg_err).__name__}: {reg_err}")
            self._render_result(domain, result, registry_data)
        except Exception as err:
            self._show_error(f"Ошибка проверки: {type(err).__name__}: {err}")
        finally:
            self._set_loading(False)
            self.page.update()

    def _set_loading(self, is_loading: bool):
        self._is_checking = is_loading
        self.check_button.disabled = is_loading
        self.domain_input.disabled = is_loading
        self._progress_row.visible = is_loading

    def _normalize_block_type(self, raw: Any) -> str:
        """Приводит block_type к ВЕРХНЕМУ регистру для поиска в словарях."""
        if hasattr(raw, "value"):
            return str(raw.value).upper()
        return str(raw).upper()

    def _group_blocks_for_summary(self, blocks: list, root_domain: str) -> list[dict]:
        """Схлопывает одинаковые вердикты по (block_type, tested_domain)."""
        grouped: dict[tuple[str, str], dict] = {}
        for block in blocks:
            bt_upper = self._normalize_block_type(block.block_type)
            raw_bt = (
                block.block_type.value
                if hasattr(block.block_type, "value")
                else str(block.block_type)
            )
            details = getattr(block, "details", {}) or {}
            tested_domain = details.get("tested_domain") or details.get("domain") or root_domain
            confidence = getattr(block, "confidence", 0.0) or 0.0
            ip = details.get("ip")
            key = (bt_upper, tested_domain)
            if key not in grouped:
                grouped[key] = {
                    "bt_upper": bt_upper,
                    "raw_bt": raw_bt,
                    "tested_domain": tested_domain,
                    "confidence": confidence,
                    "details": dict(details),
                    "ips": [ip] if ip else list(),
                }
            else:
                entry = grouped[key]
                if confidence > entry["confidence"]:
                    entry["confidence"] = confidence
                if ip and ip not in entry["ips"]:
                    entry["ips"].append(ip)
                if not entry["details"].get("diagnosis") and details.get("diagnosis"):
                    entry["details"]["diagnosis"] = details["diagnosis"]
        return list(grouped.values())

    def _render_result(self, domain: str, result, registry_data: Optional[dict] = None):
        # Безопасное определение ширины с фолбэком на компактный режим
        w = self.page.width or getattr(getattr(self.page, "window", None), "width", None) or 400
        is_narrow = w < 760

        status = result.quick_status
        if status == QuickStatus.ACCESSIBLE:
            icon, status_text, status_color = ft.Icons.CHECK_CIRCLE, "✅ Доступен", ft.Colors.GREEN
        elif status == QuickStatus.BLOCKED:
            icon, status_text, status_color = ft.Icons.BLOCK, "❌ Заблокирован", ft.Colors.RED
        elif status == QuickStatus.PARTIALLY_BLOCKED:
            icon, status_text, status_color = ft.Icons.WARNING_AMBER, "⚠️ Частично заблокирован", ft.Colors.ORANGE
        elif status == QuickStatus.ERROR:
            icon, status_text, status_color = ft.Icons.ERROR_OUTLINE, "⚠️ Ошибка проверки", ft.Colors.ORANGE
        elif status == QuickStatus.UNKNOWN:
            icon, status_text, status_color = ft.Icons.HELP_OUTLINE, "❓ Статус неизвестен", ft.Colors.GREY_500
        else:
            icon, status_text, status_color = ft.Icons.QUESTION_MARK, f"⚠️ {getattr(status, 'value', str(status))}", ft.Colors.GREY_500

        # === Определяем страну назначения ===
        working_ips = getattr(result, "working_ips", []) or []
        blocked_ips = getattr(result, "blocked_ips", []) or []
        target_ips = working_ips if working_ips else blocked_ips
        country_display = get_country_summary(target_ips)
        primary_ip = target_ips[0] if target_ips else ""

        # === Сборка шапки main_card: адаптивно под ширину ===
        if is_narrow:
            # Узкий экран (<760px): шапка в две строки
            header_top = ft.Row(
                [
                    ft.Icon(icon, size=40, color=status_color),
                    ft.Column(
                        [
                            ft.Text(domain, size=20, weight=ft.FontWeight.BOLD),
                            ft.Text(
                                status_text,
                                size=15,
                                color=status_color,
                                weight=ft.FontWeight.W_500,
                            ),
                        ],
                        spacing=2,
                        expand=True,  # OK: родительский Row НЕ имеет wrap=True
                    ),
                ],
                spacing=12,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                # строго БЕЗ wrap=True
            )
            # Плашка маршрута вертикальным Column на всю ширину карточки
            route_lines = [ft.Text(f"Маршрут: {country_display}", size=13, weight=ft.FontWeight.W_600)]
            if primary_ip:
                route_lines.append(
                    ft.Text(
                        primary_ip,
                        size=12,
                        font_family="monospace",
                        color=ft.Colors.GREY_500,
                    )
                )
            header_route = ft.Container(
                content=ft.Column(route_lines, spacing=2),
                padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                bgcolor=ft.Colors.SURFACE_CONTAINER,
                border_radius=6,
                width=float("inf"),  # Занимает всю доступную ширину
            )
            header_controls = [header_top, header_route]
        else:
            # Широкий экран (>=760px): двухколоночная шапка
            route_controls = [
                ft.Text("Маршрут:", size=11, color=ft.Colors.GREY_500, text_align=ft.TextAlign.RIGHT),
                ft.Text(country_display, size=15, weight=ft.FontWeight.W_600, text_align=ft.TextAlign.RIGHT),
            ]
            if primary_ip:
                route_controls.append(
                    ft.Text(
                        primary_ip,
                        size=11,
                        font_family="monospace",
                        color=ft.Colors.GREY_500,
                        text_align=ft.TextAlign.RIGHT,
                    )
                )
            header_controls = [
                ft.Row(
                    [
                        ft.Icon(icon, size=48, color=status_color),
                        ft.Column(
                            [
                                ft.Text(domain, size=24, weight=ft.FontWeight.BOLD),
                                ft.Text(status_text, size=16, color=status_color, weight=ft.FontWeight.W_500),
                            ],
                            spacing=4,
                            expand=True,  # Левая колонка растягивается, выталкивая правый блок вправо
                        ),
                        # Убрана распорка ft.Container(expand=True) — теперь expand=True у левой колонки
                        ft.Column(
                            route_controls,
                            horizontal_alignment=ft.CrossAxisAlignment.END,
                            spacing=2,
                        ),
                    ],
                    spacing=20,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                )
            ]

        main_card = ft.Container(
            content=ft.Column(
                header_controls + [ft.Divider()],
                spacing=15,
            ),
            padding=20,
            border=ft.Border.all(1, ft.Colors.OUTLINE),
            border_radius=10,
        )

        # === Multi-IP Analysis секция ===
        per_ip_results = getattr(result, "per_ip_results", {}) or {}
        if working_ips or blocked_ips:
            ip_summary_items = []
            if working_ips:
                if is_narrow:
                    # Узкий экран: заголовок + список IP отдельной строкой
                    ip_summary_items.append(
                        ft.Column(
                            [
                                ft.Row(
                                    [
                                        ft.Icon(ft.Icons.CHECK_CIRCLE, size=16, color=ft.Colors.GREEN),
                                        ft.Text(f"Работают ({len(working_ips)}):", size=13, weight=ft.FontWeight.W_500),
                                    ],
                                    spacing=8,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                ft.Text(
                                    ", ".join(working_ips),
                                    size=12,
                                    font_family="monospace",
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                    selectable=True,
                                ),
                            ],
                            spacing=4,
                        )
                    )
                else:
                    ip_summary_items.append(
                        ft.Row(
                            [
                                ft.Icon(ft.Icons.CHECK_CIRCLE, size=16, color=ft.Colors.GREEN),
                                ft.Text(f"Работают ({len(working_ips)}):", size=13, weight=ft.FontWeight.W_500),
                                ft.Text(
                                    ", ".join(working_ips),
                                    size=12,
                                    font_family="monospace",
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                    expand=True,
                                    selectable=True,
                                ),
                            ],
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        )
                    )
            if blocked_ips:
                if is_narrow:
                    ip_summary_items.append(
                        ft.Column(
                            [
                                ft.Row(
                                    [
                                        ft.Icon(ft.Icons.BLOCK, size=16, color=ft.Colors.RED),
                                        ft.Text(f"Заблокированы ({len(blocked_ips)}):", size=13, weight=ft.FontWeight.W_500),
                                    ],
                                    spacing=8,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                ),
                                ft.Text(
                                    ", ".join(blocked_ips),
                                    size=12,
                                    font_family="monospace",
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                    selectable=True,
                                ),
                            ],
                            spacing=4,
                        )
                    )
                else:
                    ip_summary_items.append(
                        ft.Row(
                            [
                                ft.Icon(ft.Icons.BLOCK, size=16, color=ft.Colors.RED),
                                ft.Text(f"Заблокированы ({len(blocked_ips)}):", size=13, weight=ft.FontWeight.W_500),
                                ft.Text(
                                    ", ".join(blocked_ips),
                                    size=12,
                                    font_family="monospace",
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                    expand=True,
                                    selectable=True,
                                ),
                            ],
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                        )
                    )
            if ip_summary_items:
                ip_summary_card = ft.Container(
                    content=ft.Column(ip_summary_items, spacing=8),
                    padding=12,
                    bgcolor=ft.Colors.SURFACE_CONTAINER,
                    border_radius=6,
                    margin=ft.Margin.only(bottom=10),
                )
                main_card.content.controls.append(ip_summary_card)

        # === Блок реестра РКН ===
        if registry_data and registry_data.get("in_registry"):
            src = getattr(self.registry, "last_source_url", None)
            source_text = RKNRegistry._short_source(src) if src else "локальная база"
            badge_lines = [
                ft.Row(
                    [
                        ft.Icon(ft.Icons.GAVEL, size=20, color=ft.Colors.ORANGE),
                        ft.Text("В реестре РКН", size=14, weight=ft.FontWeight.W_500),
                        ft.Container(expand=True),  # Row без wrap — OK
                        ft.Text(source_text, size=12, color=ft.Colors.GREY_500),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                )
            ]
            block_type_val = (registry_data.get("block_type") or "").strip().upper()
            block_label = BLOCK_TYPE_LABELS.get(block_type_val, registry_data.get("block_type")) if block_type_val and block_type_val != "UNKNOWN" else None
            sub_parts = []
            if block_label:
                sub_parts.append(block_label)
            reason = registry_data.get("reason")
            if reason and reason != "Причина не указана":
                sub_parts.append(reason)
            if registry_data.get("wildcard"):
                sub_parts.append(f"запись «{registry_data.get('domain', '')}»: закрыт и сам домен, и все поддомены")
            elif registry_data.get("domain") and registry_data.get("domain") != domain:
                sub_parts.append(f"запись реестра: {registry_data.get('domain')}")
            if sub_parts:
                badge_lines.append(ft.Text(" · ".join(sub_parts), size=12, color=ft.Colors.GREY_500))
            reg_meta = []
            appear = RKNRegistry._fmt_date(registry_data.get("appear_date"))
            if appear:
                reg_meta.append(f"Внесён: {appear}")
            decision = RKNRegistry._fmt_date(registry_data.get("decision_date"))
            number = (registry_data.get("decision_number") or "").strip()
            if number and decision:
                reg_meta.append(f"Решение №{number} от {decision}")
            elif number:
                reg_meta.append(f"Решение №{number}")
            elif decision:
                reg_meta.append(f"Решение от {decision}")
            if reg_meta:
                badge_lines.append(ft.Text(" · ".join(reg_meta), size=12, color=ft.Colors.GREY_500, max_lines=2))
            elif not bool(getattr(self.registry, "has_decision_meta", False)):
                badge_lines.append(ft.Text("Даты внесения и № решения появятся после пересборки дампа схемы v2", size=11, color=ft.Colors.GREY_600, italic=True))
            ips = registry_data.get("ips") or []
            if ips:
                badge_lines.append(ft.Text("IP реестра: " + ", ".join(ips[:4]), size=12, font_family="monospace", color=ft.Colors.GREY_500))
            for url in (registry_data.get("urls") or [])[:2]:
                shown = url if len(url) <= 100 else url[:100] + "…"
                badge_lines.append(ft.Text(f"Запрещённая страница: {shown}", size=12, color=ft.Colors.GREY_700, selectable=True, max_lines=2))
            registry_badge = ft.Container(
                content=ft.Column(badge_lines, spacing=4),
                padding=ft.Padding.symmetric(horizontal=12, vertical=8),
                bgcolor=ft.Colors.SURFACE_CONTAINER,
                border_radius=6,
                margin=ft.Margin.only(bottom=10),
            )
            main_card.content.controls.append(registry_badge)

        # === Обнаруженные аномалии ===
        if result.block_types:
            main_card.content.controls.append(ft.Text("Обнаруженные аномалии:", size=16, weight=ft.FontWeight.W_500))
            blocks_column = ft.Column(spacing=12)
            grouped_blocks = self._group_blocks_for_summary(result.block_types, domain)
            for group in grouped_blocks:
                bt_upper = group["bt_upper"]
                raw_bt = group["raw_bt"]
                tested_domain = group["tested_domain"]
                confidence = group["confidence"]
                details = group["details"]
                ips = group["ips"]
                color = BLOCK_TYPE_COLORS.get(bt_upper, ft.Colors.GREY_500)
                label = BLOCK_TYPE_LABELS.get(bt_upper, raw_bt)
                domain_badge = None
                if tested_domain and tested_domain != domain:
                    domain_badge = ft.Container(
                        content=ft.Text(tested_domain, size=12, weight=ft.FontWeight.W_500, color=ft.Colors.ON_SURFACE_VARIANT),
                        padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                        bgcolor=ft.Colors.SURFACE_CONTAINER,
                        border_radius=4,
                    )
                indirect_badge = None
                if confidence < 0.9:
                    indirect_badge = ft.Container(
                        content=ft.Row([ft.Icon(ft.Icons.INFO_OUTLINE, size=14, color=ft.Colors.AMBER), ft.Text("Косвенная диагностика", size=11, color=ft.Colors.AMBER)], spacing=4, vertical_alignment=ft.CrossAxisAlignment.CENTER),
                        padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                        bgcolor=ft.Colors.SURFACE_CONTAINER,
                        border_radius=4,
                    )
                diagnosis_text = ft.Text(details.get("diagnosis"), size=13, italic=True, color=ft.Colors.GREY_500) if details.get("diagnosis") else None
                timing_row = None
                if self.state.is_engineering_mode:
                    baseline_ms = details.get("baseline_handshake_ms")
                    target_ms = details.get("target_handshake_ms")
                    if baseline_ms is not None or target_ms is not None:
                        baseline_str = f"{baseline_ms:.1f}ms" if baseline_ms is not None else "—"
                        target_str = f"{target_ms:.1f}ms" if target_ms is not None else "timeout"
                        timing_row = ft.Text(f"Baseline: {baseline_str} | Target: {target_str}", size=12, font_family="monospace", color=ft.Colors.GREY_500)
                confidence_bar = self._build_confidence_bar(confidence, color)

                # Собираем элементы заголовка аномалии.
                # ВАЖНО: НЕ добавляем ft.Container(expand=True), т.к. ниже Row будет с wrap=True.
                row_items = [
                    ft.Icon(ft.Icons.WARNING_AMBER_ROUNDED, color=color, size=24),
                    ft.Text(label, size=16, weight=ft.FontWeight.W_500),
                ]
                if domain_badge:
                    row_items.append(domain_badge)
                if indirect_badge:
                    row_items.append(indirect_badge)
                if ips:
                    ip_count_text = f"{len(ips)} IP" if len(ips) > 1 else ips[0]
                    row_items.append(
                        ft.Container(
                            content=ft.Text(ip_count_text, size=12, font_family="monospace", color=ft.Colors.ON_SURFACE_VARIANT),
                            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                            bgcolor=ft.Colors.SURFACE_CONTAINER,
                            border_radius=4,
                        )
                    )
                # Процент уверенности — в конце, без распорки
                row_items.append(ft.Text(f"{confidence:.0%}", size=14, color=ft.Colors.GREY_500))

                block_content = [
                    ft.Row(
                        row_items,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=8,
                        wrap=True,  # Перенос бейджей на узких экранах
                    )
                ]
                if diagnosis_text:
                    block_content.append(diagnosis_text)
                if timing_row:
                    block_content.append(timing_row)
                block_content.append(confidence_bar)
                block_card = ft.Container(content=ft.Column(block_content, spacing=8), padding=15, border=ft.Border.all(1, color), border_radius=8)
                blocks_column.controls.append(block_card)
            main_card.content.controls.append(blocks_column)

        # === Per-IP детализация (инженерный режим) ===
        if per_ip_results and self.state.is_engineering_mode:
            per_ip_section = self._build_per_ip_section(per_ip_results)
            if per_ip_section:
                main_card.content.controls.append(per_ip_section)

        if self.state.is_engineering_mode:
            engineering_section = self._build_engineering_section(domain, result)
            main_card.content.controls.append(engineering_section)

        self.result_container.content = main_card

    def _build_per_ip_section(self, per_ip_results: dict) -> Optional[ft.Control]:
        if not per_ip_results:
            return None
        ip_cards = []
        for ip, per_ip in per_ip_results.items():
            is_working = getattr(per_ip, "is_working", False)
            status_icon = ft.Icons.CHECK_CIRCLE if is_working else ft.Icons.BLOCK
            status_color = ft.Colors.GREEN if is_working else ft.Colors.RED
            details_items = []
            for proto in ["tcp", "tls", "quic"]:
                proto_result = getattr(per_ip, proto, None)
                if proto_result:
                    bt_upper = self._normalize_block_type(getattr(proto_result, "block_type", None))
                    raw_bt = proto_result.block_type.value if hasattr(proto_result.block_type, "value") else str(proto_result.block_type)
                    label = BLOCK_TYPE_LABELS.get(bt_upper, raw_bt)
                    details_items.append(ft.Text(f"{proto.upper()}: {label}", size=11, color=ft.Colors.ON_SURFACE_VARIANT))
            ip_card = ft.Container(
                content=ft.Column(
                    [
                        ft.Row(
                            [
                                ft.Icon(status_icon, size=18, color=status_color),
                                ft.Text(ip, size=13, weight=ft.FontWeight.W_500, font_family="monospace"),
                            ],
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                        *details_items,
                    ],
                    spacing=4,
                ),
                padding=10,
                border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                border_radius=6,
            )
            ip_cards.append(ip_card)
        return ft.ExpansionTile(
            title=ft.Row(
                [
                    ft.Icon(ft.Icons.LAN, size=18),
                    ft.Text(f"Детализация по IP ({len(per_ip_results)})", size=13, weight=ft.FontWeight.W_500),
                ],
                spacing=6,
            ),
            expanded=False,
            maintain_state=True,
            controls=[ft.Container(content=ft.Column(ip_cards, spacing=6), padding=10)],
        )

    def _build_confidence_bar(self, confidence: float, color: str) -> ft.Control:
        return ft.Container(
            content=ft.Stack([
                ft.Container(bgcolor=ft.Colors.SURFACE_CONTAINER, border_radius=4, height=8, expand=True),
                ft.Container(bgcolor=color, border_radius=4, height=8, width=f"{confidence * 100}%"),
            ]),
            height=8, border_radius=4,
        )

    def _build_engineering_section(self, domain: str, result) -> ft.Control:
        sections: list[ft.Control] = []
        timing = self._build_timing_summary(result)
        if timing is not None:
            sections.append(timing)
        for title, attr in [("DNS", "dns_results"), ("TCP", "tcp_results"), ("TLS", "tls_results"), ("QUIC", "quic_results")]:
            stage = getattr(result, attr, None)
            if not stage:
                continue
            text = self._format_level_generic(stage)
            if not text:
                continue
            sections.append(ft.ExpansionTile(
                title=ft.Row([ft.Icon(ft.Icons.LAYERS, size=18), ft.Text(title, size=13, weight=ft.FontWeight.W_500)], spacing=6),
                expanded=False, maintain_state=True,
                controls=[ft.Container(content=ft.Text(text, size=11, font_family="monospace", selectable=True), padding=ft.Padding.symmetric(horizontal=10, vertical=8), bgcolor=ft.Colors.SURFACE_CONTAINER, border_radius=6)]
            ))
        if getattr(result, "block_types", None):
            blocks_view = self._build_block_details(result.block_types)
            if blocks_view is not None:
                sections.append(blocks_view)
        raw_json = ""
        try:
            raw_data = self._result_to_dict(result)
            raw_json = json.dumps(raw_data, indent=2, ensure_ascii=False, default=str)
        except Exception as err:
            raw_json = f"Ошибка сериализации: {err}"

        # Заголовок «JSON-дамп» — компактный, без распорки,
        # чтобы иконка копирования не уезжала за край на 360px.
        sections.append(ft.ExpansionTile(
            title=ft.Row(
                [
                    ft.Icon(ft.Icons.DATA_OBJECT, size=18),
                    ft.Text("JSON-дамп", size=13, weight=ft.FontWeight.W_500),
                    ft.IconButton(
                        icon=ft.Icons.COPY,
                        icon_size=16,
                        tooltip="Скопировать JSON",
                        on_click=lambda e: self.page.run_task(self._copy_to_clipboard, raw_json),
                    ),
                ],
                spacing=6,
            ),
            expanded=False,
            maintain_state=True,
            controls=[ft.Container(content=ft.Text(raw_json, size=11, font_family="monospace", selectable=True, no_wrap=False), padding=10, bgcolor=ft.Colors.SURFACE_CONTAINER, border_radius=6)]
        ))

        # Главный заголовок «Инженерные данные»
        return ft.ExpansionTile(
            title=ft.Row(
                [
                    ft.Icon(ft.Icons.CODE, size=20),
                    ft.Text("Инженерные данные", size=14, weight=ft.FontWeight.W_500),
                    ft.IconButton(
                        icon=ft.Icons.COPY_ALL,
                        icon_size=18,
                        tooltip="Скопировать полный отчёт",
                        on_click=lambda e: self.page.run_task(self._copy_to_clipboard, raw_json),
                    ),
                ],
                spacing=6,
            ),
            expanded=self.state.is_engineering_mode,
            maintain_state=True,
            controls=[ft.Column(sections, spacing=6)],
        )

    def _build_timing_summary(self, result) -> Optional[ft.Control]:
        rows: list[tuple[str, float]] = []
        elapsed = getattr(result, "elapsed_ms", None)
        if elapsed is not None:
            rows.append(("check_domain", float(elapsed)))
        for attr, label in [("dns_results", "DNS"), ("tcp_results", "TCP"), ("tls_results", "TLS"), ("quic_results", "QUIC")]:
            stage = getattr(result, attr, None)
            if not stage:
                continue
            if isinstance(stage, dict):
                details = stage.get("details", {}) or {}
                ms = details.get("elapsed_ms") or details.get("avg_handshake_ms")
                if ms is not None:
                    rows.append((label, float(ms)))
            else:
                ms = getattr(stage, "elapsed_ms", None)
                if ms is not None:
                    rows.append((label, float(ms)))
        if not rows:
            return None
        text = "\n".join(f"{label:<14}{ms:>9.1f} ms" for label, ms in rows)
        return ft.Container(content=ft.Column([ft.Text("Тайминги", size=13, weight=ft.FontWeight.W_500), ft.Text(text, size=12, font_family="monospace", selectable=True)], spacing=4), padding=10, bgcolor=ft.Colors.SURFACE_CONTAINER, border_radius=6)

    def _format_level_generic(self, obj) -> str:
        fields: dict[str, Any] = {}
        if isinstance(obj, dict):
            fields = obj
        else:
            try:
                fields = dict(vars(obj))
            except TypeError:
                for name in dir(obj):
                    if not name.startswith("_"):
                        try:
                            fields[name] = getattr(obj, name)
                        except Exception:
                            continue
        lines = [f"{key}: {self._pretty_value(val)}" for key, val in fields.items() if not key.startswith("_") and not callable(val) and self._pretty_value(val)]
        return "\n".join(lines)

    def _pretty_value(self, val, max_len: int = 240) -> str:
        if val is None:
            return ""
        if isinstance(val, bool):
            return "true" if val else "false"
        if isinstance(val, float):
            return f"{val:.2f}"
        if isinstance(val, (list, tuple, set)):
            s = "[" + ", ".join(self._pretty_value(x, max_len) for x in val) + "]"
            return s if len(s) <= max_len else s[: max_len - 1] + "…]"
        if isinstance(val, dict):
            try:
                s = json.dumps(val, ensure_ascii=False, default=str)
            except Exception:
                s = str(val)
            return s if len(s) <= max_len else s[: max_len - 1] + "…"
        s = str(val)
        return s if len(s) <= max_len else s[: max_len - 1] + "…"

    def _build_block_details(self, blocks) -> Optional[ft.Control]:
        cards = []
        priority = ["diagnosis", "tested_domain", "baseline_handshake_ms", "target_handshake_ms", "baseline_ms", "target_ms", "http_status", "http_snippet", "resolver", "resolver_uri", "target_ip", "reference_ip", "error", "ip"]
        for i, block in enumerate(blocks, 1):
            raw_bt = block.block_type.value if hasattr(block.block_type, "value") else str(block.block_type)
            bt_upper = raw_bt.upper()
            label = BLOCK_TYPE_LABELS.get(bt_upper, raw_bt)
            color = BLOCK_TYPE_COLORS.get(bt_upper, ft.Colors.GREY_500)
            confidence = getattr(block, "confidence", 0.0) or 0.0
            details = getattr(block, "details", {}) or {}
            ordered = [k for k in priority if k in details and details[k] not in (None, "", [], {})]
            ordered += [k for k in details.keys() if k not in ordered and details[k] not in (None, "", [], {})]
            body = "\n".join(f"{k}: {self._pretty_value(details[k])}" for k in ordered) if ordered else "(details пуст)"
            # Заголовок карточки без expand=True, чтобы иконка/процент не уезжали на узких экранах
            cards.append(ft.Container(
                content=ft.Column([
                    ft.Row([
                        ft.Icon(ft.Icons.BUG_REPORT, color=color, size=18),
                        ft.Text(f"{i}. {label}", size=13, weight=ft.FontWeight.W_500),
                        ft.Text(f"{confidence:.0%}", size=12, color=ft.Colors.GREY_500),
                        ft.Text(f"({raw_bt})", size=11, font_family="monospace", color=ft.Colors.GREY_500),
                    ], spacing=8, vertical_alignment=ft.CrossAxisAlignment.CENTER, wrap=True),
                    ft.Text(body, size=11, font_family="monospace", selectable=True)
                ], spacing=6),
                padding=10, border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT), border_radius=6
            ))
        if not cards:
            return None
        return ft.Container(content=ft.Column([ft.Text("Детали блокировок (raw details)", size=13, weight=ft.FontWeight.W_500), *cards], spacing=8), padding=ft.Padding.symmetric(horizontal=10, vertical=8), bgcolor=ft.Colors.SURFACE_CONTAINER, border_radius=6)

    async def _copy_to_clipboard(self, text: str):
        payload = text or ""
        success = False
        try:
            await ft.Clipboard().set(payload)
            success = True
        except Exception:
            if hasattr(self.page, "set_clipboard"):
                try:
                    res = self.page.set_clipboard(payload)
                    if asyncio.iscoroutine(res):
                        await res
                    success = True
                except Exception:
                    pass
        snack = ft.SnackBar(
            content=ft.Text(
                "✅ Текст скопирован в буфер обмена"
                if success
                else "❌ Не удалось скопировать текст"
            ),
            bgcolor=(
                ft.Colors.SURFACE_CONTAINER_HIGHEST
                if success
                else ft.Colors.ERROR_CONTAINER
            ),
        )
        if hasattr(self.page, "show_dialog"):
            self.page.show_dialog(snack)
        elif hasattr(self.page, "open"):
            self.page.open(snack)

    def _result_to_dict(self, result) -> dict:
        def serialize(obj):
            if obj is None:
                return None
            if isinstance(obj, enum.Enum):
                return obj.value
            if isinstance(obj, bool):
                return obj
            if isinstance(obj, (str, int, float)):
                return obj
            if isinstance(obj, (list, tuple, set)):
                return [serialize(x) for x in obj]
            if isinstance(obj, dict):
                return {str(k): serialize(v) for k, v in obj.items()}
            out = {}
            try:
                for k, v in vars(obj).items():
                    if not k.startswith("_") and not callable(v):
                        out[k] = serialize(v)
            except TypeError:
                return str(obj)
            return out or str(obj)
        data = serialize(result)
        return data if isinstance(data, dict) else {"result": data}

    def _show_error(self, message: str):
        self.result_container.content = ft.Container(
            content=ft.Row([ft.Icon(ft.Icons.ERROR_OUTLINE, color=ft.Colors.RED, size=24), ft.Text(message, color=ft.Colors.RED)], spacing=10),
            padding=15, border=ft.Border.all(1, ft.Colors.RED), border_radius=8,
        )
