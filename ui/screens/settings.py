import asyncio
import ipaddress
from typing import Any, Dict, List, Optional
import flet as ft
from lib import geoip_helper
from lib.geoip_updater import download_geoip_db, get_local_db_info, is_db_stale
from lib.paths import get_app_dir
from lib.user_settings import (
    DEFAULT_USER_SETTINGS,
    load_user_settings,
    save_user_settings,
)
from ui.app_state import AppState

try:
    from lib.rkn_registry import RKNRegistry
except Exception:
    RKNRegistry = None


def _get_page_width(page: ft.Page) -> float:
    """Безопасное получение ширины страницы с фолбэком на компактный режим."""
    w = page.width
    if w is None:
        w = getattr(getattr(page, "window", None), "width", None)
    if w is None:
        w = 400
    return float(w)


class SettingsScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self._selected_tab = 0
        self._settings: Dict[str, Any] = load_user_settings()
        self._geoip_updating = False

    def build(self):
        self._settings = load_user_settings()
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None:
            try:
                registry.progress = self._on_registry_progress
            except Exception:
                pass

        self._tab_names = [
            "Резолверы",
            "Сигнатуры",
            "Сеть",
            "Базы данных",
            "Пресеты",
            "Интерфейс",
        ]
        self._tab_builders = [
            self._build_resolvers_tab,
            self._build_signatures_tab,
            self._build_network_tab,
            self._build_registry_tab,
            self._build_presets_tab,
            self._build_interface_tab,
        ]
        self._tab_buttons = ft.Row(
            [
                self._make_tab_button(i, name)
                for i, name in enumerate(self._tab_names)
            ],
            spacing=8,
            wrap=True,
        )
        self._tab_content = ft.Container(
            content=self._tab_builders[self._selected_tab](),
            expand=True,
        )
        try:
            asyncio.create_task(self._refresh_registry_status())
        except Exception:
            pass

        return ft.Column(
            [
                ft.Row(
                    [
                        # ВАЖНО: БЕЗ expand=True, т.к. родительский Row имеет wrap=True
                        ft.Text("Настройки", size=28, weight=ft.FontWeight.BOLD),
                        ft.OutlinedButton(
                            content="Сбросить всё",
                            icon=ft.Icons.RESTORE,
                            on_click=self._on_reset_all_settings,
                        ),
                    ],
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    wrap=True,  # Перенос кнопки на узких экранах
                ),
                ft.Divider(),
                self._tab_buttons,
                ft.Divider(),
                self._tab_content,
            ],
            spacing=15,
            expand=True,
        )

    # ============================================================
    # Служебное
    # ============================================================
    def _save_and_notify(self, message: str = "✅ Настройки сохранены"):
        try:
            save_user_settings(self._settings)
            self._show_snack(message)
        except Exception as err:
            self._show_snack(f"❌ Ошибка сохранения: {err}", is_error=True)

    def _show_snack(self, text: str, is_error: bool = False):
        snack = ft.SnackBar(
            content=ft.Text(text),
            bgcolor=(
                ft.Colors.ERROR_CONTAINER
                if is_error
                else ft.Colors.SURFACE_CONTAINER_HIGHEST
            ),
        )
        try:
            if hasattr(self.page, "show_dialog"):
                self.page.show_dialog(snack)
            elif hasattr(self.page, "open"):
                self.page.open(snack)
        except Exception:
            pass

    def _on_reset_all_settings(self, e):
        import copy
        self._settings = copy.deepcopy(DEFAULT_USER_SETTINGS)
        self._save_and_notify("✅ Настройки сброшены к значениям по умолчанию")
        self._select_tab(self._selected_tab)

    # ---------- ручные вкладки ----------
    def _make_tab_button(self, index: int, name: str) -> ft.Control:
        selected = index == self._selected_tab
        return ft.Container(
            content=ft.Button(
                content=name,
                icon=ft.Icons.CHECK if selected else None,
                on_click=lambda e, i=index: self._select_tab(i, e),
            ),
            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST if selected else None,
            border_radius=6,
        )

    def _select_tab(self, index: int, e=None):
        self._selected_tab = index
        self._tab_buttons.controls = [
            self._make_tab_button(i, name)
            for i, name in enumerate(self._tab_names)
        ]
        try:
            self._tab_content.content = self._tab_builders[index]()
        except Exception as err:
            import traceback
            tb = traceback.format_exc()
            print(f"⚠️ Ошибка вкладки «{self._tab_names[index]}»:\n{tb}", flush=True)
            self._tab_content.content = ft.Column(
                [
                    ft.Icon(ft.Icons.ERROR_OUTLINE, color=ft.Colors.RED),
                    ft.Text(
                        f"Не удалось открыть вкладку «{self._tab_names[index]}»",
                        color=ft.Colors.RED,
                    ),
                    ft.Text(
                        f"{type(err).__name__}: {err}",
                        size=12,
                        color=ft.Colors.ON_SURFACE_VARIANT,
                        selectable=True,
                    ),
                ],
                spacing=8,
            )
        self.page.update()
        if self._tab_names[index] == "Базы данных":
            try:
                asyncio.create_task(self._refresh_registry_status())
            except Exception:
                pass

    # ---------- 1. Вкладка «Резолверы» ----------
    def _build_resolvers_tab(self):
        res_cfg = self._settings["resolvers"]
        resolvers: List[str] = list(res_cfg.get("reference_resolvers", list()))

        is_narrow = _get_page_width(self.page) < 760

        # На узком экране поле ввода занимает всю ширину,
        # кнопка «Добавить» — отдельной строкой ниже.
        # На широком — поле и кнопка в одну строку.
        self._new_resolver_input = ft.TextField(
            label="Добавить эталонный резолвер (DoH или DoT)",
            hint_text="https://adguard-dns.com или dot://9.9.9.9?sni=dns.quad9.net",
            expand=not is_narrow,  # На узком — без expand
            on_submit=self._on_add_resolver,
        )
        add_button = ft.Button(
            content="Добавить",
            icon=ft.Icons.ADD,
            on_click=self._on_add_resolver,
        )
        if is_narrow:
            input_row = ft.Column(
                [self._new_resolver_input, add_button],
                spacing=10,
            )
        else:
            input_row = ft.Row(
                [self._new_resolver_input, add_button],
                spacing=10,
            )

        self._resolvers_list_col = ft.Column(spacing=6)
        self._rebuild_resolvers_list(resolvers)
        self._ref_timeout_field = ft.TextField(
            label="Таймаут на один эталон (сек)",
            value=str(res_cfg.get("per_resolver_timeout", 3.0)),
            width=220,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._fallback_indirect_sw = ft.Switch(
            label="Косвенная диагностика, если все эталонные DoH/DoT заблокированы",
            value=bool(res_cfg.get("fallback_to_indirect", True)),
        )
        self._verify_identity_sw = ft.Switch(
            label="Проверять подлинность резолверов (детекция Transparent DNS Proxy)",
            value=bool(res_cfg.get("verify_resolver_identity", True)),
        )
        self._check_ipv6_sw = ft.Switch(
            label="Запрашивать AAAA (IPv6) при глубокой проверке",
            value=bool(res_cfg.get("check_ipv6", False)),
        )
        return ft.Column(
            [
                ft.Text("Эталонные DNS-резолверы (DoH / DoT)", size=18, weight=ft.FontWeight.W_500),
                ft.Text(
                    "Используются как эталон для выявления подмены ответов провайдером. "
                    "Поддерживаются схемы https://... и dot://host?sni=...",
                    size=12,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                ),
                input_row,
                ft.Container(
                    content=self._resolvers_list_col,
                    padding=10,
                    border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                    border_radius=8,
                ),
                ft.Divider(),
                self._ref_timeout_field,
                self._fallback_indirect_sw,
                self._verify_identity_sw,
                self._check_ipv6_sw,
                ft.Button(
                    content="Сохранить настройки DNS",
                    icon=ft.Icons.SAVE,
                    on_click=self._on_save_resolvers_tab,
                ),
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    def _rebuild_resolvers_list(self, resolvers: List[str]):
        self._resolvers_list_col.controls.clear()
        if not resolvers:
            self._resolvers_list_col.controls.append(
                ft.Text("Список пуст — добавьте хотя бы один резолвер", color=ft.Colors.ORANGE, size=13)
            )
            return
        for idx, uri in enumerate(resolvers):
            proto = "DoT" if uri.startswith("dot://") else "DoH"
            self._resolvers_list_col.controls.append(
                ft.Row(
                    [
                        ft.Container(
                            content=ft.Text(proto, size=11, weight=ft.FontWeight.BOLD),
                            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
                            border_radius=4,
                        ),
                        ft.Text(uri, size=13, font_family="monospace", expand=True, selectable=True),
                        ft.IconButton(
                            icon=ft.Icons.DELETE_OUTLINE,
                            icon_color=ft.Colors.RED,
                            tooltip="Удалить резолвер",
                            disabled=len(resolvers) <= 1,
                            on_click=lambda e, i=idx: self._on_remove_resolver(i),
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                )
            )

    def _on_add_resolver(self, e):
        uri = (self._new_resolver_input.value or "").strip()
        if not uri:
            return
        if not (uri.startswith("https://") or uri.startswith("dot://")):
            self._show_snack("⚠️ URI должен начинаться с https:// или dot://", is_error=True)
            return
        resolvers = self._settings["resolvers"].setdefault("reference_resolvers", list())
        if uri in resolvers:
            self._show_snack("ℹ️ Этот резолвер уже есть в списке")
            return
        resolvers.append(uri)
        self._new_resolver_input.value = ""
        self._rebuild_resolvers_list(resolvers)
        self._save_and_notify("✅ Резолвер добавлен")
        self.page.update()

    def _on_remove_resolver(self, index: int):
        resolvers = self._settings["resolvers"].get("reference_resolvers", list())
        if len(resolvers) <= 1:
            self._show_snack("⚠️ Нельзя удалить последний эталонный резолвер", is_error=True)
            return
        if 0 <= index < len(resolvers):
            resolvers.pop(index)
            self._rebuild_resolvers_list(resolvers)
            self._save_and_notify("✅ Резолвер удалён")
            self.page.update()

    def _on_save_resolvers_tab(self, e):
        try:
            t_val = max(0.5, min(float(self._ref_timeout_field.value or 3.0), 30.0))
        except ValueError:
            self._show_snack("⚠️ Некорректное значение таймаута", is_error=True)
            return
        self._settings["resolvers"]["per_resolver_timeout"] = t_val
        self._settings["resolvers"]["fallback_to_indirect"] = bool(self._fallback_indirect_sw.value)
        self._settings["resolvers"]["verify_resolver_identity"] = bool(self._verify_identity_sw.value)
        self._settings["resolvers"]["check_ipv6"] = bool(self._check_ipv6_sw.value)
        self._save_and_notify()

    # ---------- 2. Вкладка «Сигнатуры» ----------
    def _build_signatures_tab(self):
        sig_cfg = self._settings["signatures"]
        stub_ips: List[str] = list(sig_cfg.get("extra_stub_ips", list()))

        is_narrow = _get_page_width(self.page) < 760

        # Аналогично вкладке «Резолверы»: на узком экране поле и кнопка
        # располагаются вертикально, на широком — в одну строку.
        self._new_stub_ip_input = ft.TextField(
            label="Добавить IP-адрес заглушки провайдера",
            hint_text="Например: 188.186.146.208 или 10.10.10.10",
            expand=not is_narrow,  # На узком — без expand
            on_submit=self._on_add_stub_ip,
        )
        add_button = ft.Button(
            content="Добавить IP",
            icon=ft.Icons.ADD,
            on_click=self._on_add_stub_ip,
        )
        if is_narrow:
            input_row = ft.Column(
                [self._new_stub_ip_input, add_button],
                spacing=10,
            )
        else:
            input_row = ft.Row(
                [self._new_stub_ip_input, add_button],
                spacing=10,
            )

        self._stub_ips_col = ft.Column(spacing=6)
        self._rebuild_stub_ips_list(stub_ips)
        self._check_bogon_sw = ft.Switch(
            label="Считать частные / bogon IP (10.x, 192.168.x, 127.x) подменой DNS",
            value=bool(sig_cfg.get("check_bogon_ips", True)),
        )
        conf_val = float(sig_cfg.get("min_confidence", 0.6))
        self._confidence_label = ft.Text(
            f"Минимальный порог уверенности для вердикта: {conf_val:.0%}",
            weight=ft.FontWeight.W_500,
        )
        self._confidence_slider = ft.Slider(
            min=0.3,
            max=0.95,
            divisions=13,
            value=conf_val,
            label="{value}",
            on_change=self._on_confidence_slide,
        )
        return ft.Column(
            [
                ft.Text("Сигнатуры и пороги детекции", size=18, weight=ft.FontWeight.W_500),
                ft.Text(
                    "Пользовательские IP-адреса страниц-заглушек дополняют встроенную базу библиотеки.",
                    size=12,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                ),
                input_row,
                ft.Container(
                    content=self._stub_ips_col,
                    padding=10,
                    border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                    border_radius=8,
                ),
                ft.Divider(),
                self._check_bogon_sw,
                self._confidence_label,
                self._confidence_slider,
                ft.Button(
                    content="Сохранить сигнатуры",
                    icon=ft.Icons.SAVE,
                    on_click=self._on_save_signatures_tab,
                ),
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    def _rebuild_stub_ips_list(self, stub_ips: List[str]):
        self._stub_ips_col.controls.clear()
        if not stub_ips:
            self._stub_ips_col.controls.append(
                ft.Text(
                    "Пользовательских IP-заглушек нет (используются только встроенные)",
                    size=13,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                )
            )
            return
        for idx, ip in enumerate(stub_ips):
            self._stub_ips_col.controls.append(
                ft.Row(
                    [
                        ft.Icon(ft.Icons.BLOCK, size=16, color=ft.Colors.ORANGE),
                        ft.Text(ip, size=13, font_family="monospace", expand=True, selectable=True),
                        ft.IconButton(
                            icon=ft.Icons.DELETE_OUTLINE,
                            icon_color=ft.Colors.RED,
                            tooltip="Удалить IP",
                            on_click=lambda e, i=idx: self._on_remove_stub_ip(i),
                        ),
                    ],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                )
            )

    def _on_add_stub_ip(self, e):
        raw_ip = (self._new_stub_ip_input.value or "").strip()
        if not raw_ip:
            return
        try:
            ipaddress.ip_address(raw_ip)
        except ValueError:
            self._show_snack("⚠️ Введите корректный IPv4 или IPv6 адрес", is_error=True)
            return
        stub_ips = self._settings["signatures"].setdefault("extra_stub_ips", list())
        if raw_ip in stub_ips:
            self._show_snack("ℹ️ Этот IP уже добавлен")
            return
        stub_ips.append(raw_ip)
        self._new_stub_ip_input.value = ""
        self._rebuild_stub_ips_list(stub_ips)
        self._save_and_notify("✅ IP-заглушка добавлена")
        self.page.update()

    def _on_remove_stub_ip(self, index: int):
        stub_ips = self._settings["signatures"].get("extra_stub_ips", list())
        if 0 <= index < len(stub_ips):
            stub_ips.pop(index)
            self._rebuild_stub_ips_list(stub_ips)
            self._save_and_notify("✅ IP-заглушка удалена")
            self.page.update()

    def _on_confidence_slide(self, e):
        val = round(float(e.control.value), 2)
        self._confidence_label.value = f"Минимальный порог уверенности для вердикта: {val:.0%}"
        self.page.update()

    def _on_save_signatures_tab(self, e):
        self._settings["signatures"]["check_bogon_ips"] = bool(self._check_bogon_sw.value)
        self._settings["signatures"]["min_confidence"] = round(float(self._confidence_slider.value), 2)
        self._save_and_notify()

    # ---------- 3. Вкладка «Сеть» ----------
    def _build_network_tab(self):
        net_cfg = self._settings["network"]
        self._dns_timeout_field = ft.TextField(
            label="Таймаут системного DNS (сек)",
            value=str(net_cfg.get("dns_query", 3.0)),
            width=220,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._tcp_timeout_field = ft.TextField(
            label="Таймаут TCP handshake (сек)",
            value=str(net_cfg.get("tcp_connect", 4.0)),
            width=220,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._tls_timeout_field = ft.TextField(
            label="Таймаут TLS handshake (сек)",
            value=str(net_cfg.get("tls_handshake", 5.0)),
            width=220,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._quick_timeout_field = ft.TextField(
            label="Потолок на домен в пакетном режиме (сек)",
            value=str(net_cfg.get("domain_quick", 12.0)),
            width=260,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._max_domains_field = ft.TextField(
            label="Макс. параллельных доменов (Batch)",
            value=str(net_cfg.get("max_domains", 50)),
            width=260,
            keyboard_type=ft.KeyboardType.NUMBER,
        )
        self._cross_sni_sw = ft.Switch(
            label="Активный Cross-SNI тест (разделение SNI-фильтрации и IP-блокировки)",
            value=bool(net_cfg.get("cross_sni_enabled", True)),
        )
        self._quic_sw = ft.Switch(
            label="Проверять QUIC / HTTP3 в глубокой диагностике (требует aioquic)",
            value=bool(net_cfg.get("quic_enabled", True)),
        )
        self._throttling_sw = ft.Switch(
            label="Проверять замедление и обрыв на 15–20 КБ (Throttling / Data Limit)",
            value=bool(net_cfg.get("throttling_enabled", True)),
        )

        # На Android без root прав захват сырых пакетов недоступен —
        # блокируем переключатель и поясняем причину в подписи.
        is_android = self.page.platform == ft.PagePlatform.ANDROID
        capture_label = (
            "Захват сырых пакетов для анализа TTL RST (недоступно на Android без root-прав)"
            if is_android
            else "Захват сырых пакетов для анализа TTL RST (требует root / CAP_NET_RAW)"
        )
        self._capture_packets_sw = ft.Switch(
            label=capture_label,
            value=False if is_android else bool(net_cfg.get("capture_packets", False)),
            disabled=is_android,
        )

        return ft.Column(
            [
                ft.Text("Сетевые таймауты и режимы зондирования", size=18, weight=ft.FontWeight.W_500),
                ft.Row(
                    [
                        self._dns_timeout_field,
                        self._tcp_timeout_field,
                        self._tls_timeout_field,
                    ],
                    spacing=12,
                    wrap=True,
                ),
                ft.Row(
                    [
                        self._quick_timeout_field,
                        self._max_domains_field,
                    ],
                    spacing=12,
                    wrap=True,
                ),
                ft.Divider(),
                self._cross_sni_sw,
                self._quic_sw,
                self._throttling_sw,
                self._capture_packets_sw,
                ft.Button(
                    content="Сохранить сетевые параметры",
                    icon=ft.Icons.SAVE,
                    on_click=self._on_save_network_tab,
                ),
            ],
            spacing=12,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    def _on_save_network_tab(self, e):
        try:
            dns_t = max(0.5, min(float(self._dns_timeout_field.value or 3.0), 30.0))
            tcp_t = max(0.5, min(float(self._tcp_timeout_field.value or 4.0), 30.0))
            tls_t = max(0.5, min(float(self._tls_timeout_field.value or 5.0), 30.0))
            quick_t = max(2.0, min(float(self._quick_timeout_field.value or 12.0), 120.0))
            max_dom = max(1, min(int(self._max_domains_field.value or 50), 200))
        except ValueError:
            self._show_snack("⚠️ Проверьте числовые поля таймаутов и потоков", is_error=True)
            return
        net = self._settings["network"]
        net["dns_query"] = dns_t
        net["tcp_connect"] = tcp_t
        net["tls_handshake"] = tls_t
        net["domain_quick"] = quick_t
        net["max_domains"] = max_dom
        net["cross_sni_enabled"] = bool(self._cross_sni_sw.value)
        net["quic_enabled"] = bool(self._quic_sw.value)
        net["throttling_enabled"] = bool(self._throttling_sw.value)
        # На Android принудительно сбрасываем флаг, даже если каким-то
        # чудом пользователь смог его включить.
        is_android = self.page.platform == ft.PagePlatform.ANDROID
        net["capture_packets"] = False if is_android else bool(self._capture_packets_sw.value)
        self._save_and_notify()

    # ---------- 4. Вкладка «Базы данных» (Реестр РКН + GeoIP) ----------
    def _build_registry_tab(self):
        registry = getattr(self.state, "rkn_registry", None)
        self.registry_status = ft.Text(
            getattr(self, "_last_stats_text", None)
            or "Статистика реестра загружается...",
            size=13,
            color=ft.Colors.ON_SURFACE_VARIANT,
        )
        self.registry_progress = ft.ProgressBar(bar_height=6, visible=False, expand=True)
        self.registry_update_button = ft.Button(
            content="Обновить реестр РКН",
            icon=ft.Icons.CLOUD_DOWNLOAD,
            on_click=self._on_update_registry,
        )
        ttl_hours = "24"
        try:
            if registry is not None:
                ttl_hours = str(int(getattr(registry, "ttl_hours", 24)))
        except Exception:
            ttl_hours = "24"
        if ttl_hours not in {"6", "12", "24", "48", "72"}:
            ttl_hours = "24"

        mirror_value = ""
        try:
            if registry is not None:
                mirror_value = str(getattr(registry, "custom_mirror", "") or "")
        except Exception:
            mirror_value = ""

        is_narrow = _get_page_width(self.page) < 760

        # На узком экране поле зеркала и кнопка «Применить» — вертикально,
        # на широком — в одну строку.
        self.mirror_field = ft.TextField(
            label="Своё зеркало (прямой URL на registry.sqlite.gz)",
            hint_text="https://github.com",
            value=mirror_value,
            text_size=13,
            expand=not is_narrow,  # На узком — без expand
            on_submit=self._on_mirror_save,
        )
        self.mirror_save_button = ft.Button(
            content="Применить",
            icon=ft.Icons.SAVE,
            on_click=self._on_mirror_save,
        )
        if is_narrow:
            mirror_row = ft.Column(
                [self.mirror_field, self.mirror_save_button],
                spacing=10,
            )
        else:
            mirror_row = ft.Row(
                [self.mirror_field, self.mirror_save_button],
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            )

        switch_value = bool(getattr(registry, "enabled", True)) if registry is not None else True
        geo_info = get_local_db_info()
        if geo_info is None:
            geo_status_str = "База GeoIP не скачана (определение стран IP отключено)"
        else:
            size_mb = geo_info["size_bytes"] / (1024 * 1024)
            stale_str = " · устарела" if is_db_stale() else " · актуальна"
            geo_status_str = (
                f"Версия: {geo_info['month']} · {size_mb:.1f} МБ{stale_str} ({geo_info['path']})"
            )
        self.geoip_status_text = ft.Text(
            geo_status_str,
            size=13,
            color=ft.Colors.ON_SURFACE_VARIANT,
        )
        self.geoip_progress = ft.ProgressBar(bar_height=6, visible=False, expand=True)
        self.geoip_update_button = ft.Button(
            content="Обновить базу GeoIP",
            icon=ft.Icons.PUBLIC,
            on_click=self._on_update_geoip_settings,
        )
        return ft.Column(
            [
                ft.Text("Единый реестр РКН", size=18, weight=ft.FontWeight.W_500),
                ft.Switch(
                    label="Проверять домены по реестру РКН",
                    value=switch_value,
                    on_change=self._on_registry_toggle,
                ),
                ft.Text("Интервал автообновления:", weight=ft.FontWeight.W_500),
                ft.RadioGroup(
                    content=ft.Row(
                        [
                            ft.Radio(value="6", label="6 ч"),
                            ft.Radio(value="12", label="12 ч"),
                            ft.Radio(value="24", label="24 ч"),
                            ft.Radio(value="48", label="48 ч"),
                            ft.Radio(value="72", label="72 ч"),
                        ],
                        spacing=10,
                        wrap=True,
                    ),
                    value=ttl_hours,
                    on_change=self._on_ttl_change,
                ),
                ft.Text("Своё зеркало (необязательно):", weight=ft.FontWeight.W_500),
                mirror_row,
                ft.Row(
                    [self.registry_update_button, self.registry_progress],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                self.registry_status,
                ft.Divider(),
                ft.Text("База GeoIP (db-ip.com)", size=18, weight=ft.FontWeight.W_500),
                ft.Text(
                    "Используется для отображения страны и флага IP-адресов при проверке домена.",
                    size=12,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                ),
                ft.Row(
                    [self.geoip_update_button, self.geoip_progress],
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                self.geoip_status_text,
            ],
            spacing=10,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    async def _on_update_geoip_settings(self, e):
        if self._geoip_updating:
            return
        self._geoip_updating = True
        self.geoip_update_button.disabled = True
        self.geoip_progress.visible = True
        self.geoip_progress.value = None
        self.geoip_status_text.value = "Запрос базы с db-ip.com..."
        self.page.update()

        def _on_progress(downloaded: int, total: Optional[int]):
            dl_mb = downloaded / (1024 * 1024)
            if total and total > 0:
                self.geoip_progress.value = min(1.0, downloaded / total)
                tot_mb = total / (1024 * 1024)
                self.geoip_status_text.value = f"Загрузка GeoIP: {dl_mb:.1f} из {tot_mb:.1f} МБ"
            else:
                self.geoip_status_text.value = f"Загружено: {dl_mb:.1f} МБ"
            try:
                self.page.update()
            except Exception:
                pass

        try:
            res = await download_geoip_db(progress_callback=_on_progress, force=True)
            geoip_helper.reload()
            size_mb = res["size_bytes"] / (1024 * 1024)
            self.geoip_status_text.value = (
                f"✅ GeoIP обновлена: версия {res['month']} · {size_mb:.1f} МБ ({res['path']})"
            )
            self._show_snack("✅ База GeoIP успешно обновлена")
        except Exception as err:
            self.geoip_status_text.value = f"❌ Ошибка обновления GeoIP: {err}"
        finally:
            self.geoip_progress.visible = False
            self.geoip_update_button.disabled = False
            self._geoip_updating = False
            try:
                self.page.update()
            except Exception:
                pass

    async def _refresh_registry_status(self):
        text: str
        try:
            registry = getattr(self.state, "rkn_registry", None)
            if registry is None:
                text = "Реестр недоступен (не инициализирован)"
            else:
                stats = await registry.get_stats()
                if RKNRegistry is not None:
                    text = RKNRegistry.format_stats(stats)
                else:
                    text = f"Реестр: {stats.get('total', 0)} доменов"
        except Exception as err:
            text = f"Статистика недоступна: {type(err).__name__}: {err}"
        self._last_stats_text = text
        status = getattr(self, "registry_status", None)
        if status is not None:
            try:
                status.value = text
                if status.page is not None:
                    self.page.update()
            except Exception:
                pass

    def _on_registry_progress(self, text: str, percent=None, done=False):
        try:
            status = getattr(self, "registry_status", None)
            if status is not None:
                status.value = text
            progress = getattr(self, "registry_progress", None)
            if progress is not None:
                progress.visible = not done
                progress.value = percent
            if status is not None and status.page is not None:
                self.page.update()
        except Exception:
            pass

    async def _on_registry_toggle(self, e):
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None:
            try:
                registry.set_enabled(e.control.value)
            except Exception as err:
                print(f"⚠️ set_enabled: {err}", flush=True)
        try:
            await self.state.prefs.set("registry_check_enabled", e.control.value)
        except Exception:
            pass

    async def _on_ttl_change(self, e):
        try:
            hours = int(e.control.value)
        except (TypeError, ValueError):
            return
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None:
            try:
                registry.set_ttl(hours)
            except Exception:
                pass
        try:
            await self.state.prefs.set("registry_ttl_hours", hours)
        except Exception:
            pass

    async def _on_mirror_save(self, e=None):
        registry = getattr(self.state, "rkn_registry", None)
        url = (self.mirror_field.value or "").strip()
        if registry is not None:
            try:
                registry.set_mirrors([url] if url else None)
            except Exception as err:
                self.registry_status.value = f"Ошибка установки зеркала: {err}"
                self.page.update()
                return
        try:
            await self.state.prefs.set("registry_mirror_url", url)
        except Exception:
            pass
        self.registry_status.value = (
            f"Зеркало сохранено, будет использовано первым: {url}"
            if url
            else "Своё зеркало сброшено — используем стандартные"
        )
        self.page.update()

    async def _on_update_registry(self, e):
        registry = getattr(self.state, "rkn_registry", None)
        if registry is None:
            self.registry_status.value = "Реестр недоступен (не инициализирован)"
            self.page.update()
            return
        self.registry_update_button.disabled = True
        self.registry_progress.visible = True
        self.registry_progress.value = None
        self.registry_status.value = "Обновляю реестр..."
        self.page.update()
        try:
            ok, msg = await registry.force_update()
        except Exception as err:
            ok, msg = False, f"Ошибка обновления: {type(err).__name__}: {err}"
        self.registry_update_button.disabled = False
        self.registry_progress.visible = False
        self.registry_status.value = msg
        self.page.update()

    # ---------- 5. Вкладка «Пресеты» ----------
    def _build_presets_tab(self):
        presets: Dict[str, List[str]] = self._settings.setdefault("presets", dict())
        self._preset_name_input = ft.TextField(
            label="Название пресета",
            hint_text="Например: Мои рабочие сервисы",
        )
        self._preset_domains_input = ft.TextField(
            label="Список доменов (по одному на строку)",
            hint_text="example.com\ngithub.com",
            multiline=True,
            min_lines=3,
            max_lines=6,
        )
        self._presets_list_col = ft.Column(spacing=8)
        self._rebuild_presets_list(presets)
        return ft.Column(
            [
                ft.Text("Пресеты списков доменов", size=18, weight=ft.FontWeight.W_500),
                ft.Text(
                    "Готовые наборы доменов для быстрой подстановки в пакетную и DNS-проверку.",
                    size=12,
                    color=ft.Colors.ON_SURFACE_VARIANT,
                ),
                self._presets_list_col,
                ft.Divider(),
                ft.Text("Добавить / перезаписать пресет", size=15, weight=ft.FontWeight.W_500),
                self._preset_name_input,
                self._preset_domains_input,
                ft.Button(
                    content="Сохранить пресет",
                    icon=ft.Icons.ADD,
                    on_click=self._on_save_preset,
                ),
            ],
            spacing=10,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    def _rebuild_presets_list(self, presets: Dict[str, List[str]]):
        self._presets_list_col.controls.clear()
        if not presets:
            self._presets_list_col.controls.append(
                ft.Text("Сохранённых пресетов пока нет", color=ft.Colors.ON_SURFACE_VARIANT)
            )
            return
        for name, doms in presets.items():
            preview = ", ".join(doms[:5]) + (f" и ещё {len(doms) - 5}" if len(doms) > 5 else "")
            self._presets_list_col.controls.append(
                ft.Container(
                    content=ft.Row(
                        [
                            ft.Column(
                                [
                                    ft.Text(f"{name} ({len(doms)})", weight=ft.FontWeight.W_600),
                                    ft.Text(preview, size=12, font_family="monospace", color=ft.Colors.ON_SURFACE_VARIANT),
                                ],
                                spacing=2,
                                expand=True,
                            ),
                            ft.IconButton(
                                icon=ft.Icons.EDIT_OUTLINED,
                                tooltip="Загрузить в форму редактирования",
                                on_click=lambda e, n=name, d=doms: self._on_edit_preset(n, d),
                            ),
                            ft.IconButton(
                                icon=ft.Icons.DELETE_OUTLINE,
                                icon_color=ft.Colors.RED,
                                tooltip="Удалить пресет",
                                on_click=lambda e, n=name: self._on_delete_preset(n),
                            ),
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    padding=10,
                    border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                    border_radius=8,
                )
            )

    def _on_edit_preset(self, name: str, domains: List[str]):
        self._preset_name_input.value = name
        self._preset_domains_input.value = "\n".join(domains)
        self.page.update()

    def _on_save_preset(self, e):
        name = (self._preset_name_input.value or "").strip()
        raw_text = (self._preset_domains_input.value or "").strip()
        if not name or not raw_text:
            self._show_snack("⚠️ Укажите название пресета и хотя бы один домен", is_error=True)
            return
        domains = list(dict.fromkeys(line.strip().lower() for line in raw_text.splitlines() if line.strip()))
        if not domains:
            self._show_snack("⚠️ Не найдено валидных доменов", is_error=True)
            return
        presets = self._settings.setdefault("presets", dict())
        presets[name] = domains
        self._preset_name_input.value = ""
        self._preset_domains_input.value = ""
        self._rebuild_presets_list(presets)
        self._save_and_notify(f"✅ Пресет «{name}» сохранён")
        self.page.update()

    def _on_delete_preset(self, name: str):
        presets = self._settings.get("presets", dict())
        if name in presets:
            del presets[name]
            self._rebuild_presets_list(presets)
            self._save_and_notify(f"✅ Пресет «{name}» удалён")
            self.page.update()

    # ---------- 6. Вкладка «Интерфейс» ----------
    def _build_interface_tab(self):
        app_dir = str(get_app_dir())
        return ft.Column(
            [
                ft.Text("Интерфейс", size=18, weight=ft.FontWeight.W_500),
                ft.Text("Режим интерфейса:", weight=ft.FontWeight.W_500),
                ft.RadioGroup(
                    content=ft.Column([
                        ft.Radio(value="basic", label="Базовый"),
                        ft.Radio(value="engineering", label="Инженерный"),
                    ]),
                    value=self.state.ui_mode or "basic",
                    on_change=self._on_mode_change,
                ),
                ft.Divider(),
                ft.Text("Тема:", weight=ft.FontWeight.W_500),
                ft.RadioGroup(
                    content=ft.Column([
                        ft.Radio(value="light", label="Светлая"),
                        ft.Radio(value="dark", label="Тёмная"),
                    ]),
                    value="dark" if self.state.theme_mode == ft.ThemeMode.DARK else "light",
                    on_change=self._on_theme_change,
                ),
                ft.Divider(),
                ft.Text("Директория данных и конфигурации:", weight=ft.FontWeight.W_500),
                ft.Text(app_dir, size=13, font_family="monospace", selectable=True, color=ft.Colors.ON_SURFACE_VARIANT),
            ],
            spacing=10,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    async def _on_mode_change(self, e):
        try:
            await self.state.set_ui_mode(e.control.value)
        except Exception as err:
            print(f"⚠️ set_ui_mode: {type(err).__name__}: {err}", flush=True)

    async def _on_theme_change(self, e):
        theme_map = {"light": ft.ThemeMode.LIGHT, "dark": ft.ThemeMode.DARK}
        try:
            await self.state.set_theme_mode(theme_map[e.control.value])
        except Exception as err:
            print(f"⚠️ set_theme_mode: {type(err).__name__}: {err}", flush=True)
