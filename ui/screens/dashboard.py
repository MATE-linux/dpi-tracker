import asyncio
from typing import Optional
import flet as ft
from lib.geoip_updater import (
    download_geoip_db,
    get_local_db_info,
    is_db_stale,
)
from lib.rkn_registry import RKNRegistry
from lib.site_checker import BatchChecker, QuickStatus, SiteCheckerConfig
from lib.site_checker.analyzers.dns_analyzer import DnsAnalyzer
from lib.site_checker.models import BlockType
from ui.app_state import AppState
from ui.screens.tspu_check import DOMAIN_GROUPS


class DashboardScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.registry: Optional[RKNRegistry] = getattr(state, "rkn_registry", None)
        self._initialized = False
        self._net_checking = False
        self._rkn_updating = False
        self._geoip_updating = False

        # --- Карточки состояния сети ---
        self.dns_status_text = ft.Text("⏳ Проверка...", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.ORANGE)
        self.dns_detail_text = ft.Text("Системный резолвер", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self.doh_status_text = ft.Text("⏳ Проверка...", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.ORANGE)
        self.doh_detail_text = ft.Text("Cloudflare / Google DoH", size=12, color=ft.Colors.ON_SURFACE_VARIANT)
        self.tspu_status_text = ft.Text("⏳ Проверка...", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.ORANGE)
        self.tspu_detail_text = ft.Text("Быстрый зонд доменов", size=12, color=ft.Colors.ON_SURFACE_VARIANT)

        self.refresh_net_btn = ft.OutlinedButton(
            content="Обновить статус сети",
            icon=ft.Icons.REFRESH,
            on_click=self._on_refresh_network,
        )

        # --- Блок локальных баз: Реестр РКН ---
        self.rkn_info_text = ft.Text("Загрузка статуса реестра...", size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self.rkn_progress = ft.ProgressBar(visible=False, expand=True)
        self.rkn_progress_label = ft.Text("", size=11, color=ft.Colors.ON_SURFACE_VARIANT, visible=False)
        self.rkn_update_btn = ft.OutlinedButton(
            content="Обновить реестр",
            icon=ft.Icons.CLOUD_DOWNLOAD,
            on_click=self._on_update_rkn,
        )

        # --- Блок локальных баз: GeoIP ---
        self.geoip_info_text = ft.Text("Загрузка статуса GeoIP...", size=13, color=ft.Colors.ON_SURFACE_VARIANT)
        self.geoip_progress = ft.ProgressBar(visible=False, expand=True)
        self.geoip_progress_label = ft.Text("", size=11, color=ft.Colors.ON_SURFACE_VARIANT, visible=False)
        self.geoip_update_btn = ft.OutlinedButton(
            content="Обновить GeoIP",
            icon=ft.Icons.PUBLIC,
            on_click=self._on_update_geoip,
        )

    def build(self):
        # Запускаем фоновую инициализацию статуса сети и локальных баз
        if not self._initialized:
            self._initialized = True
            self.page.run_task(self._init_dashboard)
        else:
            # При повторном возврате на вкладку сеть не дёргаем,
            # только освежаем локальный статус баз (без сети)
            self.page.run_task(self._refresh_db_statuses)

        # Определяем мобильный режим (ширина < 650px)
        is_mobile = self.page.width is not None and self.page.width < 650

        status_cards_list = [
            self._create_status_card(
                title="Системный DNS",
                icon=ft.Icons.DNS,
                status_ctrl=self.dns_status_text,
                detail_ctrl=self.dns_detail_text,
                is_mobile=is_mobile,
            ),
            self._create_status_card(
                title="Эталонный DoH",
                icon=ft.Icons.LOCK_OUTLINE,
                status_ctrl=self.doh_status_text,
                detail_ctrl=self.doh_detail_text,
                is_mobile=is_mobile,
            ),
            self._create_status_card(
                title="Фильтрация (ТСПУ)",
                icon=ft.Icons.SHIELD_OUTLINED,
                status_ctrl=self.tspu_status_text,
                detail_ctrl=self.tspu_detail_text,
                is_mobile=is_mobile,
            ),
        ]

        # На мобильных рендерим в Column (занимает всю ширину), на десктопе — в Row с wrap
        status_cards = ft.Column(status_cards_list, spacing=16) if is_mobile else ft.Row(status_cards_list, spacing=16, wrap=True)

        quick_actions = ft.Row(
            [
                ft.Button(
                    content="Проверить домен",
                    icon=ft.Icons.SEARCH,
                    on_click=lambda _: self.page.navigate("/single"),
                ),
                ft.Button(
                    content="Диагностика ТСПУ",
                    icon=ft.Icons.SHIELD,
                    on_click=lambda _: self.page.navigate("/tspu"),
                ),
                ft.Button(
                    content="Пакетная проверка",
                    icon=ft.Icons.LIST_ALT,
                    on_click=lambda _: self.page.navigate("/batch"),
                ),
                ft.Button(
                    content="Проверить DNS",
                    icon=ft.Icons.DNS,
                    on_click=lambda _: self.page.navigate("/dns"),
                ),
            ],
            spacing=10,
            wrap=True,
        )

        databases_list = [
            self._create_db_card(
                title="Единый реестр РКН",
                icon=ft.Icons.GAVEL,
                info_ctrl=self.rkn_info_text,
                progress_ctrl=self.rkn_progress,
                progress_label_ctrl=self.rkn_progress_label,
                action_btn=self.rkn_update_btn,
                is_mobile=is_mobile,
            ),
            self._create_db_card(
                title="База GeoIP (db-ip.com)",
                icon=ft.Icons.LANGUAGE,
                info_ctrl=self.geoip_info_text,
                progress_ctrl=self.geoip_progress,
                progress_label_ctrl=self.geoip_progress_label,
                action_btn=self.geoip_update_btn,
                is_mobile=is_mobile,
            ),
        ]

        # Аналогичная логика для блока баз данных
        databases_section = ft.Column(databases_list, spacing=16) if is_mobile else ft.Row(databases_list, spacing=16, wrap=True)

        return ft.Column(
            [
                ft.Row(
                    [
                        ft.Column(
                            [
                                ft.Text("Дашборд", size=28, weight=ft.FontWeight.BOLD),
                                ft.Text(
                                    "Сводка состояния сети, фильтрации и локальных баз данных",
                                    size=14,
                                    color=ft.Colors.ON_SURFACE_VARIANT,
                                ),
                            ],
                            spacing=4,
                            # expand=True убран, так как у родительского Row теперь wrap=True
                        ),
                        self.refresh_net_btn,
                    ],
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    wrap=True, # Добавлено для корректного переноса на узких экранах
                ),
                ft.Divider(),
                status_cards,
                ft.Divider(),
                ft.Text("Быстрые действия", size=20, weight=ft.FontWeight.W_500),
                quick_actions,
                ft.Divider(),
                ft.Text("Локальные базы данных", size=20, weight=ft.FontWeight.W_500),
                databases_section,
            ],
            spacing=18,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    # ============================================================
    # Конструкторы карточек
    # ============================================================
    def _create_status_card(
        self,
        title: str,
        icon,
        status_ctrl: ft.Text,
        detail_ctrl: ft.Text,
        is_mobile: bool = False,
    ) -> ft.Container:
        return ft.Container(
            content=ft.Column(
                [
                    ft.Row(
                        [
                            ft.Icon(icon, size=20, color=ft.Colors.PRIMARY),
                            ft.Text(title, size=14, weight=ft.FontWeight.W_500),
                        ],
                        spacing=8,
                    ),
                    status_ctrl,
                    detail_ctrl,
                ],
                spacing=8,
            ),
            padding=18,
            border=ft.Border.all(1, ft.Colors.OUTLINE),
            border_radius=10,
            width=None if is_mobile else 280, # Адаптивная ширина
        )

    def _create_db_card(
        self,
        title: str,
        icon,
        info_ctrl: ft.Text,
        progress_ctrl: ft.ProgressBar,
        progress_label_ctrl: ft.Text,
        action_btn: ft.Control,
        is_mobile: bool = False,
    ) -> ft.Container:
        return ft.Container(
            content=ft.Column(
                [
                    ft.Row(
                        [
                            ft.Icon(icon, size=20, color=ft.Colors.PRIMARY),
                            ft.Text(title, size=16, weight=ft.FontWeight.W_600, expand=True),
                            action_btn,
                        ],
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    info_ctrl,
                    progress_ctrl,
                    progress_label_ctrl,
                ],
                spacing=10,
            ),
            padding=18,
            border=ft.Border.all(1, ft.Colors.OUTLINE),
            border_radius=10,
            width=None if is_mobile else 430, # Адаптивная ширина
        )

    # ============================================================
    # Инициализация и проверки
    # ============================================================
    async def _init_dashboard(self):
        await asyncio.gather(
            self._refresh_db_statuses(),
            self._run_network_checks(),
        )

    def _on_refresh_network(self, e):
        if not self._net_checking:
            self.page.run_task(self._run_network_checks)

    async def _run_network_checks(self):
        if self._net_checking:
            return
        self._net_checking = True
        self.refresh_net_btn.disabled = True
        self.dns_status_text.value = "⏳ Проверка..."
        self.dns_status_text.color = ft.Colors.ORANGE
        self.doh_status_text.value = "⏳ Проверка..."
        self.doh_status_text.color = ft.Colors.ORANGE
        self.tspu_status_text.value = "⏳ Проверка..."
        self.tspu_status_text.color = ft.Colors.ORANGE
        self._safe_update()
        try:
            await asyncio.gather(
                self._check_dns_and_doh(),
                self._check_tspu_summary(),
            )
        finally:
            self._net_checking = False
            self.refresh_net_btn.disabled = False
            self._safe_update()

    async def _check_dns_and_doh(self):
        try:
            config = SiteCheckerConfig.quick()
            analyzer = DnsAnalyzer(config)
            res = await analyzer.analyze("github.com")
            raw = res.details.get("raw_data", dict())
            sys_data = raw.get("system", dict())
            ref_data = raw.get("reference", dict())

            # 1. Статус системного DNS
            if res.block_type in (
                BlockType.DNS_BLOCK_SPOOFING,
                BlockType.DNS_BLOCK_SPOOFING_TO_STUB,
            ):
                self.dns_status_text.value = "⚠️ Подмена (спуфинг)"
                self.dns_status_text.color = ft.Colors.ORANGE
                self.dns_detail_text.value = res.details.get("reason") or "Обнаружен спуфинг ответа"
            elif sys_data.get("status") == "ok" and sys_data.get("ips"):
                self.dns_status_text.value = "✅ Работает"
                self.dns_status_text.color = ft.Colors.GREEN
                self.dns_detail_text.value = f"Резолв в норме ({sys_data['ips'][0]})"
            else:
                self.dns_status_text.value = "❌ Ошибка DNS"
                self.dns_status_text.color = ft.Colors.RED
                self.dns_detail_text.value = sys_data.get("error_msg") or "Системный резолвер не ответил"

            # 2. Статус эталонного DoH
            if res.block_type == BlockType.DNS_DOH_DOT_BLOCKED:
                self.doh_status_text.value = "❌ Заблокирован"
                self.doh_status_text.color = ft.Colors.RED
                self.doh_detail_text.value = "Эталонные DoH/DoT недоступны"
            elif ref_data.get("status") == "ok" and ref_data.get("ips"):
                self.doh_status_text.value = "✅ Доступен"
                self.doh_status_text.color = ft.Colors.GREEN
                resolver_name = ref_data.get("resolver_name") or "DoH активен"
                self.doh_detail_text.value = resolver_name.replace("https://", "").split("/")[0]
            else:
                self.doh_status_text.value = "⚠️ Недоступен"
                self.doh_status_text.color = ft.Colors.ORANGE
                self.doh_detail_text.value = ref_data.get("error_msg") or "Нет ответа от DoH"
        except Exception as err:
            self.dns_status_text.value = "⚠️ Сбой проверки"
            self.dns_status_text.color = ft.Colors.ORANGE
            self.dns_detail_text.value = f"{type(err).__name__}: {err}"
            self.doh_status_text.value = "❓ Неизвестно"
            self.doh_status_text.color = ft.Colors.GREY_500
        self._safe_update()

    async def _check_tspu_summary(self):
        try:
            probe_domains = [
                "youtube.com",
                "telegram.org",
                "github.com",
                "google.com",
                "vk.com",
                "yandex.ru",
            ]
            config = SiteCheckerConfig.quick(
                concurrency={"max_domains": len(probe_domains)},
                tls={"cross_sni_enabled": False},
            )
            checker = BatchChecker(config=config)
            batch_res = await checker.check_domains(probe_domains)
            results = batch_res.results

            def is_up(d: str) -> bool:
                r = results.get(d)
                return r is not None and r.status == QuickStatus.ACCESSIBLE

            blocked_foreign_up = sum(1 for d in ("youtube.com", "telegram.org") if is_up(d))
            accessible_foreign_up = sum(1 for d in ("github.com", "google.com") if is_up(d))
            russian_up = sum(1 for d in ("vk.com", "yandex.ru") if is_up(d))

            if blocked_foreign_up == 0 and accessible_foreign_up == 0 and russian_up == 0:
                self.tspu_status_text.value = "📡 Нет сети"
                self.tspu_status_text.color = ft.Colors.RED
                self.tspu_detail_text.value = "Контрольные домены не отвечают"
            elif blocked_foreign_up == 2 and accessible_foreign_up == 2 and russian_up == 2:
                self.tspu_status_text.value = "🟢 Без блокировок"
                self.tspu_status_text.color = ft.Colors.GREEN
                self.tspu_detail_text.value = f"Все {len(probe_domains)} контрольных доменов доступны"
            elif russian_up == 2 and accessible_foreign_up == 0 and blocked_foreign_up == 0:
                self.tspu_status_text.value = "🔒 Белый список"
                self.tspu_status_text.color = ft.Colors.ORANGE
                self.tspu_detail_text.value = "Доступны только российские ресурсы"
            elif accessible_foreign_up >= 1 and blocked_foreign_up == 0:
                self.tspu_status_text.value = "🛡️ Активен (чёрный список)"
                self.tspu_status_text.color = ft.Colors.ORANGE
                self.tspu_detail_text.value = f"Фильтрация заблокированных ({batch_res.total_elapsed_ms:.0f} мс)"
            else:
                self.tspu_status_text.value = "⚠️ Выборочная фильтрация"
                self.tspu_status_text.color = ft.Colors.ORANGE
                self.tspu_detail_text.value = f"Часть ресурсов ограничена ({batch_res.total_elapsed_ms:.0f} мс)"
        except Exception as err:
            self.tspu_status_text.value = "⚠️ Ошибка зонда"
            self.tspu_status_text.color = ft.Colors.ORANGE
            self.tspu_detail_text.value = f"{type(err).__name__}: {err}"
        self._safe_update()

    # ============================================================
    # Статус и обновление локальных баз (РКН + GeoIP)
    # ============================================================
    async def _refresh_db_statuses(self):
        # 1. Статус реестра РКН
        if self.registry is None:
            self.registry = getattr(self.state, "rkn_registry", None)
        if self.registry is not None:
            if not self.registry.enabled:
                self.rkn_info_text.value = "Сверка с реестром отключена в настройках"
            else:
                stats = await self.registry.get_stats()
                self.rkn_info_text.value = RKNRegistry.format_stats(stats)
        else:
            self.rkn_info_text.value = "Реестр не инициализирован"

        # 2. Статус GeoIP
        geo_info = await asyncio.to_thread(get_local_db_info)
        if geo_info is None:
            self.geoip_info_text.value = "База GeoIP не загружена (определение стран IP отключено)"
        else:
            size_mb = geo_info["size_bytes"] / (1024 * 1024)
            stale_mark = " · устарела" if is_db_stale() else " · актуальна"
            self.geoip_info_text.value = (
                f"Версия: {geo_info['month']} · {size_mb:.1f} МБ{stale_mark}\n"
                f"Файл: {geo_info['path']}"
            )
        self._safe_update()

    def _on_update_rkn(self, e):
        if not self._rkn_updating and self.registry is not None:
            self.page.run_task(self._run_rkn_update)

    async def _run_rkn_update(self):
        if self.registry is None:
            return
        self._rkn_updating = True
        self.rkn_update_btn.disabled = True
        self.rkn_progress.visible = True
        self.rkn_progress.value = None
        self.rkn_progress_label.visible = True
        self.rkn_progress_label.value = "Подключение к зеркалу реестра..."
        self._safe_update()

        prev_progress = self.registry.progress
        def _on_progress(msg: str, percent: Optional[float] = None, done: bool = False):
            self.rkn_progress.value = percent
            self.rkn_progress_label.value = msg
            self._safe_update()

        self.registry.progress = _on_progress
        try:
            ok, message = await self.registry.force_update()
            self.rkn_progress_label.value = f"{'✅' if ok else '⚠️'} {message}"
            await self._refresh_db_statuses()
        except Exception as err:
            self.rkn_progress_label.value = f"❌ Ошибка: {err}"
        finally:
            self.registry.progress = prev_progress
            self.rkn_progress.visible = False
            self._rkn_updating = False
            self.rkn_update_btn.disabled = False
            self._safe_update()

    def _on_update_geoip(self, e):
        if not self._geoip_updating:
            self.page.run_task(self._run_geoip_update)

    async def _run_geoip_update(self):
        self._geoip_updating = True
        self.geoip_update_btn.disabled = True
        self.geoip_progress.visible = True
        self.geoip_progress.value = None
        self.geoip_progress_label.visible = True
        self.geoip_progress_label.value = "Запрос базы с db-ip.com..."
        self._safe_update()

        def _on_geoip_progress(downloaded: int, total: Optional[int]):
            dl_mb = downloaded / (1024 * 1024)
            if total and total > 0:
                self.geoip_progress.value = min(1.0, downloaded / total)
                tot_mb = total / (1024 * 1024)
                self.geoip_progress_label.value = f"Загрузка: {dl_mb:.1f} из {tot_mb:.1f} МБ"
            else:
                self.geoip_progress.value = None
                self.geoip_progress_label.value = f"Загружено: {dl_mb:.1f} МБ"
            self._safe_update()

        try:
            res = await download_geoip_db(progress_callback=_on_geoip_progress, force=True)
            size_mb = res["size_bytes"] / (1024 * 1024)
            self.geoip_progress_label.value = f"✅ GeoIP обновлена ({res['month']}, {size_mb:.1f} МБ)"
            await self._refresh_db_statuses()
        except Exception as err:
            self.geoip_progress_label.value = f"❌ Ошибка загрузки GeoIP: {err}"
        finally:
            self.geoip_progress.visible = False
            self._geoip_updating = False
            self.geoip_update_btn.disabled = False
            self._safe_update()

    def _safe_update(self):
        try:
            self.page.update()
        except Exception:
            pass
