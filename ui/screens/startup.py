import asyncio

import flet as ft
from ui.app_state import AppState

# Модуль реестра может отсутствовать или быть старым — стартовый экран
# не должен из-за этого падать
try:
    from lib.rkn_registry import RKNRegistry
except Exception:
    RKNRegistry = None


class StartupScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.selected_mode = state.ui_mode
        self.selected_theme = "dark" if state.theme_mode == ft.ThemeMode.DARK else "light"

        # Реестр РКН: включён ли + контролы статуса/обновления.
        # Флаг живёт на объекте реестра (state.rkn_registry), а не в AppState.
        # Обращения только через getattr: работаем с ЛЮБОЙ версией объекта.
        _reg = getattr(state, "rkn_registry", None)
        try:
            self.registry_enabled = (
                bool(getattr(_reg, "enabled", True)) if _reg is not None else True
            )
        except Exception:
            self.registry_enabled = True
        self.registry_status = ft.Text(
            "Статистика реестра загружается...", size=13, color=ft.Colors.GREY_500
        )
        # Прогрессбар: value=None -> «неопределённый» режим, 0..1 -> процент
        self.registry_progress = ft.ProgressBar(bar_height=6, visible=False, expand=True)
        self.registry_update_button = ft.Button(
            content="Обновить реестр",
            icon=ft.Icons.CLOUD_DOWNLOAD,
            on_click=self._on_update_registry,
        )
    def build(self):
        # Живой прогресс реестра (в т.ч. от фоновых загрузок), пока виден этот экран
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None:
            registry.progress = self._on_registry_progress
        # Фоново подтягиваем статистику реестра (без блокировки UI)
        try:
            asyncio.create_task(self._refresh_registry_status())
        except Exception:
            pass

        return ft.Container(
            content=ft.Column(
                [
                    ft.Icon(ft.Icons.SHIELD, size=80, color=ft.Colors.BLUE),
                    ft.Text("DPI Tracker", size=32, weight=ft.FontWeight.BOLD),
                    ft.Text("Система мониторинга сетевых блокировок", size=16),
                    ft.Divider(),
                    ft.Text("Выберите режим интерфейса:", size=18, weight=ft.FontWeight.W_500),
                    ft.RadioGroup(
                        content=ft.Column([
                            ft.Radio(value="basic", label="🟢 Базовый — только суть (статус, тип блокировки, уверенность)"),
                            ft.Radio(value="engineering", label="🔴 Инженерный — расширенная информация, логи, сырые данные"),
                        ]),
                        value=self.selected_mode,
                        on_change=self._on_mode_change,
                    ),
                    ft.Divider(),
                    ft.Text("Выберите тему:", size=18, weight=ft.FontWeight.W_500),
                    ft.RadioGroup(
                        content=ft.Column([
                            ft.Radio(value="light", label="☀️ Светлая"),
                            ft.Radio(value="dark", label="🌙 Тёмная"),
                        ]),
                        value=self.selected_theme,
                        on_change=self._on_theme_change,
                    ),
                    ft.Divider(),
                    ft.Text("Проверка по реестру РКН:", size=18, weight=ft.FontWeight.W_500),
                    ft.Switch(
                        label="Сверять домены с реестром РКН при проверках",
                        value=self.registry_enabled,
                        on_change=self._on_registry_toggle,
                    ),
                    self.registry_status,
                    ft.Row(
                        [self.registry_update_button, self.registry_progress],
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Divider(),
                    ft.Button(content="Продолжить", icon=ft.Icons.ARROW_FORWARD, on_click=self._on_continue),
                ],
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=20,
                scroll=ft.ScrollMode.AUTO,
                expand=True,
            ),
            padding=ft.Padding.symmetric(vertical=24, horizontal=20),
            expand=True,
        )

    # ---------- реестр РКН ----------

    async def _refresh_registry_status(self):
        try:
            registry = getattr(self.state, "rkn_registry", None)
            if registry is None:
                self.registry_status.value = "Реестр недоступен (не инициализирован)"
            else:
                stats = await registry.get_stats()
                if RKNRegistry is not None:
                    self.registry_status.value = RKNRegistry.format_stats(stats)
                else:
                    self.registry_status.value = (
                        f"Реестр: {stats.get('total', 0)} доменов"
                    )
        except Exception as err:
            import traceback

            print(f"⚠️ Не удалось получить статистику реестра: {err}", flush=True)
            print(traceback.format_exc(), flush=True)
            self.registry_status.value = (
                f"Статистика недоступна: {type(err).__name__}: {err}"
            )
        try:
            if self.registry_status.page is not None:
                self.page.update()
        except Exception:
            pass

    def _on_registry_progress(self, text: str, percent=None, done=False):
        """Живая обратная связь от загрузки реестра (колбэк RKNRegistry).

        НИКОГДА не бросает исключений: вызывается из фоновой задачи загрузки.
        """
        try:
            self.registry_status.value = text
            self.registry_progress.visible = not done
            # value=None -> «неопределённый» режим (размер файла неизвестен)
            self.registry_progress.value = percent
            if self.registry_status.page is not None:
                self.page.update()
        except Exception:
            pass

    async def _on_registry_toggle(self, e):
        self.registry_enabled = e.control.value
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None:
            try:
                registry.set_enabled(self.registry_enabled)
            except Exception as err:
                print(f"⚠️ set_enabled: {err}", flush=True)
        # Персистим прямо в prefs — AppState не требует новых атрибутов.
        # prefs может быть недоступен (движок занят/умирает) — не роняем UI.
        try:
            await self.state.prefs.set("registry_check_enabled", self.registry_enabled)
        except Exception as err:
            print(f"⚠️ prefs.set(registry_check_enabled): {err}", flush=True)

    async def _on_update_registry(self, e):
        registry = getattr(self.state, "rkn_registry", None)
        if registry is None:
            self.registry_status.value = "Реестр недоступен (не инициализирован)"
            self.page.update()
            return
        if not hasattr(registry, "force_update"):
            self.registry_status.value = (
                "Обновление недоступно: устаревший модуль реестра (нет force_update)"
            )
            self.page.update()
            return
        self.registry_update_button.disabled = True
        self.registry_progress.visible = True
        self.registry_progress.value = None  # пока размер неизвестен
        self.registry_status.value = "Обновляю реестр..."
        self.page.update()
        try:
            ok, msg = await registry.force_update()
        except Exception as err:
            import traceback

            print(f"⚠️ force_update: {err}", flush=True)
            print(traceback.format_exc(), flush=True)
            ok, msg = False, f"Ошибка обновления: {type(err).__name__}: {err}"
        self.registry_update_button.disabled = False
        self.registry_progress.visible = False
        self.registry_status.value = msg
        self.page.update()

    # ---------- остальное ----------

    def _on_mode_change(self, e):
        self.selected_mode = e.control.value

    def _on_theme_change(self, e):
        self.selected_theme = e.control.value

    async def _on_continue(self, e):

        from lib.user_settings import get_settings_path, load_user_settings, save_user_settings

        if not get_settings_path().exists():
            save_user_settings(load_user_settings())



        # Сохранение режима/темы идёт через prefs (invoke_method): если движок
        # занят/умирает, исключение не должно помешать переходу на дашборд.
        try:
            await self.state.set_ui_mode(self.selected_mode)
        except Exception as err:
            print(f"⚠️ set_ui_mode: {type(err).__name__}: {err}", flush=True)
        try:
            theme_map = {"light": ft.ThemeMode.LIGHT, "dark": ft.ThemeMode.DARK}
            await self.state.set_theme_mode(theme_map[self.selected_theme])
        except Exception as err:
            print(f"⚠️ set_theme_mode: {type(err).__name__}: {err}", flush=True)

        # Если реестр включён — грузим/обновляем его в фоне,
        # не блокируя переход на дашборд
        registry = getattr(self.state, "rkn_registry", None)
        if registry is not None and bool(getattr(registry, "enabled", True)):
            try:
                asyncio.create_task(registry.ensure_loaded())
            except Exception as err:
                print(f"⚠️ ensure_loaded не запущен: {err}", flush=True)

        # Переходим на дашборд через новый API навигации
        self.page.navigate("/dashboard")
