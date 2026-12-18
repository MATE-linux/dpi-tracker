import asyncio

import flet as ft
from ui.app_state import AppState
from ui.screens.startup import StartupScreen
from ui.screens.dashboard import DashboardScreen
from ui.screens.tspu_check import TSPUCheckScreen
from ui.screens.single_check import SingleCheckScreen
from ui.screens.batch_check import BatchCheckScreen
from ui.screens.dns_check import DNSCheckScreen
from ui.screens.settings import SettingsScreen
from lib.rkn_registry import RKNRegistry, read_registry_settings


async def _safe_prefs_get(prefs, key: str, default=None, attempts: int = 3):
    """prefs.get, который НЕ роняет сессию.

    SharedPreferences ходят через invoke_method с 10-секундным таймаутом:
    если Flutter-движок занят/перезапускает view (софтверный рендеринг,
    медленный старт, закрытие окна), ответ не приходит и invoke бросает
    RuntimeError. Раньше он умирал в main() и убивал ВСЮ сессию — в логе
    это выглядит как «Unhandled error in main() handler» ->
    FlutterEngineRemoveView 'kInvalidArguments' -> приложение падает в шелл.
    Теперь: до 3 попыток с паузой, затем — значение по умолчанию.
    """
    for attempt in range(1, attempts + 1):
        try:
            return await prefs.get(key)
        except Exception as err:
            if attempt == attempts:
                print(
                    f"⚠️ prefs.get('{key}') недоступен после {attempts} попыток: "
                    f"{type(err).__name__}: {err} — работаем со значением по умолчанию",
                    flush=True,
                )
                return default
            await asyncio.sleep(1.0)


async def main(page: ft.Page):



    page.title = "DPI Tracker"
    page.window.width = 1200
    page.window.height = 800

    state = AppState(page)
    # prefs ходят через invoke_method: если движок занят/умирает, RuntimeError
    # отсюда раньше валил всю сессию (приложение падало в шелл). Переживаем.
    try:
        await state.load_state()
    except Exception as err:
        import traceback

        print(
            f"⚠️ load_state не удался, продолжаем с настройками по умолчанию: "
            f"{type(err).__name__}: {err}\n{traceback.format_exc()}",
            flush=True,
        )

    # saved_ui_mode: None (первый запуск) -> /startup, иначе -> /dashboard.
    # НЕ используем state.ui_mode (там дефолт "basic" — всегда truthy).
    saved_ui_mode = await _safe_prefs_get(state.prefs, "ui_mode")

    # === Реестр РКН: один общий экземпляр на всё приложение ===
    # Экраны берут state.rkn_registry — загрузка идёт один раз, а не на каждом экране.
    # ВАЖНО: настройки реестра читаем прямо из prefs, НЕ полагаясь на
    # атрибуты AppState (в вашем app_state.py их нет — там падало с
    # AttributeError: 'AppState' object has no attribute 'registry_ttl_hours').
    registry = RKNRegistry()
    state.rkn_registry = registry
    reg_cfg = await read_registry_settings(state.prefs)
    registry.set_enabled(reg_cfg["enabled"])
    registry.set_ttl(reg_cfg["ttl_hours"])
    if reg_cfg["mirror_url"]:
        registry.set_mirrors([reg_cfg["mirror_url"]])

    # Фоновая загрузка/обновление реестра при старте (UI не блокируется).
    # Если базы нет или она устарела — скачается; если свежая — нет.
    if registry.enabled:
        asyncio.create_task(registry.ensure_loaded())

    screens = {
        "startup": StartupScreen(page, state),
        "dashboard": DashboardScreen(page, state),
        "tspu": TSPUCheckScreen(page, state),
        "single": SingleCheckScreen(page, state),
        "batch": BatchCheckScreen(page, state),
        "dns": DNSCheckScreen(page, state),
        "settings": SettingsScreen(page, state),
    }

    def route_change(e):
        # ЗАЩИТА ОТ «ЗАВИСАНИЙ»: если построение экрана упало с исключением,
        # раньше приложение молча умирало для пользователя — views были
        # очищены, а новый вид не отправлялся (page.update() не выполнялся):
        # окно переставало отвечать, и оставалось только его закрыть.
        # Теперь ошибка печатается в консоль И показывается на экране,
        # а навигация остаётся живой.
        screen_name = e.route.lstrip("/")
        try:
            _route_change_inner(e, screen_name)
        except Exception as err:
            import traceback

            tb = traceback.format_exc()
            print(f"\n❌ Ошибка открытия экрана «{screen_name}»: {err}\n{tb}", flush=True)
            try:
                page.views.clear()
                page.views.append(
                    ft.View(
                        route=e.route,
                        controls=[
                            _error_view(screen_name, err, tb),
                        ],
                    )
                )
                page.update()
            except Exception:
                pass

    def _error_view(screen_name: str, err: Exception, tb: str) -> ft.Control:
        return ft.Container(
            content=ft.Column(
                [
                    ft.Icon(ft.Icons.ERROR_OUTLINE, color=ft.Colors.RED, size=40),
                    ft.Text(
                        f"Не удалось открыть экран «{screen_name}»",
                        size=20,
                        weight=ft.FontWeight.BOLD,
                    ),
                    ft.Text(
                        f"{type(err).__name__}: {err}",
                        color=ft.Colors.RED,
                        selectable=True,
                    ),
                    ft.Container(
                        content=ft.Text(
                            tb,
                            size=11,
                            font_family="monospace",
                            selectable=True,
                        ),
                        bgcolor=ft.Colors.SURFACE_CONTAINER,
                        padding=10,
                        border_radius=6,
                    ),
                    ft.Row(
                        [
                            ft.Button(
                                content="На дашборд",
                                icon=ft.Icons.DASHBOARD,
                                on_click=lambda _: page.navigate("/dashboard"),
                            ),
                            ft.Button(
                                content="На стартовый экран",
                                icon=ft.Icons.HOME,
                                on_click=lambda _: page.navigate("/startup"),
                            ),
                        ],
                        spacing=10,
                    ),
                ],
                spacing=12,
                scroll=ft.ScrollMode.AUTO,
                expand=True,
            ),
            padding=20,
        )

    def _route_change_inner(e, screen_name):
        page.views.clear()

        if screen_name not in screens:
            screen_name = "dashboard" if saved_ui_mode else "startup"

        screen = screens[screen_name]

        # Если это главный интерфейс, добавляем NavigationRail
        if screen_name != "startup":
            controls = [
                ft.Row(
                    [
                        ft.NavigationRail(
                            selected_index=get_screen_index(screen_name),
                            label_type=ft.NavigationRailLabelType.ALL,
                            min_width=75,
                            min_extended_width=150,
                            destinations=[
                                ft.NavigationRailDestination(icon=ft.Icons.DASHBOARD_OUTLINED, selected_icon=ft.Icons.DASHBOARD, label="Дашборд"),
                                ft.NavigationRailDestination(icon=ft.Icons.SHIELD_OUTLINED, selected_icon=ft.Icons.SHIELD, label="ТСПУ"),
                                ft.NavigationRailDestination(icon=ft.Icons.SEARCH_OUTLINED, selected_icon=ft.Icons.SEARCH, label="Домен"),
                                ft.NavigationRailDestination(icon=ft.Icons.LIST_ALT_OUTLINED, selected_icon=ft.Icons.LIST_ALT, label="Список"),
                                ft.NavigationRailDestination(icon=ft.Icons.DNS_OUTLINED, selected_icon=ft.Icons.DNS, label="DNS"),
                                ft.NavigationRailDestination(icon=ft.Icons.SETTINGS_OUTLINED, selected_icon=ft.Icons.SETTINGS, label="Настройки"),
                            ],
                            on_change=lambda ev: page.navigate(f"/{['dashboard', 'tspu', 'single', 'batch', 'dns', 'settings'][ev.control.selected_index]}"),
                        ),
                        ft.VerticalDivider(width=1),
                        ft.Container(content=screen.build(), expand=True, padding=20),
                    ],
                    expand=True,
                )
            ]
        else:
            controls = [screen.build()]

        page.views.append(
            ft.View(
                route=e.route,
                controls=controls,
            )
        )
        page.update()

    def get_screen_index(screen_name):
        screen_names = ["dashboard", "tspu", "single", "batch", "dns", "settings"]
        return screen_names.index(screen_name) if screen_name in screen_names else 0

    async def view_pop(e):
        page.views.pop()
        top_view = page.views[-1]
        await page.push_route(top_view.route)

    page.on_route_change = route_change
    page.on_view_pop = view_pop

    initial_route = "/dashboard" if saved_ui_mode else "/startup"
    page.navigate(initial_route)


if __name__ == "__main__":
    ft.run(main)
