import asyncio
import flet as ft
from ui.app_state import AppState
from lib.site_checker import BatchChecker, SiteCheckerConfig, QuickStatus

# Фиксированный список доменов для диагностики
DOMAIN_GROUPS = {
    "blocked_foreign": {
        "youtube.com": ("YouTube", "📺"),
        "telegram.org": ("Telegram", "✈️"),
        "whatsapp.com": ("WhatsApp", "💬"),
    },
    "accessible_foreign": {
        "github.com": ("GitHub", "🐙"),
        "google.com": ("Google", "🔍"),
    },
    "russian": {
        "vk.com": ("ВКонтакте", "🔵"),
        "yandex.ru": ("Яндекс", "🟡"),
    },
}


def _border_all(width: float, color) -> ft.Border:
    """Универсальный способ задать одинаковую границу со всех сторон."""
    side = ft.BorderSide(width, color)
    return ft.Border(left=side, top=side, right=side, bottom=side)


def _safe_color(*names, fallback=None):
    """
    Безопасно достаёт цвет из ft.Colors по имени.
    Пробует несколько имён по порядку, возвращает первое найденное.
    Если ничего не нашлось — возвращает fallback (по умолчанию None).
    """
    for name in names:
        val = getattr(ft.Colors, name, None)
        if val is not None:
            return val
    return fallback


# Предзагружаем цвета, которые могут отличаться в разных версиях Flet
_COLOR_SURFACE = _safe_color(
    "SURFACE_VARIANT", "SURFACE_CONTAINER_HIGHEST", "SURFACE_CONTAINER", "SURFACE"
)
_COLOR_ON_SURFACE_VARIANT = _safe_color(
    "ON_SURFACE_VARIANT", "ON_SURFACE", fallback="#666666"
)
_COLOR_OUTLINE = _safe_color(
    "OUTLINE", "OUTLINE_VARIANT", fallback="#CCCCCC"
)
_COLOR_ERROR = _safe_color("ERROR", fallback="#B00020")
_COLOR_GREEN = _safe_color("GREEN", fallback="#4CAF50")
_COLOR_ORANGE = _safe_color("ORANGE", fallback="#FF9800")
_COLOR_ORANGE_ACCENT = _safe_color("ORANGE_ACCENT", "AMBER", fallback="#FFA000")


class TSPUCheckScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.result_container = ft.Container(
            content=ft.Text("Нажмите кнопку для начала проверки", italic=True),
            padding=20,
            border=_border_all(1, _COLOR_OUTLINE),
            border_radius=10,
        )
        self.status_text = ft.Text("", size=14, italic=True)
        self.progress = ft.ProgressRing(visible=False, width=24, height=24)

    def build(self):
        return ft.Column(
            [
                ft.Text("Быстрая диагностика", size=28, weight=ft.FontWeight.BOLD),
                ft.Text(
                    "Проверка доступности ключевых сервисов для определения режима фильтрации",
                    size=14,
                ),
                ft.Divider(),
                ft.Row(
                    [
                        # Компактная кнопка без вложенного Row —
                        # так она не растягивается на всю ширину внутри wrap=True
                        ft.FilledButton(
                            content="Запустить проверку",
                            icon=ft.Icons.PLAY_ARROW,
                            on_click=self._on_start_check,
                        ),
                        self.progress,
                        self.status_text,
                    ],
                    alignment=ft.MainAxisAlignment.START,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    wrap=True,  # Перенос на узких экранах
                ),
                ft.Divider(),
                ft.Text("Результат:", size=20, weight=ft.FontWeight.W_500),
                self.result_container,
            ],
            spacing=20,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    def _on_start_check(self, e):
        self.page.run_task(self._run_check)

    async def _run_check(self):
        self.progress.visible = True
        self.status_text.value = "Проверяем домены..."
        self.status_text.italic = True
        self.result_container.content = ft.Text(
            "Идёт диагностика... это займёт несколько секунд", italic=True
        )
        self.page.update()
        try:
            domains = []
            for group in DOMAIN_GROUPS.values():
                domains.extend(group.keys())
            config = SiteCheckerConfig.quick(
                concurrency={"max_domains": len(domains)},
                tls={"cross_sni_enabled": False},
            )
            checker = BatchChecker(config=config)
            results = await checker.check_domains(domains)
            verdict = self._make_verdict(results.results)
            self._render_results(results.results, verdict)
            self.status_text.value = (
                f"Проверено за {results.total_elapsed_ms:.0f} мс"
            )
        except Exception as ex:
            self.result_container.content = ft.Text(
                f"❌ Ошибка диагностики: {ex}", color=_COLOR_ERROR
            )
            self.status_text.value = ""
        finally:
            self.progress.visible = False
            self.page.update()

    def _make_verdict(self, results: dict) -> dict:
        def is_up(domain: str) -> bool:
            r = results.get(domain)
            return r is not None and r.status == QuickStatus.ACCESSIBLE

        blocked_foreign_up = sum(
            1 for d in DOMAIN_GROUPS["blocked_foreign"] if is_up(d)
        )
        accessible_foreign_up = sum(
            1 for d in DOMAIN_GROUPS["accessible_foreign"] if is_up(d)
        )
        russian_up = sum(1 for d in DOMAIN_GROUPS["russian"] if is_up(d))
        total_blocked_foreign = len(DOMAIN_GROUPS["blocked_foreign"])
        total_accessible_foreign = len(DOMAIN_GROUPS["accessible_foreign"])
        total_russian = len(DOMAIN_GROUPS["russian"])

        all_up = (
            blocked_foreign_up == total_blocked_foreign
            and accessible_foreign_up == total_accessible_foreign
            and russian_up == total_russian
        )
        none_up = (
            blocked_foreign_up == 0
            and accessible_foreign_up == 0
            and russian_up == 0
        )
        white_list = (
            russian_up == total_russian
            and blocked_foreign_up == 0
            and accessible_foreign_up == 0
        )
        black_list = (
            accessible_foreign_up == total_accessible_foreign
            and blocked_foreign_up == 0
            and russian_up == total_russian
        )

        if none_up:
            return {
                "title": "Нет интернета",
                "description": (
                    "Не отвечает ни один из проверяемых сервисов. "
                    "Проблема на уровне подключения или полное отключение сети."
                ),
                "icon": "📡",
                "color": _COLOR_ERROR,
            }
        if all_up:
            return {
                "title": "Интернет не блокируется",
                "description": (
                    "Все проверяемые сервисы доступны. "
                    "Система фильтрации не обнаружена или неактивна."
                ),
                "icon": "🟢",
                "color": _COLOR_GREEN,
            }
        if white_list:
            return {
                "title": "Режим «белый список»",
                "description": (
                    "Доступны только разрешённые российские сервисы (ВК, Яндекс). "
                    "Всё остальное отфильтровано. Похоже на изолированную сеть."
                ),
                "icon": "🔒",
                "color": _COLOR_ORANGE,
            }
        if black_list:
            return {
                "title": "Режим «чёрный список»",
                "description": (
                    "Точечная блокировка отдельных ресурсов (YouTube, Telegram, WhatsApp). "
                    "Остальные сервисы, включая GitHub и Google, доступны."
                ),
                "icon": "📋",
                "color": _COLOR_ORANGE_ACCENT,
            }
        return {
            "title": "Нестабильная фильтрация",
            "description": (
                "Часть сервисов недоступна, часть работает. "
                "Возможно, блокировки применяются выборочно или наблюдаются проблемы у провайдера."
            ),
            "icon": "⚠️",
            "color": _COLOR_ORANGE,
        }

    def _render_results(self, results: dict, verdict: dict):
        # Режим вёрстки определяется исключительно по ширине страницы
        is_narrow = self.page.width is not None and self.page.width < 520

        verdict_block = ft.Container(
            content=ft.Column(
                [
                    ft.Row(
                        [
                            ft.Text(verdict["icon"], size=32),
                            ft.Text(
                                verdict["title"],
                                size=22,
                                weight=ft.FontWeight.BOLD,
                                color=verdict["color"],
                            ),
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        wrap=True,
                    ),
                    ft.Text(verdict["description"], size=14),
                ],
                spacing=8,
            ),
            padding=16,
            border_radius=10,
            bgcolor=_COLOR_SURFACE,
        )

        group_titles = {
            "blocked_foreign": "Западные сервисы (часто блокируются)",
            "accessible_foreign": "Западные сервисы (обычно доступны)",
            "russian": "Российские сервисы",
        }

        domain_rows = []
        for group_key, group_title in group_titles.items():
            domain_rows.append(
                ft.Text(
                    group_title,
                    size=13,
                    weight=ft.FontWeight.W_600,
                    color=_COLOR_ON_SURFACE_VARIANT,
                )
            )
            for domain, (name, icon) in DOMAIN_GROUPS[group_key].items():
                r = results.get(domain)
                if r is None:
                    status_icon = "❓"
                    status_text = "нет данных"
                    detail = ""
                elif r.status == QuickStatus.ACCESSIBLE:
                    status_icon = "✅"
                    status_text = "работает"
                    detail = ""
                else:
                    status_icon = "❌"
                    status_text = "недоступен"
                    detail = (
                        f" — {r.block_type.value}" if r.block_type else ""
                    )

                if is_narrow:
                    # Узкий экран (<520px): двухстрочная вёрстка,
                    # чтобы длинный статус (например, "недоступен — tls_handshake_timeout")
                    # не рвался по 2–3 буквы в столбик.
                    name_row = ft.Row(
                        [
                            ft.Text(
                                f"{icon} {name}",
                                weight=ft.FontWeight.W_500,
                                expand=True,
                            ),
                            ft.Text(status_icon),
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        # строго БЕЗ wrap=True — внутри Column это не нужно
                    )
                    status_line = ft.Text(
                        f"{status_text}{detail}",
                        size=12,
                        color=_COLOR_ON_SURFACE_VARIANT,
                    )
                    domain_rows.append(
                        ft.Column(
                            [name_row, status_line],
                            spacing=2,
                        )
                    )
                else:
                    # Широкий экран: однострочная вёрстка
                    domain_rows.append(
                        ft.Row(
                            [
                                ft.Text(f"{icon} {name}", width=160),
                                ft.Text(status_icon, width=24),
                                ft.Text(
                                    f"{status_text}{detail}",
                                    size=13,
                                    expand=True,
                                ),
                            ],
                            alignment=ft.MainAxisAlignment.START,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            # строго БЕЗ wrap=True — Expanded внутри Wrap ломает расчёт
                        )
                    )
            domain_rows.append(ft.Container(height=8))

        domains_block = ft.Container(
            content=ft.Column(domain_rows, spacing=4),
            padding=16,
            border=_border_all(1, _COLOR_OUTLINE),
            border_radius=10,
        )

        self.result_container.content = ft.Column(
            [verdict_block, domains_block], spacing=16
        )
