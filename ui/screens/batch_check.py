import flet as ft
from ui.app_state import AppState
from lib.site_checker import BatchChecker, SiteCheckerConfig, QuickStatus
from lib.user_settings import build_site_checker_config, get_domain_presets


def _border_all(width: float, color) -> ft.Border:
    """Универсальный способ задать одинаковую границу со всех сторон."""
    side = ft.BorderSide(width=width, color=color)
    return ft.Border(left=side, top=side, right=side, bottom=side)


def _safe_color(*names, fallback=None):
    """Безопасно достаёт цвет из ft.Colors по имени."""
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
_COLOR_OUTLINE = _safe_color("OUTLINE", "OUTLINE_VARIANT", fallback="#CCCCCC")
_COLOR_ERROR = _safe_color("ERROR", fallback="#B00020")
_COLOR_GREEN = _safe_color("GREEN", fallback="#4CAF50")
_COLOR_ORANGE = _safe_color("ORANGE", fallback="#FF9800")
_COLOR_BLUE = _safe_color("BLUE", fallback="#2196F3")


class BatchCheckScreen:
    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.domains_input = ft.TextField(
            label="Список доменов (один на строку)",
            multiline=True,
            min_lines=10,
            max_lines=20,
            expand=True,
        )
        self.input_container = ft.Container(content=self.domains_input)
        self.result_container = ft.Container()
        self.progress = ft.ProgressRing(visible=False, width=24, height=24)
        self.status_text = ft.Text("", size=14, italic=True)
        self.new_check_button = ft.Button(
            content="Новая проверка",
            icon=ft.Icons.REFRESH,
            on_click=self._on_new_check,
            visible=False,
        )
        self.preset_dropdown = ft.Dropdown(
            label="Пресет доменов",
            width=240,
            options=[],
            on_select=self._on_preset_selected,
        )
        # Flet 1.x: FilePicker — сервис, саморегистрируется в конструкторе.
        # ВАЖНО: держим ссылку в поле — Flet выгружает сервисы без живых
        # Python-ссылок. Никаких page.overlay / page.add не нужно.
        self.file_picker = ft.FilePicker()

    def build(self):
        presets = get_domain_presets()
        self.preset_dropdown.options = [
            ft.dropdown.Option(key=name, text=f"{name} ({len(doms)})")
            for name, doms in presets.items()
        ]
        self.preset_dropdown.visible = bool(presets)
        return ft.Column(
            [
                ft.Text("Проверка списка доменов", size=28, weight=ft.FontWeight.BOLD),
                ft.Divider(),
                self.input_container,
                ft.Row(
                    [
                        self.preset_dropdown,
                        ft.Button(
                            content="Загрузить файл",
                            icon=ft.Icons.UPLOAD_FILE,
                            on_click=self._on_load_file,
                        ),
                        ft.Button(
                            content="Начать проверку",
                            icon=ft.Icons.PLAY_ARROW,
                            on_click=self._on_start_check,
                        ),
                        self.new_check_button,
                        self.progress,
                        self.status_text,
                    ],
                    spacing=10,
                    alignment=ft.MainAxisAlignment.START,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    wrap=True,  # Перенос элементов на узких экранах
                ),
                ft.Divider(),
                self.result_container,
            ],
            spacing=20,
            expand=True,
            scroll=ft.ScrollMode.AUTO,
        )

    def _read_picked_text(self, f) -> str:
        """Читаем содержимое выбранного файла.
        В web-режиме f.path недоступен, поэтому сначала пробуем bytes
        (для этого pick_files вызывается с with_data=True), затем путь.
        """
        data = getattr(f, "bytes", None)
        if data:
            return data.decode("utf-8", errors="replace")
        path = getattr(f, "path", None)
        if path:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read()
        raise RuntimeError("Файл не содержит данных, а путь недоступен (web-режим?)")

    async def _on_load_file(self, e):
        try:
            # pick_files() асинхронный и возвращает list[FilePickerFile]
            # напрямую. allowed_extensions действует только с file_type=CUSTOM.
            files = await self.file_picker.pick_files(
                dialog_title="Выберите файл с доменами",
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["txt"],
                allow_multiple=False,
                with_data=True,
            )
            if not files:
                self.status_text.value = "Выбор файла отменён"
                return
            try:
                content = self._read_picked_text(files[0])
            except Exception as ex:
                self.result_container.content = ft.Text(
                    f"❌ Ошибка чтения файла: {ex}", color=_COLOR_ERROR
                )
                return
            self.domains_input.value = content
            self.status_text.value = f"Загружено: {files[0].name}"
        except Exception as ex:
            self.result_container.content = ft.Text(
                f"❌ Ошибка выбора файла: {ex}", color=_COLOR_ERROR
            )
        self.page.update()

    def _on_new_check(self, e):
        """Возвращаем интерфейс к состоянию ввода, список сохраняется."""
        self.input_container.visible = True
        self.new_check_button.visible = False
        self.result_container.content = None
        self.status_text.value = ""
        self.progress.visible = False
        self.page.update()

    def _on_preset_selected(self, e):
        name = e.control.value
        presets = get_domain_presets()
        if name in presets:
            self.domains_input.value = "\n".join(presets[name])
            self.status_text.value = f"Загружен пресет: {name}"
            self.page.update()

    async def _on_start_check(self, e):
        domains_text = (self.domains_input.value or "").strip()
        if not domains_text:
            self.result_container.content = ft.Text(
                "⚠️ Введите список доменов для проверки", color=_COLOR_ORANGE
            )
            self.page.update()
            return
        domains = [d.strip() for d in domains_text.split("\n") if d.strip()]
        if not domains:
            self.result_container.content = ft.Text(
                "⚠️ Не найдено валидных доменов", color=_COLOR_ORANGE
            )
            self.page.update()
            return
        self.input_container.visible = False
        self.new_check_button.visible = False
        self.progress.visible = True
        self.status_text.value = f"Проверяем {len(domains)} доменов..."
        self.status_text.italic = True
        self.result_container.content = ft.Text(
            "Идёт диагностика... это займёт несколько секунд", italic=True
        )
        # Явный update перед долгим await: в 1.0 автосамообновление
        # происходит только после выхода из хендлера.
        self.page.update()
        try:
            config = build_site_checker_config(mode="quick")
            checker = BatchChecker(config=config)
            results = await checker.check_domains(domains)
            self._render_results(results.results)
            self.status_text.value = f"Проверено за {results.total_elapsed_ms:.0f} мс"
        except Exception as ex:
            self.result_container.content = ft.Text(
                f"❌ Ошибка диагностики: {ex}", color=_COLOR_ERROR
            )
            self.status_text.value = ""
        finally:
            self.progress.visible = False
            self.new_check_button.visible = True
            self.page.update()

    def _render_results(self, results: dict):
        # Безопасное определение ширины с фолбэком на компактный режим
        w = self.page.width or getattr(getattr(self.page, "window", None), "width", None) or 400
        is_narrow = w < 760

        # Адаптивная ширина колонки домена:
        # на узких экранах — 125px, на широких — 200px.
        # Плюс overflow=ELLIPSIS и max_lines=1, чтобы длинные поддомены
        # аккуратно обрезались многоточием и не сжимали статус справа.
        domain_col_width = 125 if is_narrow else 200

        domain_rows = []
        accessible_count = 0
        partially_count = 0
        blocked_count = 0
        for domain, r in results.items():
            if r is None:
                status_icon, status_text, detail = "❓", "нет данных", ""
                blocked_count += 1
            elif r.status == QuickStatus.ACCESSIBLE:
                status_icon, status_text, detail = "✅", "работает", ""
                accessible_count += 1
            elif r.status == QuickStatus.PARTIALLY_BLOCKED:
                status_icon, status_text = "⚠️", "частично доступен"
                detail = f" — {r.block_type.value}" if r.block_type else ""
                # Если библиотека отдала разбивку по IP — показываем её.
                working = getattr(r, "working_ips", None) or []
                blocked_ips = getattr(r, "blocked_ips", None) or []
                if working and blocked_ips:
                    detail += (
                        f" (работает {len(working)}/{len(working) + len(blocked_ips)} IP)"
                    )
                partially_count += 1
            else:
                status_icon, status_text = "❌", "недоступен"
                detail = f" — {r.block_type.value}" if r.block_type else ""
                blocked_count += 1
            domain_rows.append(
                ft.Row(
                    [
                        ft.Text(
                            domain,
                            width=domain_col_width,
                            weight=ft.FontWeight.W_500,
                            overflow=ft.TextOverflow.ELLIPSIS,
                            max_lines=1,
                        ),
                        ft.Text(status_icon, width=24),
                        ft.Text(f"{status_text}{detail}", expand=True, size=13),
                    ],
                    alignment=ft.MainAxisAlignment.START,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                )
            )
        stat_rows = [
            ft.Text(
                f"✅ Доступно: {accessible_count}", size=14, color=_COLOR_GREEN
            ),
            ft.Text(
                f"⚠️ Частично заблокировано: {partially_count}",
                size=14,
                color=_COLOR_ORANGE,
            ),
            ft.Text(
                f"❌ Заблокировано: {blocked_count}", size=14, color=_COLOR_ERROR
            ),
        ]
        summary = ft.Container(
            content=ft.Column(
                [
                    ft.Text("📊 Статистика", size=18, weight=ft.FontWeight.BOLD),
                    ft.Row(stat_rows, spacing=20, wrap=True),
                ],
                spacing=8,
            ),
            padding=16,
            border_radius=10,
            bgcolor=_COLOR_SURFACE,
        )
        domains_block = ft.Container(
            content=ft.Column(domain_rows, spacing=4),
            padding=16,
            border=_border_all(1, _COLOR_OUTLINE),
            border_radius=10,
        )
        self.result_container.content = ft.Column(
            [summary, domains_block], spacing=16
        )
