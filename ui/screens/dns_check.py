import asyncio
import csv
import enum
import io
import json
from datetime import datetime
from itertools import groupby
from pathlib import Path
from typing import Any, List, Optional
import flet as ft
from ui.app_state import AppState
from lib.paths import get_exports_dir
from lib.user_settings import get_domain_presets, load_user_settings


class DNSCheckScreen:
    DEFAULT_RESOLVERS: List[str] = [
        "udp://8.8.8.8",
        "https://cloudflare-dns.com/dns-query",
        "dot://1.1.1.1?sni=cloudflare-dns.com",
    ]
    # Чтобы не подвесить рендер на гигантском дампе:
    # в UI показываем начало, копируем/сохраняем — целиком.
    JSON_PREVIEW_LIMIT = 100_000

    def __init__(self, page: ft.Page, state: AppState):
        self.page = page
        self.state = state
        self.results: List[Any] = []
        self._checked_domains: List[str] = []
        self._raw_json: str = ""
        self._is_checking = False
        # Регистрируем сервис FilePicker сразу в __init__ для Flet 1.0
        self.file_picker = ft.FilePicker()
        if hasattr(self.file_picker, "register"):
            try:
                self.file_picker.register()
            except Exception:
                pass
        self.export_dir = get_exports_dir()
        self.preset_dropdown = ft.Dropdown(
            label="Пресет",
            width=210,
            options=[],
            on_select=self._on_preset_selected,
        )
        # === Ввод доменов ===
        self.domains_input = ft.TextField(
            label="Домены",
            hint_text="По одному домену на строку:\nyoutube.com\nmeduza.io",
            multiline=True,
            min_lines=5,
            max_lines=10,
            expand=True,
        )
        # === Кнопки ===
        self.load_file_button = ft.Button(
            content="Загрузить из файла",
            icon=ft.Icons.UPLOAD_FILE,
            on_click=self._load_from_file,
        )
        self.example_button = ft.Button(
            content="Пример",
            icon=ft.Icons.INFO_OUTLINE,
            on_click=self._load_example,
        )
        self.check_button = ft.Button(
            content="Проверить резолверы",
            icon=ft.Icons.VERIFIED,
            on_click=self._start_check,
        )
        self.copy_json_button = ft.Button(
            content="Скопировать JSON",
            icon=ft.Icons.COPY_ALL,
            on_click=lambda e: self.page.run_task(self._copy_to_clipboard, self._raw_json),
            disabled=True,
        )
        self.export_csv_button = ft.Button(
            content="Экспорт CSV",
            icon=ft.Icons.DOWNLOAD,
            on_click=self._export_csv,
            disabled=True,
        )
        self.export_json_button = ft.Button(
            content="Экспорт JSON",
            icon=ft.Icons.SAVE_ALT,
            on_click=self._export_json,
            disabled=True,
        )
        # === Прогресс и статус ===
        self.progress_bar = ft.ProgressBar(visible=False, expand=True)
        self.status_text = ft.Text("Готов к проверке", size=14, italic=True)
        # === Таблица результатов ===
        self.results_table = ft.DataTable(
            columns=[
                ft.DataColumn(label=ft.Text("Домен")),
                ft.DataColumn(label=ft.Text("Статус")),
                ft.DataColumn(label=ft.Text("Резолвер")),
                ft.DataColumn(label=ft.Text("IP-адреса")),
                ft.DataColumn(label=ft.Text("Детали")),
                ft.DataColumn(label=ft.Text("JSON")),
            ],
            rows=[],
            column_spacing=20,
        )
        self.results_container = ft.Container(
            content=ft.Column(
                [
                    ft.Text("Результаты:", size=20, weight=ft.FontWeight.W_500),
                    ft.Row(
                        [self.results_table],
                        scroll=ft.ScrollMode.AUTO,
                        expand=True,
                    ),
                ],
                spacing=10,
            ),
            padding=15,
            border=ft.Border.all(1, ft.Colors.OUTLINE),
            border_radius=10,
            visible=False,
        )
        # === JSON-дамп (как в single_check.py) ===
        self.json_text = ft.Text(
            "",
            size=11,
            font_family="monospace",
            selectable=True,
            no_wrap=False,
        )
        self.json_tile = ft.ExpansionTile(
            title=ft.Row(
                [
                    ft.Icon(ft.Icons.DATA_OBJECT, size=18),
                    ft.Text("JSON-дамп", size=13, weight=ft.FontWeight.W_500),
                    ft.Container(expand=True),
                    ft.IconButton(
                        icon=ft.Icons.COPY,
                        icon_size=16,
                        tooltip="Скопировать JSON",
                        on_click=lambda e: self.page.run_task(
                            self._copy_to_clipboard, self._raw_json
                        ),
                    ),
                    ft.IconButton(
                        icon=ft.Icons.SAVE_ALT,
                        icon_size=16,
                        tooltip="Сохранить JSON в файл",
                        on_click=self._export_json,
                    ),
                ],
                spacing=6,
            ),
            expanded=self.state.is_engineering_mode,
            maintain_state=True,
            visible=False,
            controls=[
                ft.Container(
                    content=self.json_text,
                    padding=10,
                    bgcolor=ft.Colors.SURFACE_CONTAINER,
                    border_radius=6,
                )
            ],
        )

    # ============================================================
    # UI
    # ============================================================
    def build(self):
        presets = get_domain_presets()
        self.preset_dropdown.options = [
            ft.dropdown.Option(key=name, text=f"{name} ({len(doms)})")
            for name, doms in presets.items()
        ]
        self.preset_dropdown.visible = bool(presets)

        # Безопасное определение ширины с фолбэком на компактный режим
        w = self.page.width or getattr(getattr(self.page, "window", None), "width", None) or 400
        is_narrow = w < 760

        if is_narrow:
            # Узкий экран (<760px): кнопки НАД текстовым полем.
            # Снимаем expand=True у domains_input, чтобы не было конфликта
            # высоты внутри вертикального scrollable Column.
            self.domains_input.expand = False
            input_block = ft.Column(
                [
                    ft.Row(
                        [
                            self.load_file_button,
                            self.preset_dropdown,
                            self.example_button,
                        ],
                        spacing=10,
                        wrap=True,  # Перенос кнопок на узких экранах
                    ),
                    self.domains_input,
                ],
                spacing=10,
            )
        else:
            # Широкий экран (>=760px): исходная двухколоночная вёрстка
            self.domains_input.expand = True
            input_block = ft.Row(
                [
                    ft.Container(content=self.domains_input, expand=True),
                    ft.Column(
                        [self.load_file_button, self.preset_dropdown, self.example_button],
                        spacing=10,
                    ),
                ],
                spacing=10,
            )

        return ft.Column(
            [
                ft.Text("Диагностика DNS", size=28, weight=ft.FontWeight.BOLD),
                ft.Text(
                    "Проверка подлинности резолверов и обнаружение подмены",
                    size=14,
                    color=ft.Colors.GREY_500,
                ),
                ft.Divider(),
                input_block,
                ft.Row(
                    [
                        self.check_button,
                        self.copy_json_button,
                        self.export_csv_button,
                        self.export_json_button,
                    ],
                    spacing=10,
                    wrap=True,  # Перенос кнопок на узких экранах
                ),
                self.progress_bar,
                self.status_text,
                ft.Divider(),
                self.results_container,
                self.json_tile,
            ],
            spacing=20,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )

    # ============================================================
    # Служебное
    # ============================================================
    def _set_status(self, message: str, color: Optional[str] = None):
        self.status_text.value = message
        self.status_text.color = color
        try:
            self.page.update()
        except Exception:
            pass

    def _set_checking(self, checking: bool):
        self._is_checking = checking
        self.check_button.disabled = checking
        self.load_file_button.disabled = checking
        self.example_button.disabled = checking
        self.domains_input.disabled = checking
        has_results = bool(self.results) and not checking
        self.copy_json_button.disabled = not has_results
        self.export_csv_button.disabled = not has_results
        self.export_json_button.disabled = not has_results
        try:
            self.page.update()
        except Exception:
            pass

    def _get_active_resolvers(self) -> List[str]:
        s = load_user_settings()
        res_cfg = s.get("resolvers", {})
        targets = list(res_cfg.get("target_resolvers") or [])
        refs = list(res_cfg.get("reference_resolvers") or [])
        combined = list(dict.fromkeys(targets + refs))
        return combined if combined else list(self.DEFAULT_RESOLVERS)

    def _parse_domains(self, text: str) -> List[str]:
        """По одному домену на строку; поддерживает #комментарии, CSV (1-й столбец), URL."""
        domains: List[str] = []
        seen = set()
        if not text:
            return domains
        for line in str(text).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            line = line.split("#", 1)[0]
            first_field = line.split(",", 1)[0]
            for token in first_field.split():
                candidate = token.strip().strip('"').strip("'")
                if not candidate:
                    continue
                if "://" in candidate:
                    candidate = candidate.split("://", 1)[1]
                candidate = candidate.split("/", 1)[0]
                candidate = candidate.split(":", 1)[0]
                candidate = candidate.strip().strip(".").lower()
                if not candidate or candidate in seen:
                    continue
                seen.add(candidate)
                domains.append(candidate)
        return domains

    def _read_text_file(self, path: Path) -> str:
        for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
            try:
                return path.read_text(encoding=enc)
            except UnicodeDecodeError:
                continue
        return path.read_text(errors="ignore")

    def _get_domain(self, res: Any) -> str:
        return str(getattr(res, "domain", "") or "")

    def _get_resolver(self, res: Any) -> str:
        resolver = getattr(res, "resolver_uri", None)
        if resolver is None:
            resolver = getattr(res, "resolver", "")
        return str(resolver or "")

    def _get_ips(self, res: Any) -> str:
        ips = getattr(res, "ips", None) or []
        try:
            return ", ".join(str(ip) for ip in ips)
        except Exception:
            return ""

    def _get_error(self, res: Any) -> str:
        return str(getattr(res, "error_msg", "") or "")

    def _get_status_raw(self, res: Any) -> str:
        status = getattr(res, "status", None)
        raw = getattr(status, "value", None)
        if raw is None:
            raw = getattr(status, "name", status)
        return str(raw or "").lower()

    def _get_status_label(self, res: Any) -> str:
        raw = self._get_status_raw(res)
        return raw.upper() if raw else "UNKNOWN"

    def _is_ok(self, res: Any) -> bool:
        raw = self._get_status_raw(res)
        return raw in {"ok", "success", "resolved"} or raw.startswith("ok")

    def _status_visual(self, res: Any):
        if self._is_ok(res):
            return "✅", ft.Colors.GREEN
        raw = self._get_status_raw(res)
        bad_markers = ("block", "spoof", "nxdomain", "refused", "servfail", "drop", "blocked")
        if any(marker in raw for marker in bad_markers):
            return "❌", ft.Colors.RED
        return "⚠️", ft.Colors.ORANGE

    def _mono_text(self, value: str, max_tooltip_len: int = 80) -> ft.Text:
        text = str(value or "-")
        control = ft.Text(text, size=12, font_family="monospace")
        if len(text) > max_tooltip_len:
            try:
                control.tooltip = text
            except Exception:
                pass
        return control

    def _next_export_path(self, extension: str) -> Path:
        self.export_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return self.export_dir / f"dns_check_{timestamp}.{extension}"

    # ============================================================
    # Сериализация в JSON (логика из single_check.py)
    # ============================================================
    def _serialize(self, obj):
        if obj is None:
            return None
        if isinstance(obj, enum.Enum):
            return obj.value
        if isinstance(obj, bool):
            return obj
        if isinstance(obj, (str, int, float)):
            return obj
        if isinstance(obj, Path):
            return str(obj)
        if isinstance(obj, (list, tuple, set)):
            return [self._serialize(x) for x in obj]
        if isinstance(obj, dict):
            return {str(k): self._serialize(v) for k, v in obj.items()}
        out = {}
        try:
            for k, v in vars(obj).items():
                if not k.startswith("_") and not callable(v):
                    out[k] = self._serialize(v)
        except TypeError:
            return str(obj)
        return out or str(obj)

    def _result_to_dict(self, res: Any) -> dict:
        data = self._serialize(res)
        if not isinstance(data, dict):
            data = {"result": data}
        # Нормализованные поля — чтобы дамп был читаемым даже если
        # у DNSResult появятся/переименуются атрибуты.
        data.setdefault("domain", self._get_domain(res))
        data.setdefault("resolver_uri", self._get_resolver(res))
        data["status_normalized"] = self._get_status_label(res)
        return data

    def _build_summary(self) -> dict:
        by_status: dict = {}
        by_domain: dict = {}
        for res in self.results:
            label = self._get_status_label(res)
            by_status[label] = by_status.get(label, 0) + 1
            domain = self._get_domain(res)
            entry = by_domain.setdefault(
                domain, {"ok": 0, "problems": 0, "statuses": []}
            )
            if self._is_ok(res):
                entry["ok"] += 1
            else:
                entry["problems"] += 1
            if label not in entry["statuses"]:
                entry["statuses"].append(label)
        return {"by_status": by_status, "by_domain": by_domain}

    def _build_report(self) -> dict:
        return {
            "tool": "dpi-tracker",
            "screen": "dns_check",
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "ui_mode": getattr(self.state, "ui_mode", "basic"),
            "domains": list(self._checked_domains),
            "resolvers": list(self._get_active_resolvers()),
            "results_count": len(self.results),
            "summary": self._build_summary(),
            "results": [self._result_to_dict(res) for res in self.results],
        }

    def _refresh_json(self):
        """Пересобирает дамп и обновляет ExpansionTile."""
        if not self.results:
            self._raw_json = ""
            self.json_text.value = ""
            self.json_tile.visible = False
            return
        try:
            report = self._build_report()
            self._raw_json = json.dumps(
                report, indent=2, ensure_ascii=False, default=str
            )
        except Exception as err:
            self._raw_json = ""
            self.json_text.value = f"Ошибка сериализации: {type(err).__name__}: {err}"
            self.json_tile.visible = True
            return
        if len(self._raw_json) > self.JSON_PREVIEW_LIMIT:
            shown = self._raw_json[: self.JSON_PREVIEW_LIMIT]
            self.json_text.value = (
                shown
                + f"\n\n… показано {self.JSON_PREVIEW_LIMIT} из {len(self._raw_json)} символов."
                + "\nПолный дамп — кнопка «Скопировать JSON» или «Экспорт JSON»."
            )
        else:
            self.json_text.value = self._raw_json
        self.json_tile.visible = True

    async def _copy_to_clipboard(self, text: str):
        """Копирование в буфер + SnackBar под Flet 1.0."""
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
                "✅ JSON скопирован в буфер обмена"
                if success
                else "❌ Не удалось скопировать JSON"
            ),
            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST
            if success
            else ft.Colors.ERROR_CONTAINER,
        )
        if hasattr(self.page, "show_dialog"):
            self.page.show_dialog(snack)
        elif hasattr(self.page, "open"):
            self.page.open(snack)

    # ============================================================
    # FilePicker (Flet 1.0 Service API)
    # ============================================================
    async def _load_from_file(self, e):
        try:
            files = await self.file_picker.pick_files(
                dialog_title="Выберите файл с доменами",
                file_type=ft.FilePickerFileType.CUSTOM,
                allowed_extensions=["txt", "csv"],
                allow_multiple=False,
                with_data=True,
            )
            if not files:
                return
            first_file = files[0]
            content: Optional[str] = None
            # Поддержка и desktop (через path), и web-режима (через bytes)
            if getattr(first_file, "bytes", None):
                for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
                    try:
                        content = first_file.bytes.decode(enc)
                        break
                    except UnicodeDecodeError:
                        continue
                if content is None:
                    content = first_file.bytes.decode(errors="ignore")
            else:
                path = getattr(first_file, "path", None) or getattr(first_file, "file", None)
                if path:
                    content = self._read_text_file(Path(path))
            if content is None:
                self._set_status("Не удалось прочитать содержимое файла", ft.Colors.RED)
                return
            domains = self._parse_domains(content)
            if not domains:
                self._set_status("В файле не найдено доменов", ft.Colors.ORANGE)
                return
            self.domains_input.value = "\n".join(domains)
            self._set_status(f"Загружено доменов: {len(domains)}", ft.Colors.GREEN)
        except Exception as err:
            self._set_status(f"Ошибка выбора/чтения файла: {err}", ft.Colors.RED)

    def _load_example(self, e):
        self.domains_input.value = "\n".join(
            ["youtube.com", "meduza.io", "facebook.com", "twitter.com", "instagram.com"]
        )
        self._set_status("Загружен пример списка доменов", ft.Colors.BLUE)

    def _on_preset_selected(self, e):
        name = e.control.value
        presets = get_domain_presets()
        if name in presets:
            self.domains_input.value = "\n".join(presets[name])
            self._set_status(f"Загружен пресет: {name}", ft.Colors.BLUE)

    # ============================================================
    # Проверка
    # ============================================================
    async def _start_check(self, e):
        if self._is_checking:
            return
        domains = self._parse_domains(self.domains_input.value or "")
        if not domains:
            self._set_status("Введите домены вручную или загрузите файл", ft.Colors.RED)
            return
        self._checked_domains = domains
        self.results = []
        self.results_table.rows = []
        self.results_container.visible = False
        self.json_tile.visible = False
        self._raw_json = ""
        self.progress_bar.visible = True
        self.progress_bar.value = 0
        self._set_checking(True)
        active_resolvers = self._get_active_resolvers()
        self._set_status(
            f"Проверка {len(domains)} доменов через {len(active_resolvers)} резолвера...",
            ft.Colors.BLUE,
        )
        try:
            try:
                from lib.dns_checker import DNSChecker
            except Exception as err:
                self._set_status(
                    f"Не удалось импортировать lib.dns_checker: {type(err).__name__}: {err}",
                    ft.Colors.RED,
                )
                return
            checker = DNSChecker(
                domains=domains,
                resolver_uris=active_resolvers,
                concurrency=20,
            )
            if hasattr(checker, "__aenter__"):
                async with checker:
                    raw_results = await checker.check()
            else:
                raw_results = await checker.check()
            self.results = list(raw_results or [])
            self.progress_bar.value = 1
            self._set_status(
                f"Проверка завершена. Получено результатов: {len(self.results)}",
                ft.Colors.GREEN,
            )
            self._display_results()
        except Exception as err:
            self._set_status(
                f"Ошибка проверки DNS: {type(err).__name__}: {err}", ft.Colors.RED
            )
        finally:
            self.progress_bar.visible = False
            self._set_checking(False)

    def _display_results(self):
        self.results_table.rows = []
        if not self.results:
            self.results_container.visible = False
            self.json_tile.visible = False
            try:
                self.page.update()
            except Exception:
                pass
            return
        sorted_results = sorted(self.results, key=lambda res: self._get_domain(res))
        for domain, group in groupby(sorted_results, key=lambda res: self._get_domain(res)):
            for res in group:
                icon, color = self._status_visual(res)
                self.results_table.rows.append(
                    ft.DataRow(
                        cells=[
                            ft.DataCell(
                                content=ft.Text(
                                    domain or "-", weight=ft.FontWeight.W_500
                                )
                            ),
                            ft.DataCell(
                                content=ft.Text(
                                    f"{icon} {self._get_status_label(res)}",
                                    color=color,
                                    weight=ft.FontWeight.BOLD,
                                )
                            ),
                            ft.DataCell(content=self._mono_text(self._get_resolver(res))),
                            ft.DataCell(content=self._mono_text(self._get_ips(res))),
                            ft.DataCell(content=self._mono_text(self._get_error(res) or "-")),
                            ft.DataCell(
                                content=ft.IconButton(
                                    icon=ft.Icons.DATA_OBJECT,
                                    icon_size=14,
                                    tooltip="Скопировать JSON этого результата",
                                    on_click=lambda e, r=res: self.page.run_task(
                                        self._copy_to_clipboard,
                                        json.dumps(
                                            self._result_to_dict(r),
                                            indent=2,
                                            ensure_ascii=False,
                                            default=str,
                                        ),
                                    ),
                                )
                            ),
                        ]
                    )
                )
        self.results_container.visible = True
        self._refresh_json()
        try:
            self.page.update()
        except Exception:
            pass

    # ============================================================
    # Экспорт (адаптивно под мобильные и десктопные платформы)
    # ============================================================
    async def _export_csv(self, e):
        if not self.results:
            self._set_status("Нет результатов для экспорта", ft.Colors.ORANGE)
            return
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            # Формируем CSV в память через StringIO
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["Домен", "Статус", "Резолвер", "IP-адреса", "Ошибка/детали"])
            for res in self.results:
                writer.writerow(
                    [
                        self._get_domain(res),
                        self._get_status_label(res),
                        self._get_resolver(res),
                        self._get_ips(res),
                        self._get_error(res),
                    ]
                )
            csv_bytes = buf.getvalue().encode("utf-8-sig")

            is_mobile = self.page.platform in (ft.PagePlatform.ANDROID, ft.PagePlatform.IOS)
            if is_mobile:
                # Мобильная платформа: системный диалог сохранения через FilePicker
                saved_path = await self.file_picker.save_file(
                    dialog_title="Сохранить CSV-отчёт",
                    file_name=f"dns_check_{timestamp}.csv",
                    file_type=ft.FilePickerFileType.CUSTOM,
                    allowed_extensions=["csv"],
                    bytes=csv_bytes,
                )
                if not saved_path:
                    self._set_status("Экспорт CSV отменён", ft.Colors.ORANGE)
                    return
                self._set_status(f"CSV сохранён: {saved_path}", ft.Colors.GREEN)
            else:
                # Десктоп: запись в файл в export_dir
                path = self._next_export_path("csv")
                path.write_bytes(csv_bytes)
                self._set_status(f"CSV сохранён: {path}", ft.Colors.GREEN)
        except Exception as err:
            self._set_status(f"Ошибка экспорта CSV: {err}", ft.Colors.RED)

    async def _export_json(self, e):
        if not self.results:
            self._set_status("Нет результатов для экспорта", ft.Colors.ORANGE)
            return
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            payload = self._raw_json
            if not payload:
                payload = json.dumps(
                    self._build_report(), indent=2, ensure_ascii=False, default=str
                )
            json_bytes = payload.encode("utf-8")

            is_mobile = self.page.platform in (ft.PagePlatform.ANDROID, ft.PagePlatform.IOS)
            if is_mobile:
                # Мобильная платформа: системный диалог сохранения через FilePicker
                saved_path = await self.file_picker.save_file(
                    dialog_title="Сохранить JSON-отчёт",
                    file_name=f"dns_check_{timestamp}.json",
                    file_type=ft.FilePickerFileType.CUSTOM,
                    allowed_extensions=["json"],
                    bytes=json_bytes,
                )
                if not saved_path:
                    self._set_status("Экспорт JSON отменён", ft.Colors.ORANGE)
                    return
                self._set_status(f"JSON сохранён: {saved_path}", ft.Colors.GREEN)
            else:
                # Десктоп: запись в файл в export_dir
                path = self._next_export_path("json")
                path.write_bytes(json_bytes)
                self._set_status(f"JSON сохранён: {path}", ft.Colors.GREEN)
        except Exception as err:
            self._set_status(f"Ошибка экспорта JSON: {err}", ft.Colors.RED)
