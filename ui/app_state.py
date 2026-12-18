import flet as ft

class AppState:
    """Глобальное состояние приложения"""

    def __init__(self, page: ft.Page):
        self.page = page
        self.prefs = ft.SharedPreferences()
        self.ui_mode = "basic"
        self.theme_mode = ft.ThemeMode.LIGHT

    async def load_state(self):
        """Загружает состояние из SharedPreferences.

        КАЖДЫЙ ключ — в отдельном try: prefs ходят через invoke_method с
        10-секундным таймаутом, и если Flutter-движок занят или умирает
        (софтверный рендеринг, медленный старт, закрытие окна), invoke
        бросает RuntimeError. Раньше необработанное исключение отсюда
        убивало всю сессию: «Unhandled error in main() handler» ->
        FlutterEngineRemoveView -> приложение падало в шелл. Теперь
        недоступный ключ просто даёт значение по умолчанию.
        """
        try:
            saved_mode = await self.prefs.get("ui_mode")
            if saved_mode:
                self.ui_mode = saved_mode
        except Exception as err:
            print(
                f"⚠️ prefs.get('ui_mode'): {type(err).__name__}: {err}",
                flush=True,
            )

        try:
            saved_theme = await self.prefs.get("theme_mode")
            self.theme_mode = (
                ft.ThemeMode.DARK if saved_theme == "dark" else ft.ThemeMode.LIGHT
            )
        except Exception as err:
            print(
                f"⚠️ prefs.get('theme_mode'): {type(err).__name__}: {err}",
                flush=True,
            )

        self.page.theme_mode = self.theme_mode

    async def set_ui_mode(self, mode: str):
        self.ui_mode = mode
        await self.prefs.set("ui_mode", mode)

    async def set_theme_mode(self, mode: ft.ThemeMode):
        self.theme_mode = mode
        self.page.theme_mode = mode
        theme_str = "dark" if mode == ft.ThemeMode.DARK else "light"
        await self.prefs.set("theme_mode", theme_str)
        self.page.update()

    @property
    def is_engineering_mode(self) -> bool:
        return self.ui_mode == "engineering"
