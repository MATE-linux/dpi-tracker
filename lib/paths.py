# lib/paths.py
import os
import shutil
import sys
from pathlib import Path

APP_DIR_NAME = "dpi-tracker"


def get_app_dir() -> Path:
    r"""Возвращает единую кроссплатформенную директорию данных приложения.
    - Переменная окружения DPI_TRACKER_HOME (если задана)
    - Android / iOS (Flet): $FLET_APP_STORAGE_DATA
    - Windows: %APPDATA%\dpi-tracker
    - macOS:   ~/Library/Application Support/dpi-tracker
    - Linux:   $XDG_CONFIG_HOME/dpi-tracker (по умолчанию ~/.config/dpi-tracker)
    """

    override = os.environ.get("DPI_TRACKER_HOME", "").strip()
    flet_data = os.environ.get("FLET_APP_STORAGE_DATA", "").strip()

    if override:
        base = Path(override).expanduser()
    elif flet_data and (sys.platform == "android" or hasattr(sys, "getandroidapilevel") or sys.platform == "ios"):
        base = Path(flet_data)
    elif sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = (Path(appdata) if appdata else Path.home() / "AppData" / "Roaming") / APP_DIR_NAME
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    else:
        xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
        config_root = Path(xdg_config).expanduser() if xdg_config else Path.home() / ".config"
        base = config_root / APP_DIR_NAME

    base.mkdir(parents=True, exist_ok=True)
    return base



def get_registry_db_path() -> Path:
    """Путь к локальной SQLite-базе реестра РКН (с миграцией из старого data/)."""
    target = get_app_dir() / "rkn_registry.db"
    legacy = Path("data/rkn_registry.db")
    if not target.exists() and legacy.exists():
        try:
            shutil.move(str(legacy), str(target))
        except Exception:
            try:
                shutil.copy2(str(legacy), str(target))
            except Exception:
                pass
    return target


def get_history_db_path() -> Path:
    """Путь к SQLite-базе истории проверок для дашборда и отчётов."""
    return get_app_dir() / "history.db"


def get_exports_dir() -> Path:
    """Директория для экспорта CSV/JSON отчётов."""
    exports = get_app_dir() / "exports"
    exports.mkdir(parents=True, exist_ok=True)
    return exports


def get_geoip_db_path() -> Path:
    """Путь к GeoIP базе данных (MaxMind MMDB формат).
    Файл хранится в app_dir, имя совместимо с geoip_helper.
    """
    return get_app_dir() / "GeoLite2-Country.mmdb"
