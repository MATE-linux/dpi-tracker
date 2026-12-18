# lib/geoip_updater.py
"""
Автоскачивание GeoIP базы с db-ip.com.

Источник: https://db-ip.com/db/download/ip-to-country-mmdb
Формат URL: https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz

Особенности:
- Бесплатно, без регистрации и API-ключа
- Файл в формате .mmdb.gz, совместим с maxminddb
- Пробует текущий месяц, при 404 — предыдущий (база выходит не 1-го числа)
- Атомарная замена файла (скачиваем во временный, потом rename)
- Поддержка progress_callback для UI-прогресса
"""
import gzip
import os
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

import aiohttp

from .paths import get_geoip_db_path


# Базовый URL для скачивания
DBIP_BASE_URL = "https://download.db-ip.com/free/dbip-country-lite-{year_month}.mmdb.gz"

# Размер чанка при чтении (64 КБ)
CHUNK_SIZE = 64 * 1024

# Таймаут на соединение и чтение (сек)
CONNECT_TIMEOUT = 15
READ_TIMEOUT = 120


class GeoIPUpdateError(Exception):
    """Базовое исключение для ошибок обновления GeoIP."""


class GeoIPNotFoundError(GeoIPUpdateError):
    """База не найдена на сервере (оба месяца вернули 404)."""


def _year_month_url(dt: datetime) -> str:
    """Формирует URL для конкретного месяца."""
    ym = dt.strftime("%Y-%m")
    return DBIP_BASE_URL.format(year_month=ym)


def _candidate_months() -> list[datetime]:
    """Возвращает список месяцев-кандидатов: текущий и до 3 предыдущих.
    База db-ip.com выходит не строго 1-го числа, поэтому пробуем несколько.
    """
    now = datetime.now(timezone.utc)
    candidates = []
    for i in range(4):
        # Отнимаем i месяцев
        year = now.year
        month = now.month - i
        while month <= 0:
            month += 12
            year -= 1
        candidates.append(datetime(year, month, 1))
    return candidates


async def _try_download_month(
    session: aiohttp.ClientSession,
    month: datetime,
    dest_path: Path,
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
) -> bool:
    """Пытается скачать базу за указанный месяц.
    Возвращает True при успехе, False если 404.
    Бросает GeoIPUpdateError при других ошибках.
    """
    url = _year_month_url(month)
    timeout = aiohttp.ClientTimeout(
        total=None,
        connect=CONNECT_TIMEOUT,
        sock_read=READ_TIMEOUT,
    )

    try:
        async with session.get(url, timeout=timeout, allow_redirects=True) as resp:
            if resp.status == 404:
                return False
            if resp.status != 200:
                raise GeoIPUpdateError(f"HTTP {resp.status} для {url}")

            total_size = resp.content_length  # может быть None

            # Скачиваем во временный файл в той же директории (для атомарного rename)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_fd, tmp_path_str = tempfile.mkstemp(
                prefix=".geoip_download_",
                suffix=".mmdb.gz.tmp",
                dir=str(dest_path.parent),
            )
            tmp_path = Path(tmp_path_str)
            try:
                with os.fdopen(tmp_fd, "wb") as tmp_file:
                    downloaded = 0
                    while True:
                        chunk = await resp.content.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        tmp_file.write(chunk)
                        downloaded += len(chunk)
                        if progress_callback:
                            try:
                                progress_callback(downloaded, total_size)
                            except Exception:
                                pass
            except Exception:
                # При ошибке удаляем временный файл
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass
                raise

            # Распаковываем .gz во второй временный файл
            tmp_mmdb_fd, tmp_mmdb_str = tempfile.mkstemp(
                prefix=".geoip_unpacked_",
                suffix=".mmdb.tmp",
                dir=str(dest_path.parent),
            )
            tmp_mmdb_path = Path(tmp_mmdb_str)
            try:
                with gzip.open(str(tmp_path), "rb") as gz_in, \
                     os.fdopen(tmp_mmdb_fd, "wb") as mmdb_out:
                    shutil.copyfileobj(gz_in, mmdb_out)
            except Exception:
                try:
                    tmp_mmdb_path.unlink(missing_ok=True)
                except Exception:
                    pass
                raise
            finally:
                # Удаляем скачанный .gz
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass

            # Атомарная замена целевого файла
            # На Windows replace может не сработать поверх существующего файла,
            # поэтому сначала удаляем старый (если есть)
            try:
                if dest_path.exists():
                    dest_path.unlink()
            except Exception:
                pass
            tmp_mmdb_path.replace(dest_path)

            return True

    except aiohttp.ClientError as e:
        raise GeoIPUpdateError(f"Ошибка сети: {type(e).__name__}: {e}") from e


async def download_geoip_db(
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
    force: bool = False,
) -> dict:
    """Скачивает/обновляет GeoIP базу.

    Args:
        progress_callback: функция(downloaded_bytes, total_bytes).
                           total_bytes может быть None, если сервер не вернул Content-Length.
        force: если True — скачивает даже если файл уже есть и свежий.

    Returns:
        dict с информацией:
        {
            "path": Path,            # путь к файлу
            "size_bytes": int,       # размер файла
            "month": str,            # месяц базы (YYYY-MM)
            "updated": bool,         # было ли скачивание в этот вызов
            "source": str,           # URL источника
        }

    Raises:
        GeoIPNotFoundError: если база не найдена ни за один из месяцев
        GeoIPUpdateError: при ошибках сети/диска/распаковки
    """
    dest_path = get_geoip_db_path()

    # Если файл уже есть и не force — просто возвращаем информацию
    if dest_path.exists() and not force:
        mtime = datetime.fromtimestamp(dest_path.stat().st_mtime, tz=timezone.utc)
        return {
            "path": dest_path,
            "size_bytes": dest_path.stat().st_size,
            "month": mtime.strftime("%Y-%m"),
            "updated": False,
            "source": "local",
        }

    # Скачиваем, пробуя месяцы по очереди
    async with aiohttp.ClientSession() as session:
        for month in _candidate_months():
            url = _year_month_url(month)
            try:
                found = await _try_download_month(
                    session, month, dest_path, progress_callback
                )
                if found:
                    return {
                        "path": dest_path,
                        "size_bytes": dest_path.stat().st_size,
                        "month": month.strftime("%Y-%m"),
                        "updated": True,
                        "source": url,
                    }
            except GeoIPUpdateError:
                # Сетевая ошибка — прерываемся, не пробуем следующие месяцы
                raise
            # 404 — пробуем следующий месяц

    raise GeoIPNotFoundError(
        "GeoIP база не найдена на сервере ни за текущий, ни за предыдущие месяцы"
    )


def get_local_db_info() -> Optional[dict]:
    """Возвращает информацию о локальной базе, если она есть.
    Используется для отображения в UI настроек.
    """
    path = get_geoip_db_path()
    if not path.exists():
        return None
    stat = path.stat()
    mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    return {
        "path": path,
        "size_bytes": stat.st_size,
        "month": mtime.strftime("%Y-%m"),
        "updated_at": mtime.isoformat(),
        "age_days": (datetime.now(timezone.utc) - mtime).days,
    }


def is_db_stale(max_age_days: int = 35) -> bool:
    """Проверяет, устарела ли локальная база.
    Базы db-ip.com выходят раз в месяц, поэтому порог 35 дней с запасом.
    """
    info = get_local_db_info()
    if info is None:
        return True  # базы нет — считаем устаревшей
    return info["age_days"] > max_age_days
