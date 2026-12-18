import asyncio
import gzip
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional
from .paths import get_registry_db_path

import aiohttp


class RKNRegistry:
    """Реестр РКН: загрузка, локальный кэш и проверка доменов.

    Отличия от первой версии:
      - несколько зеркал и ретраи (raw.githubusercontent.com из РФ часто
        таймаутит -> добавлено зеркало на jsDelivr CDN);
      - щедрые таймауты (total=300 c вместо 30 c: пустое сообщение ошибки
        в логе — это asyncio.TimeoutError от 30-секундного лимита);
      - свежесть базы считается по mtime файла на диске, поэтому после
        перезапуска приложения база не перекачивается заново;
      - при неудаче — backoff на 5 минут: проверки не спамят ошибками и не
        простаивают по 30 секунд на каждом чеке;
      - параллельные вызовы не дублируют загрузку (asyncio.Lock);
      - дамп качается во временный файл, распаковывается и валидируется как
        sqlite, и только потом атомарно подменяет рабочую базу;
      - force_update() — для кнопки «Обновить» в UI (стартовый экран / настройки);
      - колбэк progress(msg, percent, done) даёт UI живой прогресс: процент
        (если сервер отдал Content-Length), скачанные байты, финал операции;
      - ВЕСЬ SQLite выполняется в worker-потоке (asyncio.to_thread): на дампе
        без индекса lookup/COUNT — полный скан, он не должен замирать event
        loop (иначе UI зависает и сессия отвалится по таймауту);
      - если в дампе нет индекса по domain (старые дампы v1) — индекс
        достраивается один раз прямо в файл базы (это наш локальный кэш);
      - кэш агрегатов (COUNT и т.п.) привязан к сигнатуре файла базы
        (путь+размер+mtime), поэтому переживает переоткрытие базы.
    """

    # Зеркала дампа (пробуются по порядку, у каждого 2 попытки).
    MIRROR_URLS = [
        # Основной: raw GitHub. Из РФ часто таймаутит/режется TSPU.
        "https://raw.githubusercontent.com/MATE-linux/rkn-metadata-mirror/main/registry.sqlite.gz",
        # Fallback: jsDelivr отдаёт ЛЮБОЙ публичный GitHub-репозиторий по
        # запросу (регистрация не нужна, работает и для свежесозданных репо),
        # НО: файл < ~20 МБ, репозиторий должен быть публичным, а ветка @main
        # кэшируется у них ~12 ч (данные могут отставать от raw).
        "https://cdn.jsdelivr.net/gh/MATE-linux/rkn-metadata-mirror@main/registry.sqlite.gz",
        # SourceCraft:
        "https://sourcecraft.dev/api/file/don-mate/rkn-metadata-mirror/registry.sqlite.gz?rev=main&download=true",
    ]

    DB_PATH = get_registry_db_path()
    # Общий замок на уровне класса: защищает от параллельного скачивания,
    # даже если какой-то экран создаст отдельный экземпляр RKNRegistry.
    _CLASS_DOWNLOAD_LOCK: Optional[asyncio.Lock] = None
    DEFAULT_TTL_HOURS = 24
    RETRY_DELAY_SEC = 2.0
    FAILED_RETRY_BACKOFF = timedelta(minutes=5)
    # sock_read=60: если соединение «зависло» и данные не идут минуту —
    # обрываем попытку, а не ждём полного таймаута
    DOWNLOAD_TIMEOUT = aiohttp.ClientTimeout(
        sock_connect=15, connect=15, sock_read=60, total=180
    )
    # Троттлинг репортов прогресса в UI: каждые 2% или раз в 0.5 c
    PROGRESS_STEP = 0.02
    PROGRESS_INTERVAL_SEC = 0.5

    def __init__(
        self,
        ttl_hours: Optional[int] = None,
        progress: Optional[Callable[..., None]] = None,
    ):
        self._db: Optional[sqlite3.Connection] = None
        if RKNRegistry._CLASS_DOWNLOAD_LOCK is None:
            RKNRegistry._CLASS_DOWNLOAD_LOCK = asyncio.Lock()
        self._lock = RKNRegistry._CLASS_DOWNLOAD_LOCK

        self._ttl = timedelta(hours=ttl_hours or self.DEFAULT_TTL_HOURS)
        self._last_failed_attempt: Optional[datetime] = None
        self._last_error: Optional[str] = None
        self.progress = progress  # опциональный колбэк статуса для UI
        # Флаг «сверять домены с реестром» — живёт ЗДЕСЬ, а не в AppState,
        # чтобы не зависеть от наличия атрибутов в чужом app_state.py.
        self.enabled = True
        # Активный список зеркал (по умолчанию — MIRROR_URLS; можно добавить
        # своё зеркало из настроек, оно ставится первым).
        self.mirror_urls: list[str] = list(self.MIRROR_URLS)
        # Своё зеркало из настроек (для отображения в UI), "" = не задано
        self.custom_mirror: str = ""
        # Читаются из базы при _open_db (см. build_rkn_dump.py / mirror/build_registry.py)
        self.last_source_url: Optional[str] = None   # откуда скачана база
        self.last_dump_updated: Optional[str] = None  # дата официального дампа (meta)
        self._columns: Optional[set] = None           # колонки таблицы domains
        # Кэш «тяжёлых» агрегатов (COUNT + MAX(appear_date)): привязан к
        # сигнатуре файла (см. _db_signature), переживает переоткрытие базы
        self._stats_extra: Optional[dict] = None
        self._stats_sig: Optional[tuple] = None
        # Сигнатура файла, для которой уже гарантирован индекс по domain
        self._index_sig: Optional[tuple] = None
        # Сериализация доступа к sqlite из worker-потоков (asyncio.to_thread)
        self._db_lock = threading.RLock()
        # Число доменов из meta-таблицы дампов v2 (mirror/build_registry.py):
        # позволяет получить total вообще без COUNT-скана
        self.last_unique_domains: Optional[int] = None

    # ------------------------------------------------------------------ #
    # Служебное
    # ------------------------------------------------------------------ #

    def _report(self, msg: str, percent: Optional[float] = None, done: bool = False) -> None:
        """Живой прогресс в UI.

        percent=None -> индикатор в «неопределённом» режиме (размер неизвестен);
        percent=0..1 -> детерминированный прогресс;
        done=True    -> операция завершена (UI скрывает индикатор).
        """
        if self.progress:
            try:
                self.progress(msg, percent, done)
            except Exception:
                pass

    def set_ttl(self, hours: int) -> None:
        self._ttl = timedelta(hours=max(1, int(hours)))

    @property
    def ttl_hours(self) -> int:
        """Текущий интервал автообновления в целых часах (для UI)."""
        return max(1, int(self._ttl.total_seconds() // 3600))

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = bool(enabled)

    @property
    def has_decision_meta(self) -> bool:
        """Есть ли в дампе даты/номера решений (схема v2 mirror/build_registry.py).

        UI использует это, чтобы объяснить пользователю, почему на карточке
        нет дат: дамп собран старой версией сборщика (v1).
        """
        return bool(self._columns and "appear_date" in self._columns)

    def set_mirrors(self, custom_urls: Optional[list[str]] = None) -> None:
        """Задаёт зеркала: своё зеркало первым, стандартные — следом.

        custom_urls=None -> вернуть стандартный список.
        Пустые/битые URL молча отбрасываются.
        """
        urls = []
        for u in custom_urls or []:
            u = (u or "").strip()
            if u.lower().startswith(("http://", "https://")):
                urls.append(u)
        self.mirror_urls = urls + list(self.MIRROR_URLS)
        self.custom_mirror = urls[0] if urls else ""

    def _db_mtime(self) -> Optional[datetime]:
        try:
            return datetime.fromtimestamp(self.DB_PATH.stat().st_mtime)
        except OSError:
            return None

    def _is_fresh(self) -> bool:
        mtime = self._db_mtime()
        return mtime is not None and (datetime.now() - mtime) < self._ttl

    def _open_db(self, reopen: bool = False) -> bool:
        """Открывает локальную базу, если она существует и валидна."""
        if reopen and self._db is not None:
            try:
                self._db.close()
            except Exception:
                pass
            self._db = None
        if self._db is not None:
            return True
        if not self.DB_PATH.exists():
            return False
        try:
            # check_same_thread=False: запросы идут из worker-потоков
            # (asyncio.to_thread), доступ сериализуется через self._db_lock
            conn = sqlite3.connect(self.DB_PATH, check_same_thread=False)
            conn.execute(
                "SELECT domain, block_type, reason FROM domains LIMIT 1"
            ).fetchone()
        except sqlite3.Error:
            return False
        self._db = conn
        # Кэш агрегатов НЕ сбрасываем при переоткрытии: он привязан к
        # сигнатуре файла (_stats_sig) и пересчитается только если файл
        # реально изменился (например, скачана новая версия базы).
        # Состав колонок может отличаться: у базы из build_rkn_dump.py есть ips/urls
        try:
            self._columns = {r[1] for r in conn.execute("PRAGMA table_info(domains)").fetchall()}
        except sqlite3.Error:
            self._columns = None
        # Метаданные происхождения базы (таблица meta, см. build_rkn_dump.py
        # и mirror/build_registry.py)
        self.last_source_url = None
        self.last_dump_updated = None
        self.last_unique_domains = None
        try:
            for k, v in conn.execute("SELECT key, value FROM meta").fetchall():
                if k == "source_url":
                    self.last_source_url = v
                elif k == "dump_updated":
                    self.last_dump_updated = v
                elif k == "unique_domains":
                    try:
                        self.last_unique_domains = int(v)
                    except (TypeError, ValueError):
                        pass
        except sqlite3.Error:
            pass
        return True

    def _db_signature(self) -> Optional[tuple]:
        """Сигнатура файла базы: путь, размер, mtime.

        Меняется только когда файл реально заменён или изменён (скачана новая
        версия, достроен индекс) — по ней привязаны кэш агрегатов и маркер
        «индекс уже построен».
        """
        try:
            st = self.DB_PATH.stat()
            return (str(self.DB_PATH), st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def _ensure_index(self) -> None:
        """Гарантирует индекс по колонке domain.

        ВЫЗЫВАТЬ С УДЕРЖИВАНИЕМ self._db_lock (метод синхронный).

        Старые дампы v1 создавали таблицу БЕЗ индекса: каждый lookup был
        полным сканом на 1.9 млн строк, а COUNT(*) — сканом всей таблицы.
        Здесь ОДИН РАЗ на версию файла достраивается индекс прямо в файл
        базы (файл — локальный кэш самого приложения). У дампах v2 из
        mirror/build_registry.py индекс idx_domain уже есть — проверка
        мгновенная. Файл только для чтения -> тихо пропускаем: без индекса
        всё тоже работает (просто медленнее).
        """
        if self._db is None:
            return
        sig = self._db_signature()
        if sig is not None and self._index_sig == sig:
            return
        self._index_sig = sig  # даже при ошибке не долбим на каждом вызове
        try:
            have = False
            for row in self._db.execute("PRAGMA index_list('domains')").fetchall():
                # row: (seq, name, unique, origin, partial)
                cols = [
                    r[2]
                    for r in self._db.execute(
                        f"PRAGMA index_info('{row[1]}')"
                    ).fetchall()
                ]
                if cols and cols[0] == "domain":
                    have = True
                    break
            if not have:
                self._db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_domain ON domains(domain)"
                )
                self._db.commit()
                # Файл изменился — обновляем сигнатуру, чтобы не строить заново
                self._index_sig = self._db_signature()
        except sqlite3.Error:
            pass

    # ------------------------------------------------------------------ #
    # Загрузка
    # ------------------------------------------------------------------ #

    async def _download_to(self, url: str, gz_tmp: Path, db_tmp: Path) -> None:
        async with aiohttp.ClientSession(
            timeout=self.DOWNLOAD_TIMEOUT,
            headers={"User-Agent": "dpi-tracker/1.0"},
        ) as session:
            async with session.get(url) as resp:
                resp.raise_for_status()
                try:
                    total = int(resp.headers.get("Content-Length"))
                except (TypeError, ValueError):
                    total = None  # размер не отдали -> индикатор без процентов
                downloaded = 0
                last_t = 0.0
                last_pct = 0.0
                with open(gz_tmp, "wb") as f:
                    async for chunk in resp.content.iter_chunked(64 * 1024):
                        f.write(chunk)
                        downloaded += len(chunk)
                        now = time.monotonic()
                        pct = downloaded / total if total else None
                        step = pct is not None and (pct - last_pct) >= self.PROGRESS_STEP
                        tick = (now - last_t) >= self.PROGRESS_INTERVAL_SEC
                        if step or tick:
                            last_t = now
                            if pct is not None:
                                last_pct = pct
                            self._report(
                                self._download_progress_text(downloaded, total), pct
                            )
        # Распаковка + валидация в отдельном потоке, чтобы не блокировать UI
        await asyncio.to_thread(self._unpack_and_validate, gz_tmp, db_tmp)
        os.replace(db_tmp, self.DB_PATH)
        gz_tmp.unlink(missing_ok=True)
        self._write_meta(url)

    def _write_meta(self, source_url: str) -> None:
        """Запоминает в базе, откуда и когда она скачана (для UI/диагностики)."""
        try:
            conn = sqlite3.connect(self.DB_PATH)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)"
            )
            conn.executemany(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("source_url", source_url),
                    ("fetched_at", datetime.now().isoformat(timespec="seconds")),
                ],
            )
            conn.commit()
            conn.close()
            self.last_source_url = source_url
        except sqlite3.Error:
            pass

    @staticmethod
    def _human_size(num: float) -> str:
        num = float(num)
        for unit in ("Б", "КБ", "МБ", "ГБ"):
            if num < 1024 or unit == "ГБ":
                return f"{int(num)} {unit}" if unit == "Б" else f"{num:.1f} {unit}"
            num /= 1024.0

    @classmethod
    def _download_progress_text(cls, downloaded: int, total: Optional[int]) -> str:
        if total:
            pct = downloaded / total * 100
            return (
                f"Загрузка: {pct:.0f}% "
                f"({cls._human_size(downloaded)} из {cls._human_size(total)})"
            )
        return f"Загрузка: {cls._human_size(downloaded)}"

    @staticmethod
    def _unpack_and_validate(gz_tmp: Path, db_tmp: Path) -> None:
        with gzip.open(gz_tmp, "rb") as src, open(db_tmp, "wb") as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)
        conn = sqlite3.connect(db_tmp)
        try:
            conn.execute(
                "SELECT domain, block_type, reason FROM domains LIMIT 1"
            ).fetchone()
        finally:
            conn.close()

    async def _update(self) -> bool:
        self.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        gz_tmp = Path(str(self.DB_PATH) + ".gz.part")
        db_tmp = Path(str(self.DB_PATH) + ".db.part")
        last_err: Optional[Exception] = None
        try:
            for url in self.mirror_urls:
                for attempt in (1, 2):
                    try:
                        self._report(f"Загрузка реестра: {url} (попытка {attempt}/2)")
                        await self._download_to(url, gz_tmp, db_tmp)
                        if self._open_db(reopen=True):
                            self._last_error = None
                            self._report("Реестр обновлён", percent=1.0, done=True)
                            return True
                        raise RuntimeError("база не открылась после обновления")
                    except Exception as e:
                        last_err = e
                        self._last_error = f"{type(e).__name__}: {e}"
                        self._report(f"Не удалось скачать ({url}): {self._last_error}")
                        if attempt == 1:
                            await asyncio.sleep(self.RETRY_DELAY_SEC)
        finally:
            gz_tmp.unlink(missing_ok=True)
            db_tmp.unlink(missing_ok=True)
        self._report(
            f"Обновление не удалось: {self._last_error or 'нет связи'}", done=True
        )
        print(f"⚠️ Ошибка обновления реестра РКН: {last_err}")
        return False

    # ------------------------------------------------------------------ #
    # Публичный API
    # ------------------------------------------------------------------ #

    async def _ensure_index_async(self) -> None:
        """Достраивает индекс по domain в worker-потоке (не блокируя event loop).

        На дампе в ~2 млн строк построение занимает единицы секунд и делается
        один раз на версию файла; последующие вызовы — мгновенная проверка.
        """
        if self._db is not None:
            await asyncio.to_thread(self._ensure_index)

    async def ensure_loaded(self, force: bool = False) -> bool:
        """Гарантирует, что база открыта и (если возможно) свежая.

        True  — база доступна для check_domain (возможно, устарешая).
        False — базы нет совсем (проверка по реестру невозможна).
        """
        async with self._lock:
            if self._db is not None and not force and self._is_fresh():
                await self._ensure_index_async()
                return True
            if not force and self._is_fresh() and self._open_db():
                await self._ensure_index_async()
                return True
            # После недавней неудачи не долбим сеть (кроме явного force)
            if (
                not force
                and self._last_failed_attempt is not None
                and (datetime.now() - self._last_failed_attempt) < self.FAILED_RETRY_BACKOFF
            ):
                return self._db is not None or self._open_db()

            mtime = self._db_mtime()
            if force:
                reason = "принудительное обновление"
            elif mtime is None:
                reason = f"локальная база отсутствует ({self.DB_PATH})"
            else:
                age_h = (datetime.now() - mtime).total_seconds() / 3600
                reason = f"база устарела ({age_h:.1f} ч > TTL {self.ttl_hours} ч)"
            print(f"ℹ️ Реестр РКН: запускаем загрузку — {reason}", flush=True)

            ok = await self._update()
            if not ok:
                self._last_failed_attempt = datetime.now()
            # Откат на старую локальную базу, если она есть
            if self._db is None:
                self._open_db()
            if self._db is not None:
                await self._ensure_index_async()
            return self._db is not None


    async def force_update(self) -> tuple:
        """Ручное обновление (кнопка в UI). Возвращает (ok, сообщение).

        ok=True  — дамп реально скачался и база пересоздана.
        ok=False — скачать не удалось; при этом старая база может остаться
                   рабочей (об этом будет сказано в сообщении).
        """
        async with self._lock:
            ok = await self._update()
            if not ok:
                self._last_failed_attempt = datetime.now()
            if self._db is None:
                self._open_db()
            if ok:
                stats = await self.get_stats()
                return True, f"Обновлено: {stats.get('total', 0)} доменов"
            if self._db is not None:
                return (
                    False,
                    f"Обновить не удалось, работаем со старой базой "
                    f"({self._last_error or 'нет связи'})",
                )
            return False, f"Не удалось обновить реестр ({self._last_error or 'нет связи'})"

    def _lookup_row(self, domain: str) -> tuple:
        """Точный lookup по домену. Возвращает (row, список_колонок).

        Дополнительно к базовым колонкам читаются метаданные записи,
        если дамп их содержит (см. mirror/build_registry.py):
        decision_date/appear_date/decision_number — даты и номер решения.
        """
        cols = self._columns or {"domain", "block_type", "reason"}
        sel = [
            c
            for c in (
                "domain",
                "block_type",
                "reason",
                "decision_date",
                "appear_date",
                "decision_number",
                "ips",
                "urls",
            )
            if c in cols
        ]
        try:
            cursor = self._db.cursor()
            cursor.execute(
                f"SELECT {', '.join(sel)} FROM domains WHERE domain = ?", (domain,)
            )
            return cursor.fetchone(), sel
        except sqlite3.Error:
            return None, sel

    async def check_domain(self, domain: str) -> Optional[dict]:
        await self.ensure_loaded()
        if self._db is None:
            return None
        # Весь SQLite — в worker-потоке (asyncio.to_thread): на дампах без
        # индекса lookup — полный скан, он не должен замораживать UI-поток.
        return await asyncio.to_thread(
            self._lookup_sync, (domain or "").strip().lower()
        )

    def _lookup_sync(self, domain: str) -> Optional[dict]:
        """Синхронная часть check_domain (выполняется в worker-потоке)."""
        with self._db_lock:
            return self._lookup_domain(domain)

    def _lookup_domain(self, domain: str) -> Optional[dict]:
        if self._db is None:
            return None
        if domain.startswith("www."):
            domain = domain[4:]
        row, sel = self._lookup_row(domain)
        wildcard = False
        if row is None:
            # Wildcard-записи реестра: "*.dom.ru" закрывает и сам dom.ru, и все
            # поддомены. Проверяем wildcard-кандидаты от текущего домена вверх:
            # sub.dom.ru -> *.sub.dom.ru -> *.dom.ru
            labels = domain.split(".")
            for k in range(0, max(1, len(labels) - 1)):
                candidate = "*." + ".".join(labels[k:])
                row, sel = self._lookup_row(candidate)
                if row is not None:
                    wildcard = True
                    break
        if row is None:
            return None
        data = dict(zip(sel, row))
        result = {
            "in_registry": True,
            "domain": data.get("domain", domain),
            "block_type": data.get("block_type") or "unknown",
            "reason": data.get("reason") or "Причина не указана",
        }
        if wildcard:
            result["wildcard"] = True
        # Метаданные из дампа v2 (mirror/build_registry.py): даты внесения /
        # решения и номер решения. В старых дампах этих колонок нет — не падаем.
        if data.get("appear_date"):
            result["appear_date"] = data["appear_date"]
        if data.get("decision_date"):
            result["decision_date"] = data["decision_date"]
        if data.get("decision_number"):
            result["decision_number"] = data["decision_number"]
        ips_str = data.get("ips")
        if ips_str:
            result["ips"] = [x for x in str(ips_str).split("|") if x]
        urls_str = data.get("urls")
        if urls_str:
            result["urls"] = [x for x in str(urls_str).split("|") if x]
        return result

    async def get_stats(self) -> dict:
        """Статистика по ЛОКАЛЬНОЙ базе. Сеть не трогает, ошибок не бросает,
        event loop НЕ блокирует: весь SQLite выполняется в worker-потоке.
        """
        if self._db is None:
            self._open_db()
        if self._db is None:
            mtime = self._db_mtime()
            return {
                "total": 0,
                "last_update": mtime.isoformat() if mtime else None,
                "stale": True,
                "error": self._last_error,
                "source_url": self.last_source_url,
                "dump_updated": self.last_dump_updated,
                "data_date": None,
            }
        return await asyncio.to_thread(self._stats_sync)

    def _stats_sync(self) -> dict:
        """Синхронная часть get_stats (выполняется в worker-потоке)."""
        with self._db_lock:
            if self._db is None:
                return {"total": 0, "stale": True, "error": self._last_error}
            # Заодно гарантируем индекс (на старых дампах v1 его нет —
            # строится один раз на версию файла)
            self._ensure_index()
            mtime = self._db_mtime()
            stats = {
                "total": 0,
                "last_update": mtime.isoformat() if mtime else None,
                "stale": True,
                "error": self._last_error,
                "source_url": self.last_source_url,
                "dump_updated": self.last_dump_updated,
            }
            try:
                sig = self._db_signature()
                if self._stats_extra is None or self._stats_sig != sig:
                    extra: dict = {}
                    # Дампы v2 пишут число доменов в meta (см.
                    # mirror/build_registry.py) — тогда COUNT-скан не нужен вовсе
                    if self.last_unique_domains is not None:
                        extra["total"] = self.last_unique_domains
                    else:
                        cursor = self._db.cursor()
                        cursor.execute("SELECT COUNT(*) FROM domains")
                        extra["total"] = cursor.fetchone()[0]
                    # Самая свежая дата внесения — фактическая свежесть ДАННЫХ
                    # (mtime файла — свежесть СКАЧИВАНИЯ). Кэшируется по
                    # сигнатуре файла: MAX по 1.9 млн строк недёшев.
                    if self._columns and "appear_date" in self._columns:
                        try:
                            cursor = self._db.cursor()
                            cursor.execute("SELECT MAX(appear_date) FROM domains")
                            row = cursor.fetchone()
                            if row and row[0]:
                                extra["data_date"] = str(row[0])
                        except sqlite3.Error:
                            pass
                    self._stats_extra = extra
                    self._stats_sig = sig
                stats["total"] = self._stats_extra.get("total", 0)
                stats["data_date"] = self._stats_extra.get("data_date")
                stats["stale"] = not self._is_fresh()
            except sqlite3.Error as e:
                stats["error"] = f"{type(e).__name__}: {e}"
            return stats

    def close(self) -> None:
        if self._db is not None:
            try:
                self._db.close()
            finally:
                self._db = None

    @staticmethod
    def _short_source(url: str) -> str:
        """Короткое имя источника (только домен) для статусных строк."""
        try:
            from urllib.parse import urlparse

            return urlparse(url).netloc or url
        except Exception:
            return url

    @staticmethod
    def _fmt_date(value: Optional[str]) -> str:
        """ISO-дата 'yyyy-mm-dd' -> 'dd.mm.yyyy'; иначе строка как есть."""
        if not value:
            return ""
        s = str(value).strip()
        try:
            return datetime.strptime(s, "%Y-%m-%d").strftime("%d.%m.%Y")
        except ValueError:
            return s

    @staticmethod
    def format_stats(stats: Optional[dict]) -> str:
        """Человекочитаемый статус для UI (стартовый экран / настройки)."""
        if not stats:
            return "Реестр: нет данных"
        total = stats.get("total") or 0
        if total <= 0:
            base = "Реестр не загружен (локальной базы нет)"
        else:
            ts = stats.get("last_update")
            when = (
                datetime.fromisoformat(ts).strftime("%d.%m.%Y %H:%M")
                if ts
                else "дата неизвестна"
            )
            total_str = f"{total:,}".replace(",", " ")
            base = f"Реестр: {total_str} доменов · обновлён {when}"
            if stats.get("stale"):
                base += " · устарел"
        data_date = stats.get("data_date")
        if data_date:
            base += f"\nДанные реестра от: {RKNRegistry._fmt_date(data_date)}"
        src = stats.get("source_url")
        if src:
            base += f"\nИсточник: {RKNRegistry._short_source(src)}"
        dump_updated = stats.get("dump_updated")
        if dump_updated:
            base += f"\nОфициальный дамп РКН от: {dump_updated}"
        err = stats.get("error")
        if err:
            base += f"\nПоследняя ошибка: {err}"
        return base


async def read_registry_settings(prefs) -> dict:
    """Читает настройки реестра прямо из SharedPreferences.

    Нужна, чтобы НЕ добавлять атрибуты в AppState (у пользователя свой
    app_state.py, и любые новые поля там падают с AttributeError).
    Достаточно, чтобы у объекта состояния было поле prefs.

    Возвращает dict: enabled (bool), ttl_hours (int), mirror_url (str|"").
    """
    cfg = {"enabled": True, "ttl_hours": RKNRegistry.DEFAULT_TTL_HOURS, "mirror_url": ""}
    try:
        v = await prefs.get("registry_check_enabled")
        if v is not None:
            cfg["enabled"] = bool(v)
    except Exception:
        pass
    try:
        v = await prefs.get("registry_ttl_hours")
        if v is not None:
            cfg["ttl_hours"] = max(1, int(v))
    except Exception:
        pass
    try:
        v = await prefs.get("registry_mirror_url")
        if v:
            cfg["mirror_url"] = str(v).strip()
    except Exception:
        pass
    return cfg
