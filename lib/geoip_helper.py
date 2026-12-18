# lib/geoip_helper.py
"""
Чтение GeoIP базы. Работает с любой MMDB-базой (MaxMind GeoLite2 или db-ip.com).
"""
from typing import List, Optional, Tuple

from .paths import get_geoip_db_path

_reader = None
_db_sig_known: Optional[Tuple[str, int]] = None  # (path, st_mtime_ns)


COUNTRY_NAMES = {
    # Россия и СНГ
    "RU": "Россия",
    "BY": "Беларусь",
    "KZ": "Казахстан",
    "UA": "Украина",
    "AM": "Армения",
    "GE": "Грузия",
    "AZ": "Азербайджан",
    "UZ": "Узбекистан",
    "KG": "Кыргызстан",
    "TJ": "Таджикистан",
    "TM": "Туркменистан",
    "MD": "Молдова",
    # Европа (основные хостинги и IX)
    "DE": "Германия",
    "NL": "Нидерланды",
    "FI": "Финляндия",
    "SE": "Швеция",
    "NO": "Норвегия",
    "DK": "Дания",
    "IS": "Исландия",
    "GB": "Великобритания",
    "IE": "Ирландия",
    "FR": "Франция",
    "BE": "Бельгия",
    "LU": "Люксембург",
    "CH": "Швейцария",
    "AT": "Австрия",
    "PL": "Польша",
    "CZ": "Чехия",
    "SK": "Словакия",
    "HU": "Венгрия",
    "RO": "Румыния",
    "BG": "Болгария",
    "EE": "Эстония",
    "LV": "Латвия",
    "LT": "Литва",
    "ES": "Испания",
    "PT": "Португалия",
    "IT": "Италия",
    "GR": "Греция",
    "RS": "Сербия",
    "HR": "Хорватия",
    "SI": "Словения",
    "CY": "Кипр",
    "MT": "Мальта",
    # Америка
    "US": "США",
    "CA": "Канада",
    "MX": "Мексика",
    "BR": "Бразилия",
    "AR": "Аргентина",
    "CL": "Чили",
    "CO": "Колумбия",
    "PA": "Панама",
    # Ближний Восток и Азия
    "TR": "Турция",
    "AE": "ОАЭ",
    "IL": "Израиль",
    "SA": "Саудовская Аравия",
    "QA": "Катар",
    "BH": "Бахрейн",
    "IR": "Иран",
    "SG": "Сингапур",
    "JP": "Япония",
    "KR": "Южная Корея",
    "HK": "Гонконг",
    "TW": "Тайвань",
    "CN": "Китай",
    "IN": "Индия",
    "VN": "Вьетнам",
    "TH": "Таиланд",
    "MY": "Малайзия",
    "ID": "Индонезия",
    "PH": "Филиппины",
    # Океания и Африка
    "AU": "Австралия",
    "NZ": "Новая Зеландия",
    "ZA": "ЮАР",
    "EG": "Египет",
    "SC": "Сейшелы",
    "MU": "Маврикий",
}


def _iso_to_emoji_flag(code: str) -> str:
    """Превращает 2-буквенный ISO-код страны (например, 'NL') в эмодзи-флаг 🇳🇱."""
    if len(code) != 2 or not code.isalpha():
        return "🌍"
    upper = code.upper()
    return chr(0x1F1E6 + ord(upper[0]) - ord("A")) + chr(0x1F1E6 + ord(upper[1]) - ord("A"))


def _code_to_flag(country_code: str) -> str:
    """Конвертация ISO-кода страны в эмодзи-флаг + русское название."""
    code = (country_code or "XX").strip().upper()
    if code == "XX" or len(code) != 2 or not code.isalpha():
        return "🌍 Неизвестно"
    flag = _iso_to_emoji_flag(code)
    name = COUNTRY_NAMES.get(code, code)
    return f"{flag} {name}"


def _get_reader():
    """Возвращает reader базы. Автоматически переоткрывает при обновлении файла."""
    global _reader, _db_sig_known

    db_path = get_geoip_db_path()
    if not db_path.exists():
        return None

    try:
        current_sig = (str(db_path), db_path.stat().st_mtime_ns)
    except OSError:
        return None

    if _reader is not None and _db_sig_known == current_sig:
        return _reader

    try:
        import maxminddb

        if _reader is not None:
            try:
                _reader.close()
            except Exception:
                pass
        _reader = maxminddb.open_database(str(db_path))
        _db_sig_known = current_sig
        return _reader
    except ImportError:
        print("⚠️ GeoIP: модуль 'maxminddb' не установлен (выполните: uv add maxminddb)", flush=True)
        return None
    except Exception as err:
        print(f"⚠️ GeoIP: ошибка открытия {db_path}: {err}", flush=True)
        return None


def reload():
    """Сбрасывает кэш reader."""
    global _reader, _db_sig_known
    old_reader = _reader
    _reader = None
    _db_sig_known = None
    if old_reader is not None:
        try:
            old_reader.close()
        except Exception:
            pass


def get_country_summary(ips: List[str]) -> str:
    """Возвращает краткую сводку по странам для списка IP."""
    if not ips:
        return "Нет данных"

    reader = _get_reader()
    if not reader:
        return "Геоданные недоступны"

    countries: List[str] = []
    for ip in ips[:5]:
        try:
            record = reader.get(ip)
            if record and "country" in record:
                code = record["country"].get("iso_code", "XX")
                label = _code_to_flag(code)
                if label not in countries:
                    countries.append(label)
        except Exception:
            continue

    if not countries:
        return "Не определено"

    if len(ips) > 1:
        return " ".join(countries) + f" ({len(ips)} IP)"
    return " ".join(countries)
