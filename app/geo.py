# -*- coding: utf-8 -*-
"""Где находится точка проверки: провайдер и город по-русски.

Названия городов и стран из Globalping и RIPEstat приходят по-английски — переводим частые.
Определение по IP — через RIPEstat (RIPE NCC): владелец сети и город по базе MaxMind GeoLite.
Наружу уходит только IP-адрес, который нужно определить."""
import ipaddress
import json
import re
import urllib.parse
import urllib.request

RIPESTAT = "https://stat.ripe.net/data/"

COUNTRIES = {
    "RU": "Россия", "BY": "Беларусь", "KZ": "Казахстан", "UA": "Украина", "AM": "Армения", "GE": "Грузия",
    "AZ": "Азербайджан", "UZ": "Узбекистан", "KG": "Киргизия", "TJ": "Таджикистан", "MD": "Молдова",
    "MN": "Монголия", "TR": "Турция", "DE": "Германия", "NL": "Нидерланды", "FI": "Финляндия", "SE": "Швеция",
    "NO": "Норвегия", "DK": "Дания", "EE": "Эстония", "LV": "Латвия", "LT": "Литва", "PL": "Польша",
    "CZ": "Чехия", "SK": "Словакия", "AT": "Австрия", "CH": "Швейцария", "FR": "Франция", "GB": "Великобритания",
    "IE": "Ирландия", "BE": "Бельгия", "LU": "Люксембург", "IT": "Италия", "ES": "Испания", "PT": "Португалия",
    "GR": "Греция", "CY": "Кипр", "BG": "Болгария", "RO": "Румыния", "HU": "Венгрия", "RS": "Сербия",
    "HR": "Хорватия", "SI": "Словения", "IS": "Исландия", "IL": "Израиль", "AE": "ОАЭ", "IN": "Индия",
    "CN": "Китай", "HK": "Гонконг", "SG": "Сингапур", "JP": "Япония", "KR": "Южная Корея", "US": "США",
    "CA": "Канада", "BR": "Бразилия", "AU": "Австралия", "ZA": "ЮАР",
}

CITIES = {
    # Россия
    "moscow": "Москва", "saint petersburg": "Санкт-Петербург", "st petersburg": "Санкт-Петербург",
    "st. petersburg": "Санкт-Петербург", "sankt-peterburg": "Санкт-Петербург", "novosibirsk": "Новосибирск",
    "yekaterinburg": "Екатеринбург", "ekaterinburg": "Екатеринбург", "kazan": "Казань",
    "nizhniy novgorod": "Нижний Новгород", "nizhny novgorod": "Нижний Новгород", "chelyabinsk": "Челябинск",
    "samara": "Самара", "omsk": "Омск", "rostov-on-don": "Ростов-на-Дону", "ufa": "Уфа",
    "krasnoyarsk": "Красноярск", "voronezh": "Воронеж", "perm": "Пермь", "volgograd": "Волгоград",
    "krasnodar": "Краснодар", "saratov": "Саратов", "tyumen": "Тюмень", "tolyatti": "Тольятти",
    "togliatti": "Тольятти", "izhevsk": "Ижевск", "barnaul": "Барнаул", "irkutsk": "Иркутск",
    "khabarovsk": "Хабаровск", "vladivostok": "Владивосток", "yaroslavl": "Ярославль", "tomsk": "Томск",
    "kaliningrad": "Калининград", "sochi": "Сочи", "tula": "Тула", "kursk": "Курск", "stavropol": "Ставрополь",
    "murmansk": "Мурманск", "arkhangelsk": "Архангельск", "kemerovo": "Кемерово", "novokuznetsk": "Новокузнецк",
    "ryazan": "Рязань", "penza": "Пенза", "lipetsk": "Липецк", "kirov": "Киров", "cheboksary": "Чебоксары",
    "tver": "Тверь", "bryansk": "Брянск", "ivanovo": "Иваново", "belgorod": "Белгород", "surgut": "Сургут",
    "vladimir": "Владимир", "orenburg": "Оренбург", "smolensk": "Смоленск", "kaluga": "Калуга", "chita": "Чита",
    "petrozavodsk": "Петрозаводск", "yakutsk": "Якутск", "ulan-ude": "Улан-Удэ", "magadan": "Магадан",
    "korolev": "Королёв", "khimki": "Химки", "podolsk": "Подольск", "balashikha": "Балашиха",
    "zelenograd": "Зеленоград", "dubna": "Дубна", "vologda": "Вологда", "novorossiysk": "Новороссийск",
    "makhachkala": "Махачкала", "astrakhan": "Астрахань", "ulyanovsk": "Ульяновск", "tambov": "Тамбов",
    "kostroma": "Кострома", "pskov": "Псков", "veliky novgorod": "Великий Новгород", "syktyvkar": "Сыктывкар",
    "nizhnevartovsk": "Нижневартовск", "khanty-mansiysk": "Ханты-Мансийск", "norilsk": "Норильск",
    "blagoveshchensk": "Благовещенск", "yuzhno-sakhalinsk": "Южно-Сахалинск",
    "petropavlovsk-kamchatsky": "Петропавловск-Камчатский", "orel": "Орёл", "kurgan": "Курган",
    "vladikavkaz": "Владикавказ", "grozny": "Грозный", "nalchik": "Нальчик", "saransk": "Саранск",
    "yoshkar-ola": "Йошкар-Ола", "naberezhnye chelny": "Набережные Челны", "magnitogorsk": "Магнитогорск",
    "sterlitamak": "Стерлитамак", "taganrog": "Таганрог", "abakan": "Абакан", "kyzyl": "Кызыл",
    # рядом и в Европе — частые узлы Globalping и хостинги
    "minsk": "Минск", "almaty": "Алматы", "astana": "Астана", "tashkent": "Ташкент", "bishkek": "Бишкек",
    "yerevan": "Ереван", "tbilisi": "Тбилиси", "baku": "Баку", "chisinau": "Кишинёв", "kyiv": "Киев",
    "kiev": "Киев", "istanbul": "Стамбул", "frankfurt am main": "Франкфурт-на-Майне",
    "frankfurt": "Франкфурт-на-Майне", "falkenstein": "Фалькенштайн", "nuremberg": "Нюрнберг",
    "berlin": "Берлин", "munich": "Мюнхен", "dusseldorf": "Дюссельдорф", "düsseldorf": "Дюссельдорф",
    "hamburg": "Гамбург", "amsterdam": "Амстердам", "rotterdam": "Роттердам", "the hague": "Гаага",
    "helsinki": "Хельсинки", "tuusula": "Туусула", "stockholm": "Стокгольм", "oslo": "Осло",
    "copenhagen": "Копенгаген", "london": "Лондон", "paris": "Париж", "warsaw": "Варшава", "riga": "Рига",
    "tallinn": "Таллин", "vilnius": "Вильнюс", "prague": "Прага", "vienna": "Вена", "zurich": "Цюрих",
    "milan": "Милан", "madrid": "Мадрид", "dublin": "Дублин", "brussels": "Брюссель",
    "luxembourg": "Люксембург", "sofia": "София", "bucharest": "Бухарест", "budapest": "Будапешт",
    "belgrade": "Белград", "limassol": "Лимассол", "nicosia": "Никосия", "tel aviv": "Тель-Авив",
    "dubai": "Дубай", "new york": "Нью-Йорк", "ashburn": "Эшберн", "chicago": "Чикаго", "dallas": "Даллас",
    "los angeles": "Лос-Анджелес", "singapore": "Сингапур", "tokyo": "Токио", "hong kong": "Гонконг",
}

_LEGAL = re.compile(r"\b(?:L\.?L\.?C|JSC|PJSC|OJSC|CJSC|Ltd|LTD|Limited|GmbH|Inc|Corp|B\.?V|AB|Oy|S\.?A|SAS|"
                    r"OOO|AO|PAO|ZAO|Co)\b\.?", re.I)


def city_ru(city):
    c = (city or "").strip()
    return CITIES.get(c.lower(), c)


def country_ru(code):
    c = (code or "").strip().upper()
    return COUNTRIES.get(c, c)


def org_short(s):
    """«HETZNER-AS - Hetzner Online GmbH, DE» → «Hetzner Online»; «PJSC Example Telecom» → «Example Telecom»."""
    s = (s or "").strip()
    if " - " in s:
        s = s.split(" - ", 1)[1]
    s = re.sub(r",\s*[A-Z]{2}$", "", s)
    s = _LEGAL.sub("", s)
    s = re.sub(r"[\"'«»]", "", s)
    s = re.sub(r"\s+", " ", s).strip(" ,.-")
    return s[:40]


def where(city, country):
    """«Москва» для России, «Франкфурт-на-Майне, Германия» для остальных."""
    c, k = city_ru(city), (country or "").upper()
    if c and k == "RU":
        return c
    return ", ".join(x for x in (c, country_ru(k)) if x)


def label(geo):
    """Подпись точки: «Hetzner Online · Хельсинки, Финляндия»."""
    if not geo:
        return ""
    return " · ".join(x for x in (geo.get("org"), where(geo.get("city"), geo.get("country"))) if x)


def _get(call, timeout, **q):
    q["sourceapp"] = "tspu-monitor"
    url = RIPESTAT + call + "/data.json?" + urllib.parse.urlencode(q)
    req = urllib.request.Request(url, headers={"User-Agent": "tspu-monitor", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(200_000).decode("utf-8")).get("data") or {}


def public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return a.is_global


def lookup(ip=None, timeout=6):
    """Провайдер и город по IP через RIPEstat. Без ip — для собственного внешнего адреса.
    Возвращает dict(ip, asn, org, city, country) или None, если определить не удалось."""
    try:
        if not ip:
            ip = str(_get("whats-my-ip", timeout).get("ip") or "")
        if not public_ip(ip):
            return None
        out = dict(ip=ip, asn=None, org="", city="", country="")
        try:
            asns = _get("prefix-overview", timeout, resource=ip).get("asns") or []
            if asns:
                out["asn"] = asns[0].get("asn")
                out["org"] = org_short(asns[0].get("holder"))
        except Exception:
            pass
        try:
            best = None
            for lr in _get("maxmind-geo-lite", timeout, resource=ip).get("located_resources") or []:
                for loc in lr.get("locations") or []:
                    if best is None or (loc.get("covered_percentage") or 0) > (best.get("covered_percentage") or 0):
                        best = loc
            if best:
                out["city"] = str(best.get("city") or "")[:60]
                out["country"] = str(best.get("country") or "")[:2].upper()
        except Exception:
            pass
        return out if (out["org"] or out["city"] or out["country"]) else None
    except Exception:
        return None
