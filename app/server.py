#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ТСПУ-монитор — веб-сервис.
Постоянно проверяет доступность ресурсов из сети, где запущен, определяет тип
блокировки (DNS / IP / SNI / TCP 16-20 / заглушка / белые списки), замечает замедление,
проблемы HTTP/3 и ECH и отдаёт веб-интерфейс.

Только стандартная библиотека Python 3.10+.
Переменные окружения:
  PORT        — порт веб-интерфейса (по умолчанию 8080)
  DATA_DIR    — где хранить настройки и историю (по умолчанию /data)
  BASIC_AUTH  — "логин:пароль", если нужен вход по паролю (по умолчанию без пароля)
  ALT_DNS     — альтернативный DNS для сверки (по умолчанию Яндекс DNS)
  GLOBALPING_TOKEN — токен Globalping, если бесплатного лимита не хватит (необязательно)

Агенты (точки проверки в других сетях) — тот же движок проверок, см. agent.py.
Агент сам подключается к серверу (POST /api/agent/sync с ключом), забирает список ресурсов
и присылает результаты. Сервер к агентам не подключается.
"""
import base64
import csv
import datetime as dt
import hashlib
import hmac
import http.cookies
import io
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import geo
import quic

DATA_DIR = os.environ.get("DATA_DIR", "/data")
PORT = int(os.environ.get("PORT", "8080"))
AUTH = os.environ.get("BASIC_AUTH", "").strip()
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
try:
    VERSION = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION")).read().strip()
except OSError:
    VERSION = "dev"
ALT_DNS = os.environ.get("ALT_DNS", "77.88.8.8")
ALT_DNS_NAME = os.environ.get("ALT_DNS_NAME", "Яндекс DNS" if ALT_DNS.startswith("77.88.8.") else f"DNS {ALT_DNS}")
GLOBALPING_TOKEN = os.environ.get("GLOBALPING_TOKEN", "").strip()
DEFAULT_USER, DEFAULT_PASS = "admin", "admin"   # создаются при первом запуске, меняются в настройках
PBKDF2_ITER = 200_000
SESSION_TTL = 7 * 86400          # вход действует 7 дней
COOKIE = "tspu_session"
LOGIN_MAX_FAILS, LOGIN_WINDOW = 5, 600   # 5 неудачных попыток → пауза 10 минут
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DIAG_GAP = 120         # ручной запуск: не чаще раза в 2 минуты на ресурс
DIAG_GAP_ALERT = 600   # по тревоге: не чаще раза в 10 минут на ресурс (если ресурс «мигает»)
GP_PER_HOUR = 20       # Globalping: не больше 20 замеров в час (≈140 узлов, бесплатный лимит больше)
DIAG_REPEAT = 600      # пока ресурс недоступен — повторять проверку из других сетей каждые 10 минут…
DIAG_REPEAT_LONG = 1800  # …а после первого часа сбоя — каждые 30 минут
GP_RESERVE = 4         # повторам не отдаём последние 4 замера часового лимита: они для новых тревог и ручных запусков
REPEAT_REASON = "повтор во время сбоя"
DIAG_NEAR = 300_000    # в списке проверок за отрезок — проверки из других сетей в пределах 5 минут от него

MIN_CYCLE = 10         # проверки по кнопке — не чаще раза в 10 секунд
MAX_BODY = 256 * 1024  # предельный размер запроса к API
MAX_READ = 64 * 1024
STALL_MIN, STALL_MAX = 10_000, 30_000
SPARK_HOURS, SPARK_BUCKETS = 6, 36
KEEP_DAYS = 35
AGENT_MIN_SYNC = 2          # агент может присылать результаты не чаще раза в 2 секунды
AGENT_MAX_RESULTS = 400
AGENT_MAX_BACKLOG = 600      # проверок, накопленных агентом без связи, — за один обмен
BACKLOG_MAX_AGE = 86400_000  # досланные проверки старше суток не принимаем
BAD_TOKEN_LIMIT = 10         # попыток с неверным ключом агента с одного адреса за 10 минут
ZOOM_STEPS = (5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600)   # шаг шкалы при увеличении, с
AGENT_NAME_MAX = 40
AGENT_MAX_COUNT = 50
BAD_SLEEP = threading.BoundedSemaphore(4)
# Частая проверка отдельных ресурсов
BOOST_MAX = 5               # одновременно не больше 5 ресурсов — чтобы не долбить чужие серверы
BOOST_EVERY = (5, 10, 15, 30)
BOOST_MINUTES = (15, 60, 240, 1440)
# Подробная история: окно и шаг шкалы (с)
RANGES = {"hour": (3600, 15), "6h": (6 * 3600, 90), "day": (86400, 300), "week": (7 * 86400, 1800)}
RAW_MAX_SPAN = 2 * 3600_000  # список отдельных замеров — не больше чем за 2 часа

# Контрольные сайты: разные компании и разные сети (AS), чтобы сбой одного не путал вывод.
# Российские — те, что обычно попадают в белые списки; зарубежные — те, что в обычное время
# открываются из России без обходов.
CONTROLS = [
    ("c-ya", "ru", "Яндекс", "https://ya.ru/"),
    ("c-gu", "ru", "Госуслуги", "https://www.gosuslugi.ru/"),
    ("c-vk", "ru", "VK", "https://vk.com/"),
    ("c-sb", "ru", "Сбербанк", "https://www.sberbank.ru/"),
    ("c-oz", "ru", "Ozon", "https://www.ozon.ru/"),
    ("c-wb", "ru", "Wildberries", "https://www.wildberries.ru/"),
    ("c-go", "foreign", "Google", "https://www.google.com/"),
    ("c-cf", "foreign", "Cloudflare", "https://www.cloudflare.com/"),
    ("c-gh", "foreign", "GitHub", "https://github.com/"),
    ("c-ms", "foreign", "Microsoft", "https://www.microsoft.com/"),
    ("c-ap", "foreign", "Apple", "https://www.apple.com/"),
    ("c-py", "foreign", "Python.org", "https://www.python.org/"),
]
# Голосование большинством: «работают» — не меньше 75 %, «лежат» — работают не больше 25 %
MOSTLY_UP, MOSTLY_DOWN = 0.75, 0.25

PENDING, OK, SMALL, DNS, DNS_SPOOF, IP, REFUSED, SNI, CERT, S1620, STALL, ERR, DENIED, HTTP_ERR, STUB = (
    "PENDING", "OK", "OK_SMALL", "DNS", "DNS_SPOOF", "IP_BLOCK", "REFUSED", "SNI_BLOCK",
    "FAKE_CERT", "TCP_16_20", "STALL", "ERROR", "HTTP_DENIED", "HTTP_ERROR", "HTTP_STUB")
LABELS = {
    PENDING: "проверяется…", OK: "работает", SMALL: "работает",
    DNS: "не резолвится DNS", DNS_SPOOF: "адрес из вашего DNS не работает, другой работает", IP: "нет соединения: блок по IP / белый список",
    REFUSED: "соединение отклонено", SNI: "обрыв на TLS: блок по SNI",
    CERT: "подменённый сертификат (заглушка?)", S1620: "замирает после ~16–20 КБ: TCP 16-20",
    STALL: "данные перестали идти", ERR: "ошибка",
    DENIED: "сервер отказал в доступе (HTTP 403/451)", HTTP_ERR: "сервер ответил ошибкой HTTP",
    STUB: "заглушка о блокировке вместо сайта",
    "TLS_SLOW": "сильное замедление: TLS по имени сайта еле проходит",
    "TLS_ERROR": "сервер не принял TLS-соединение",
}
TLS_SLOW, TLS_ERR = "TLS_SLOW", "TLS_ERROR"
# Сбои, причина которых — сам сервер, а не блокировка (по наблюдениям ТСПУ режет молча или сбросом,
# а не отказом соединения, ошибкой TLS или кодом HTTP)
SERVER_SIDE = {"REFUSED", "TLS_ERROR", "HTTP_DENIED", "HTTP_ERROR"}
# Предупреждения: сайт открывается, но что-то не так. Тревогу не поднимают.
WARN_ECH, WARN_QUIC, WARN_SLOW, WARN_CHANGED = "ECH", "QUIC", "SLOW", "CHANGED"
WARN_NAMES = {WARN_ECH: "сайт публикует ECH", WARN_QUIC: "HTTP/3 (QUIC) не проходит",
              WARN_SLOW: "замедление", WARN_CHANGED: "ответ не похож на обычный"}
# Уровни блокировки: какие механизмы сейчас действуют на ресурс (может быть несколько сразу)
L_DNS, L_IP, L_SNI, L_DATA, L_HTTP, L_QUIC, L_WL = "DNS", "IP", "SNI", "DATA", "HTTP", "QUIC", "WL"
STEP_NAMES = {L_DNS: "DNS", L_IP: "IP-адрес", L_SNI: "TLS (SNI)", L_DATA: "Загрузка",
              L_HTTP: "Ответ сайта", L_QUIC: "HTTP/3", L_WL: "Белые списки"}
LAYER_NAMES = {L_DNS: "DNS", L_IP: "по IP", L_SNI: "по имени (SNI)", L_DATA: "обрыв загрузки",
               L_HTTP: "заглушка", L_QUIC: "HTTP/3", L_WL: "белые списки"}
RESIDUAL_TTL = 420     # после срабатывания блокировки по имени ТСПУ держит «остаточную» блокировку до 420 с (IMC 2022)
DOH_SERVERS = [("Cloudflare", "https://1.1.1.1/dns-query"), ("Google", "https://8.8.8.8/dns-query"),
               ("Яндекс", "https://77.88.8.8/dns-query")]
LAYER_TTL = 120        # разбор по уровням для одного ресурса — не чаще раза в 2 минуты
EXTRA_TTL = 1800       # запись HTTPS в DNS (ECH, h3) перечитываем раз в 30 минут
QUIC_TTL = 600         # QUIC проверяем не чаще раза в 10 минут на адрес
SPEED_MIN_BYTES = 24 * 1024   # скорость считаем, только если после первого куска пришло столько данных
# Заглушки провайдеров и РКН: перенаправление на страницу блокировки или её текст в ответе
STUB_URL_RE = re.compile(r"(?i)(zapret|blocked|blocklist|restrict|eais|rkn\.gov|warning\.rt\.ru|/block\b)")
STUB_MAX = 48 * 1024   # страницы-заглушки маленькие; большие страницы с этими словами — обычные статьи
STUB_TINY = 16 * 1024
STUB_PHRASE_RE = re.compile(r"(доступ|ресурс|сайт|страниц)[^.<>]{0,80}(ограничен|заблокирован|закрыт)")
STUB_TITLE_RE = re.compile(r"(?i)(ограничен|заблокирован|блокировк|запрещ|access\s+(denied|restricted)|\bblocked\b)")
RKN_MARKERS = ("rkn.gov.ru", "роскомнадзор", "149-фз", "единый реестр", "реестр запрещ")
MAX_REDIRECTS = 5
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
GOOD = {OK, SMALL}

now_ms = lambda: int(time.time() * 1000)


def log(*a):
    print(dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


# ---------------------------------------------------------------- проверка
def parse_url(s):
    """Домен или URL → проверка HTTPS/HTTP; голый IP или IP:порт (или tcp://…) → проверка TCP-соединения."""
    s = (s or "").strip()
    if not s or s.startswith("#"):
        return None
    if "://" not in s:
        s = ("tcp://" if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/?$", s) else "https://") + s
    try:
        u = urllib.parse.urlsplit(s)
        port = u.port
    except ValueError:
        return None
    if not u.hostname or u.scheme not in ("http", "https", "tcp"):
        return None
    try:
        ascii_host = u.hostname.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", ascii_host.lower()) or len(ascii_host) > 253:
        return None                     # мусор, кавычки, пробелы и IPv6 не принимаем
    if u.scheme == "tcp":
        port = port or 443
        return dict(url=f"tcp://{u.hostname.lower()}:{port}", scheme="tcp", host=u.hostname.lower(), port=port, path="/")
    path = urllib.parse.quote((u.path or "/") + (("?" + u.query) if u.query else ""), safe="/?&=%:@!$'()*+,;~-._")
    url = urllib.parse.urlunsplit((u.scheme, u.netloc.lower(), u.path or "/", u.query, ""))
    return dict(url=url, scheme=u.scheme, host=u.hostname.lower(),
                port=port or (443 if u.scheme == "https" else 80), path=path)


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
    except ValueError:
        return False


def _dns_build(host, qtype, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in host.encode("idna").split(b"."):
        if part:
            q += bytes([len(part)]) + part
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def dns_records(host, qtype=1, server=None, timeout=3):
    """Простой DNS-запрос напрямую к указанному серверу (UDP/53) → [(тип, rdata)]. [] — имени нет."""
    server = server or ALT_DNS
    qid = random.randint(0, 0xFFFF)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(_dns_build(host, qtype, qid), (server, 53))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    return _dns_parse(data, qid)


def _dns_parse(data, qid=None):
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if qid is not None and rid != qid:
        raise OSError("неверный ответ DNS")
    rcode = flags & 0xF
    if rcode == 3:
        return []
    if rcode != 0:
        raise OSError(f"DNS rcode {rcode}")

    def skip(off):
        while True:
            ln = data[off]
            if ln == 0:
                return off + 1
            if ln & 0xC0 == 0xC0:
                return off + 2
            off += ln + 1

    off = 12
    for _ in range(qd):
        off = skip(off) + 4
    out = []
    for _ in range(an):
        off = skip(off)
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        out.append((typ, data[off:off + rdlen]))
        off += rdlen
    return out


def dns_query(host, server=None, timeout=3):
    """Адреса IPv4 (запись A) от указанного DNS. [] — имени нет."""
    return [socket.inet_ntoa(r) for typ, r in dns_records(host, 1, server, timeout) if typ == 1 and len(r) == 4]


def doh_resolve(host, timeout=4):
    """Адреса через DNS-over-HTTPS — его провайдер не может незаметно подменить, в отличие от UDP/53.
    → (имя сервиса, [адреса]) или (None, None), если ни один сервис недоступен."""
    q = base64.urlsafe_b64encode(_dns_build(host, 1, 0)).rstrip(b"=").decode()
    for name, url in DOH_SERVERS:
        try:
            req = urllib.request.Request(f"{url}?dns={q}", headers={"Accept": "application/dns-message"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(65536)
            return name, [socket.inet_ntoa(x) for typ, x in _dns_parse(data) if typ == 1 and len(x) == 4]
        except Exception:
            continue
    return None, None


def system_dns():
    """Первый DNS-сервер системы (в Docker — встроенный 127.0.0.11), иначе альтернативный."""
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver" and IP_RE.match(p[1]):
                    return p[1]
    except OSError:
        pass
    return ALT_DNS


def dns_https(host):
    """Запись HTTPS (тип 65): какие протоколы объявлены (alpn) и опубликован ли ключ ECH."""
    info = dict(alpn=[], ech=False)
    for server in (system_dns(), ALT_DNS):
        try:
            recs = dns_records(host, 65, server)
            break
        except Exception:
            recs = None
    for typ, r in recs or []:
        if typ != 65 or len(r) < 3 or r[:2] == b"\x00\x00":   # приоритет 0 — псевдоним, параметров нет
            continue
        off = 2
        while off < len(r) and r[off]:
            off += r[off] + 1
        off += 1
        while off + 4 <= len(r):
            key, ln = struct.unpack(">HH", r[off:off + 4])
            val = r[off + 4:off + 4 + ln]
            off += 4 + ln
            if key == 1:      # alpn
                i = 0
                while i < len(val):
                    info["alpn"].append(val[i + 1:i + 1 + val[i]].decode("ascii", "replace"))
                    i += 1 + val[i]
            elif key == 5:    # ech
                info["ech"] = True
    return info


def alt_resolve(host):
    """Адреса через альтернативный DNS; None — если сам DNS не ответил."""
    try:
        return dns_query(host)
    except Exception:
        return None


def probe(t, ip, timeout, t0=None):
    """Шаги 2–4: TCP, TLS (здесь виден SNI), загрузка данных — к конкретному IP."""
    t0 = t0 or time.monotonic()
    res = dict(status=ERR, detail="", ms=None)
    try:
        sock = socket.create_connection((ip, t["port"]), timeout=timeout)
    except socket.timeout:
        res.update(status=IP, detail=f"{ip}: таймаут TCP-соединения")
        return res
    except ConnectionRefusedError:
        res.update(status=REFUSED, detail=f"{ip}:{t['port']}")
        return res
    except OSError as e:
        res.update(status=IP, detail=f"{ip}: {e}")
        return res

    if t["scheme"] == "tcp":
        sock.close()
        res.update(status=OK, ms=int((time.monotonic() - t0) * 1000), detail="TCP-соединение установлено")
        return res

    if t["scheme"] == "https":
        try:
            sock.settimeout(timeout)
            ctx = ssl.create_default_context()
            by_ip = bool(IP_RE.match(t["host"]))
            if by_ip:   # по голому IP имени сайта нет: SNI не отправляется, сертификат по имени не сверить
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=None if by_ip else t["host"])
        except ssl.SSLCertVerificationError as e:
            sock.close()
            code, msg = getattr(e, "verify_code", None), getattr(e, "verify_message", "") or str(e)
            if code in (9, 10):          # сертификат ещё не действует / просрочен — это сам сайт
                res.update(status=TLS_ERR, detail=f"сертификат сайта просрочен или ещё не действует ({msg[:80]}) — ошибка на стороне сайта")
            elif is_private(ip):          # внутренний адрес: свой УЦ или самоподписанный сертификат
                res.update(status=TLS_ERR, detail=f"сертификат не прошёл проверку ({msg[:80]}) — для внутреннего адреса "
                                                  "это обычно свой УЦ или самоподписанный сертификат")
            else:
                res.update(status=CERT, detail=f"сертификат не от этого сайта ({msg[:80]}) — соединение перехвачено?")
            return res
        except ssl.SSLError as e:
            sock.close()
            if tls_server_answered(e):
                res.update(status=TLS_ERR, detail=f"сервер ответил ошибкой TLS ({tls_reason(e)}) — сбой или настройка "
                                                  "на стороне сервера, а не блокировка")
            else:
                res.update(status=SNI, detail=f"{type(e).__name__}: {str(e)[:110]}")
            return res
        except (socket.timeout, ConnectionResetError, OSError) as e:
            sock.close()
            res.update(status=SNI, detail=f"{type(e).__name__}: {str(e)[:110]}")
            return res

    req = (f"GET {t['path']} HTTP/1.1\r\nHost: {t['host']}\r\n"
           f"User-Agent: {BROWSER_UA}\r\n"
           "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: ru-RU,ru;q=0.9,en;q=0.8\r\n"
           "Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
    got, broke, head = 0, None, b""
    t_first = first_len = None
    try:
        sock.settimeout(timeout)
        sock.sendall(req.encode())
        while got < MAX_READ:
            chunk = sock.recv(16384)
            if not chunk:
                break
            if t_first is None:
                t_first, first_len = time.monotonic(), len(chunk)
            if len(head) < 16384:
                head += chunk[:16384 - len(head)]
            got += len(chunk)
    except socket.timeout:
        broke = "таймаут"
    except (ConnectionResetError, ssl.SSLError, OSError) as e:
        broke = type(e).__name__
    finally:
        try:
            sock.close()
        except Exception:
            pass

    res["ms"] = int((time.monotonic() - t0) * 1000)
    hdr = head.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", hdr)
    res["http"] = int(m.group(1)) if m else None
    loc = re.search(r"(?im)^location:[ \t]*(\S+)", hdr)
    res["location"] = loc.group(1).strip() if loc else None
    res["altsvc_h3"] = bool(re.search(r"(?im)^alt-svc:.*\bh3(?:-\d+)?=", hdr))
    res["size"] = got
    if not broke and t_first is not None and got - first_len >= SPEED_MIN_BYTES:
        res["kbps"] = round((got - first_len) * 8 / max(time.monotonic() - t_first, 0.001) / 1000)
    body = head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = body.decode("cp1251", "replace")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    res["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else None
    stub = stub_reason(t, res, text.lower(), got)
    if stub and not (broke and got == 0):
        res.update(status=STUB, detail=stub)
        return res
    if broke:
        if got == 0:
            res.update(status=STALL, detail=f"нет ответа после соединения ({broke})")
        elif STALL_MIN <= got <= STALL_MAX:
            res.update(status=S1620, detail=f"получено {got // 1024} КБ, потом {broke}")
        else:
            res.update(status=STALL, detail=f"получено {got // 1024} КБ, потом {broke}")
    elif got >= STALL_MIN:
        res.update(status=OK)
    else:
        res.update(status=SMALL, detail=f"ответ {max(1, got // 1024)} КБ — обрыв после 16–20 КБ на нём не проявится; "
                                        "для такой проверки укажите адрес файла побольше")
    return res


_TLS_SERVER_REASONS = ("WRONG_VERSION_NUMBER", "UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE",
                       "UNRECOGNIZED_NAME", "NO_SHARED_CIPHER", "PACKET_LENGTH_TOO_LONG", "HTTP_REQUEST")


def tls_reason(e):
    return getattr(e, "reason", None) or str(e)[:80]


def tls_server_answered(e):
    """Ошибка TLS пришла от самого сервера (alert, неверный протокол), а не обрыв посередине.
    ТСПУ рвёт сбросом (RST) или молчанием — это не сюда."""
    if isinstance(e, ssl.SSLEOFError):
        return False
    r = str(tls_reason(e)).upper()
    return "ALERT" in r or any(x in r for x in _TLS_SERVER_REASONS)


def stub_reason(t, res, low, got):
    """Признаки страницы блокировки. Возвращает пояснение или None."""
    loc = res.get("location")
    if loc and 300 <= (res.get("http") or 0) < 400:
        try:
            lh = (urllib.parse.urlsplit(loc).hostname or "").lower()
        except ValueError:
            lh = ""
        same = not lh or lh == t["host"] or lh.endswith("." + t["host"]) or t["host"].endswith("." + lh)
        if not same and STUB_URL_RE.search(loc):
            return f"перенаправление на страницу блокировки: {loc[:120]}"
    if got <= STUB_MAX and low:
        # Признаков ищем несколько сразу: «Роскомнадзор» и «запрещено» бывают и в подвале обычных
        # российских сайтов (регистрация СМИ), поэтому одних слов мало.
        rkn = any(m in low for m in RKN_MARKERS)
        title = res.get("title") or ""
        why = None
        if "eais.rkn.gov.ru" in low or "blocklist.rkn.gov.ru" in low:
            why = "в ответе ссылка на реестр запрещённых сайтов"
        elif rkn and title and STUB_TITLE_RE.search(title):
            why = "заголовок и текст страницы — о блокировке"
        elif rkn and got <= STUB_TINY and STUB_PHRASE_RE.search(low):
            why = "маленькая страница с текстом о блокировке по решению РКН"
        if why:
            return why + (f": «{title}»" if title else "")
    return None


def http_verdict(res):
    """Код ответа сервера → статус. Вызывается только когда данные пришли без обрыва."""
    code = res.get("http")
    if code in (403, 451):
        why = "недоступно по юридическим причинам" if code == 451 else "возможна геоблокировка или защита от ботов"
        res.update(status=DENIED, detail=f"HTTP {code}: {why}")
    elif code in (404, 410):
        res.update(status=HTTP_ERR, detail=f"HTTP {code}: страница не найдена — проверьте адрес")
    elif code and code >= 500:
        res.update(status=HTTP_ERR, detail=f"HTTP {code}: ошибка на стороне сервера")
    return res


_extra_cache, _extra_lock = {}, threading.Lock()
H3_SEEN = set()   # сайты, которые хоть раз объявили HTTP/3 в заголовке Alt-Svc


def _cached(key, ttl, fn):
    with _extra_lock:
        hit = _extra_cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
    val = fn()
    with _extra_lock:
        _extra_cache[key] = (time.time(), val)
        if len(_extra_cache) > 2000:
            _extra_cache.clear()
    return val


def extras(t, res, opts):
    """Дополнительные проверки рабочего сайта: ECH и HTTP/3. Дают предупреждения, не тревогу."""
    warn = []
    info = _cached(("https", t["host"]), EXTRA_TTL, lambda: dns_https(t["host"]))
    if opts.get("ech") and info["ech"]:
        warn.append(dict(code=WARN_ECH, text="сайт публикует ECH (шифрованное имя): браузер с ECH может "
                                             "не открыть его, хотя у монитора проверка проходит"))
    if res.get("altsvc_h3"):
        H3_SEEN.add(t["host"])
    h3 = res.get("altsvc_h3") or "h3" in info["alpn"]
    res["h3"] = None
    if opts.get("quic") and h3 and res.get("ip"):
        def run():
            try:
                return quic.probe(res["ip"], t["host"], t["port"], timeout=3)
            except OSError:
                return None
        ok = _cached(("quic", t["host"], res["ip"], t["port"]), QUIC_TTL, run)
        if ok is not None:
            res["h3"] = "ok" if ok else "fail"
        if ok is False:
            warn.append(dict(code=WARN_QUIC, text="HTTP/3 (QUIC, UDP 443) не проходит: браузер откатится на обычное "
                                                  "соединение, первая загрузка может тормозить"))
    res["warn"] = warn
    return res


def check(t, timeout, opts=None):
    """Полная проверка ресурса пользователя: как check_one, но идём по перенаправлениям
    до конечной страницы (как браузер) и учитываем код ответа сервера."""
    opts = opts or {}
    t0 = time.monotonic()
    res = check_one(t, timeout)
    res["at"] = t
    if t.get("group") not in (None, "user") or t["scheme"] == "tcp" or res["status"] not in GOOD:
        return res
    chain = []
    cur, seen = t, {t["url"]}
    while 300 <= (res.get("http") or 0) < 400 and res.get("location") and len(chain) < MAX_REDIRECTS:
        base = f"{cur['scheme']}://{cur['host']}" + (f":{cur['port']}" if cur["port"] not in (80, 443) else "") + cur["path"]
        nxt = parse_url(urllib.parse.urljoin(base, res["location"]))
        if not nxt or nxt["scheme"] == "tcp" or nxt["url"] in seen:
            break
        seen.add(nxt["url"])
        chain.append(nxt["host"] + (f":{nxt['port']}" if nxt["port"] not in (80, 443) else "")
                     + (nxt["path"] if nxt["path"] != "/" else ""))
        cur = dict(nxt, group=t.get("group"))
        res = check_one(cur, timeout)
        res["at"] = cur
        if res["status"] not in GOOD:
            break
    if res["status"] in GOOD:
        http_verdict(res)
    if res["status"] in GOOD and 300 <= (res.get("http") or 0) < 400:
        res.update(status=HTTP_ERR, detail="перенаправления зациклились или их больше " + str(MAX_REDIRECTS))
    if res["status"] in GOOD and cur["scheme"] == "https":
        try:
            extras(cur, res, opts)
        except Exception as e:
            log("доп. проверки", cur["host"], e)
    if chain:
        res["ms"] = int((time.monotonic() - t0) * 1000) if res.get("ms") is not None else None
        via = "после перенаправления на " + " → ".join(chain)
        res["detail"] = (via + (": " + res["detail"] if res.get("detail") else "")) if res["status"] not in GOOD \
            else (via + (" · " + res["detail"] if res.get("detail") else ""))
    return res


def tls_try(ip, port, sni, timeout):
    """Одно TLS-рукопожатие с заданным именем → ok (сервер ответил, хоть бы и ошибкой TLS) /
    reset / timeout / eof / tcp (не удалось даже соединиться)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return "tcp"
    try:
        sock.settimeout(timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.wrap_socket(sock, server_hostname=sni).close()
        return "ok"
    except socket.timeout:
        return "timeout"
    except ConnectionResetError:
        return "reset"
    except ssl.SSLError as e:
        msg = str(e).upper()
        if "ALERT" in msg or "WRONG_VERSION" in msg or "CERTIFICATE" in msg:
            return "ok"           # ответил сам сервер — имя до него дошло
        return "eof" if "EOF" in msg else "reset"
    except OSError:
        return "reset"
    finally:
        try:
            sock.close()
        except Exception:
            pass


SLOW_TLS_WAIT = 20     # сколько ждать TLS-рукопожатие, чтобы отличить замедление от блокировки


def tls_slow_test(ip, port, host):
    """Рукопожатие с длинным ожиданием. Возвращает секунды, если прошло, иначе None."""
    t0 = time.monotonic()
    if tls_try(ip, port, host, SLOW_TLS_WAIT) == "ok":
        return round(time.monotonic() - t0, 1)
    return None


NEUTRAL_TAINT, _taint_lock = {}, threading.Lock()   # адрес постороннего сервера → когда ему отправили имя сайта


def taint(ip):
    with _taint_lock:
        NEUTRAL_TAINT[ip] = time.time()


def tainted(ip):
    """Этому серверу недавно отправляли заблокированное имя — его сбой может быть остаточной блокировкой."""
    with _taint_lock:
        return bool(ip) and time.time() - NEUTRAL_TAINT.get(ip, 0) < RESIDUAL_TTL


def neutral_fallback():
    """Запасные посторонние серверы для проверки имени — адреса контрольных сайтов: [(адрес, группа)]."""
    def run():
        out = []
        for _cid, g, _n, url in sorted(CONTROLS, key=lambda c: c[1] != "foreign"):
            try:
                out.append((socket.getaddrinfo(urllib.parse.urlsplit(url).hostname, 443,
                                               socket.AF_INET, socket.SOCK_STREAM)[0][4][0], g))
            except (OSError, UnicodeError):
                pass
        return out
    return _cached(("neutral",), 1800, run)


def _dummy_name():
    return f"check-{secrets.token_hex(4)}.example.com"


def sni_same_server(real, port, host, tried_real):
    """Контрольный опыт из исследования ТСПУ: тот же сервер, но безобидное имя.
    tried_real — уже известно, что с настоящим именем TLS не проходит (основная проверка).
    → ("block"/"ok", пояснение) или None, если так не выяснить (сервер не отвечает и на безобидное имя)."""
    base = tls_try(real, port, _dummy_name(), 5)
    if base != "ok":
        return None
    if tried_real:
        return ("block", "с безобидным именем этот же сервер отвечает, а с именем сайта соединение рвётся — "
                         "режут именно по имени")
    got = tls_try(real, port, host, 5)
    if got == "ok":
        return ("ok", "TLS с именем сайта к его настоящему адресу проходит")
    return ("block", "с безобидным именем этот же сервер отвечает, а с именем сайта соединение рвётся — режут именно по имени")


def sni_neutral(host, cands):
    """Имя сайта — на посторонний доступный сервер (нужно, когда до самого сайта не достучаться).
    Сначала безобидное имя (сервер жив?), потом имя сайта. Отправка заблокированного имени может включить
    остаточную блокировку этого сервера, поэтому: один сервер за раз, сбой «испорченного» сервера не повод
    перебирать дальше, а контрольный сайт с таким адресом временно не участвует в голосовании."""
    tried = 0
    for ip, group in cands:
        if tried >= 3:
            break
        tried += 1
        base = tls_try(ip, 443, _dummy_name(), 5)
        if base not in ("ok", "eof"):
            if tainted(ip):
                break                     # скорее остаточная блокировка от прошлой проверки — подождём
            continue                      # сервер просто недоступен — следующий
        taint(ip)
        got = tls_try(ip, 443, host, 5)
        if got == base or got == "ok":
            if group != "foreign":        # ТСПУ фильтрует имена на пути за рубеж; российский сервер не показатель
                return ("unknown", "сверить не с кем: зарубежные серверы сейчас недоступны, а на российском имя "
                                   "сайта может и не фильтроваться")
            return ("ok", "с именем этого сайта соединение с посторонним зарубежным сервером проходит — имя не в списке ТСПУ")
        how = {"reset": "сбрасывается", "timeout": "замирает", "eof": "обрывается",
               "tcp": "не устанавливается"}.get(got, got)
        return ("block", f"имя сайта в списке ТСПУ: с ним соединение {how} даже с посторонним сервером ({ip})")
    return ("unknown", "не с чем сравнить: посторонние серверы сейчас недоступны")


# Шаги проверки в порядке, как их проходит браузер. HTTP/3 — отдельный путь, белые списки — общий режим.
STEP_ORDER = [L_DNS, L_IP, L_SNI, L_DATA, L_HTTP]
MAIN_STEP = {DNS: L_DNS, DNS_SPOOF: L_DNS, IP: L_IP, REFUSED: L_IP, SNI: L_SNI, TLS_SLOW: L_SNI, CERT: L_SNI,
             TLS_ERR: L_SNI, S1620: L_DATA, STALL: L_DATA, STUB: L_HTTP, DENIED: L_HTTP, HTTP_ERR: L_HTTP}
SERVER_TEXT = {
    REFUSED: "сервер отклоняет соединение — порт закрыт или служба не запущена; это ответ самого сервера, а не блокировка",
    DENIED: "сайт сам отказывает в доступе (HTTP 403/451) — геоблокировка российских IP или защита от ботов, не ТСПУ",
    HTTP_ERR: "сайт отвечает ошибкой — проблема на стороне сайта",
}


def layers(at, res, opts, timeout):
    """Разбор по шагам: что сейчас мешает ресурсу. Основная проверка останавливается на первом сбое;
    здесь DNS, IP, имя сайта и HTTP/3 проверяются каждый отдельно.
    Шаги — в постоянном порядке, у каждого состояние:
    ok — не мешает, block — блокировка, server — сбой на стороне сайта, unknown — не выяснить, skip — не дошло."""
    st, host, port, scheme = res["status"], at["host"], at["port"], at["scheme"]
    timeout = min(timeout, 5)
    by_ip = scheme == "tcp" or bool(IP_RE.match(host))
    main = MAIN_STEP.get(st)
    past_tls = main in (L_DATA, L_HTTP)          # TLS с настоящим именем уже прошёл
    L = {}
    real = host if by_ip else None
    if not by_ip:
        try:
            sys_ip = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except (OSError, UnicodeError):
            sys_ip = None
        alt = alt_resolve(host)
        if st == DNS:
            L[L_DNS] = ("block", f"системный DNS не отдаёт адрес, а {ALT_DNS_NAME} отдаёт {alt[0]}") if alt else \
                ("unknown", "имени не знает ни один DNS — возможно, адрес указан с ошибкой")
        elif st == DNS_SPOOF:
            L[L_DNS] = ("block", res.get("detail") or LABELS[DNS_SPOOF])
        else:
            L[L_DNS] = ("ok", f"адрес получен: {sys_ip}" if sys_ip else "адрес получен")
        real = (alt[0] if alt else None) if st in (DNS, DNS_SPOOF) else (sys_ip or (alt[0] if alt else None))
        # Провайдер может перехватывать все запросы на порт 53 — тогда и «другой» DNS отвечает его голосом.
        # Сверяемся через DNS-over-HTTPS, если сайт по полученному адресу не работает.
        if (main in (L_IP, L_SNI) and st not in SERVER_SIDE) or st in (STUB, CERT):
            if sys_ip and not is_private(sys_ip):
                name, doh = _cached(("doh", host), 300, lambda: doh_resolve(host))
                if doh and sys_ip not in doh:
                    r2 = probe(at, doh[0], timeout)
                    if r2["status"] in GOOD:
                        same = alt and sys_ip in alt
                        L[L_DNS] = ("block", f"ваш DNS даёт {sys_ip} — не работает; DNS-over-HTTPS ({name}) даёт {doh[0]} — "
                                             "работает" + (". Даже ответ " + ALT_DNS_NAME + " такой же, как у вашего: похоже, "
                                                           "провайдер перехватывает DNS-запросы" if same else ""))
    quic_state = None
    if real:
        with ThreadPoolExecutor(max_workers=3) as ex:
            def ip_job():
                try:
                    socket.create_connection((real, port), timeout=timeout).close()
                    return "ok", f"TCP-соединение с {real} устанавливается"
                except ConnectionRefusedError:
                    return "server", SERVER_TEXT[REFUSED]
                except OSError:
                    return "block", f"{real}: TCP-соединение не устанавливается — адрес недоступен из этой сети"
            j_ip = ex.submit(ip_job)
            j_q = None
            if scheme == "https" and not by_ip and not is_private(real):
                info = _cached(("https", host), EXTRA_TTL, lambda: dns_https(host))
                if opts.get("quic", True) and (host in H3_SEEN or "h3" in info["alpn"]):
                    def q_job():
                        def run():
                            try:
                                return quic.probe(real, host, port, timeout=3)
                            except OSError:
                                return None
                        return _cached(("quic", host, real, port), QUIC_TTL, run)
                    j_q = ex.submit(q_job)
            L[L_IP] = j_ip.result()
            if scheme == "https" and not by_ip and not is_private(real) and not past_tls and st not in SERVER_SIDE and st != CERT:
                # 1) тот же сервер с безобидным именем; 2) если не выяснили — посторонний сервер
                same = None
                if L[L_IP][0] == "ok":
                    same = sni_same_server(real, port, host, tried_real=(main == L_SNI))
                if same:
                    L[L_SNI] = same
                else:
                    cands = [(ip, g) for ip, g in opts.get("neutral", []) if ip != real]
                    cands += [x for x in neutral_fallback() if x[0] != real and x not in cands]
                    cands.sort(key=lambda x: x[1] != "foreign")
                    L[L_SNI] = sni_neutral(host, cands)
            if j_q:
                ok = j_q.result()
                quic_state = ("unknown", "UDP недоступен или сервер не слушает HTTP/3") if ok is None else \
                    ("ok", "QUIC проходит") if ok else \
                    ("block", "первый пакет QUIC с именем сайта остаётся без ответа — HTTP/3 режется")
    else:
        L[L_IP] = ("unknown", "адрес сайта неизвестен — проверить нечем")

    # Замедление или блок: TLS оборвался по таймауту — даём рукопожатию до 20 секунд
    slow = None
    if main == L_SNI and st == SNI and real and not by_ip and "timed out" in (res.get("detail") or "").lower():
        slow = _cached(("slowtls", host, real, port), LAYER_TTL, lambda: tls_slow_test(real, port, host))

    # Сверка с основной проверкой: шаг, на котором она остановилась, — блокировка или сбой сервера
    if st in SERVER_SIDE:
        L[main] = ("server", SERVER_TEXT.get(st) or res.get("detail") or LABELS[st])
    elif slow is not None:
        sec = str(slow).replace(".", ",")
        L[L_SNI] = ("block", f"не блокируется полностью, а сильно замедляется: TLS-рукопожатие прошло только за {sec} с "
                             "(обычно меньше секунды) — так ТСПУ замедляет сайты по имени", "замедление по имени (SNI)")
    elif st == CERT:
        L[L_SNI] = ("block", "вместо сертификата сайта пришёл чужой — соединение перехвачено (заглушка провайдера?)",
                    "подмена сертификата")
    elif main == L_SNI:
        cur = L.get(L_SNI)
        if by_ip:
            L[L_SNI] = ("block", "соединение есть, а TLS рвётся; по голому IP имя сайта не передаётся — значит, режут по адресу")
        elif cur and cur[0] == "ok":
            L[L_SNI] = ("block", "имя сайта не в списке ТСПУ, но TLS именно с этим сервером рвётся — "
                                 "блок по адресу и порту или сбой на сервере")
        elif not cur or cur[0] == "unknown":
            L[L_SNI] = ("block", "соединение с сервером есть, а TLS с именем сайта не проходит — почти наверняка "
                                 "блок по имени (SNI); " + (cur[1] if cur else "сверить не удалось"))
    elif main and (main not in L or L[main][0] != "block") and not (main == L_DNS and L[L_DNS][0] == "unknown"):
        L[main] = ("block", LABELS[st])

    # Шаги, которые отдельно не проверялись
    if scheme == "https" and L_SNI not in L:
        if past_tls:
            L[L_SNI] = ("ok", "TLS с именем сайта проходит")
        elif real and is_private(real):
            L[L_SNI] = ("unknown", "внутренний адрес — посторонний сервер для сверки не используется")
        else:
            L[L_SNI] = ("skip", "не дошло: проверка остановилась раньше")
    for code in (L_DATA, L_HTTP):
        if code not in L:
            if main not in STEP_ORDER:
                L[code] = ("unknown", "проверка прервалась ошибкой")
            elif STEP_ORDER.index(code) < STEP_ORDER.index(main):
                L[code] = ("ok", "данные приходят")
            else:
                L[code] = ("skip", "не дошло: проверка остановилась раньше")
    out = []
    for code in STEP_ORDER:
        if code in L and not (code == L_SNI and scheme != "https") and not (code == L_DNS and by_ip):
            out.append(dict(code=code, state=L[code][0], text=L[code][1]))
            if len(L[code]) > 2:
                out[-1]["bname"] = L[code][2]
    if quic_state:
        out.append(dict(code=L_QUIC, state=quic_state[0], text=quic_state[1]))
    return out


_layer_pool = ThreadPoolExecutor(max_workers=4)
_layer_inflight = set()


def layers_async(key, fn):
    """Разбор по шагам занимает до ~30 секунд — делаем его в фоне, чтобы не задерживать цикл проверок.
    Возвращает готовый результат из кэша или None (запущен, будет к следующей проверке)."""
    with _extra_lock:
        hit = _extra_cache.get(key)
        if hit and time.time() - hit[0] < LAYER_TTL:
            return hit[1]
        if key in _layer_inflight:
            return None
        _layer_inflight.add(key)

    def run():
        val = None
        try:
            val = fn()
        except Exception as e:
            log("разбор по шагам", key[1], e)
        with _extra_lock:
            _layer_inflight.discard(key)
            if val is not None:
                _extra_cache[key] = (time.time(), val)
    _layer_pool.submit(run)
    return None


def check_full(t, timeout, opts):
    """Проверка + при сбое ресурса пользователя — разбор по шагам (в фоне, с кэшем на 2 минуты)."""
    res = check(t, timeout, opts)
    if t.get("group") == "user" and res["status"] not in GOOD and "layers" not in res:
        at = res.get("at") or t
        snap = dict(res)
        lay = layers_async(("layers", at["url"], res["status"]), lambda: layers(at, snap, opts, timeout))
        if lay is not None:
            res["layers"] = lay
            slow = [x for x in lay if x.get("bname", "").startswith("замедление")]
            if slow and res["status"] == SNI:
                res.update(status=TLS_SLOW, detail=slow[0]["text"])
    res.pop("at", None)
    return res


def check_one(t, timeout):
    """Проверка одного адреса: системный DNS → probe; при сбое сверяемся с альтернативным DNS."""
    t0 = time.monotonic()
    try:
        ip = socket.getaddrinfo(t["host"], t["port"], socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (socket.gaierror, UnicodeError) as e:
        alt = alt_resolve(t["host"])
        detail = f"системный DNS: {e}"
        if alt:
            r2 = probe(t, alt[0], timeout)
            detail += f"; {ALT_DNS_NAME} даёт {alt[0]}" + (" — по нему сайт открывается" if r2["status"] in GOOD else "")
        elif alt == []:
            detail += f"; {ALT_DNS_NAME} тоже не знает такого имени"
        return dict(status=DNS, detail=detail, ms=None)

    res = probe(t, ip, timeout, t0)
    res["ip"] = ip
    if res["status"] in GOOD or is_private(ip) or IP_RE.match(t["host"]):
        return res
    alt = alt_resolve(t["host"])
    if alt and ip not in alt:
        r2 = probe(t, alt[0], timeout)
        if r2["status"] in GOOD:
            return dict(status=DNS_SPOOF, ms=r2["ms"],
                        detail=f"системный DNS даёт {ip} — не работает; {ALT_DNS_NAME} даёт {alt[0]} — работает")
        res["detail"] = (res["detail"] + f" · {ALT_DNS_NAME} даёт другой адрес ({alt[0]}), он тоже не работает").strip(" ·")
    return res


# ---------------------------------------------------------------- диагностика
HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}$")


def traceroute(ip, port, mode):
    """mode: tcp (SYN на порт сайта) или icmp. Возвращает разобранные узлы и сырой вывод."""
    exe = shutil.which("traceroute")
    if not exe:
        return dict(ok=False, error="traceroute не установлен")
    if not re.fullmatch(r"[0-9.]+", ip):
        return dict(ok=False, error="неверный адрес")
    args = [exe, "-n", "-q", "1", "-w", "2", "-m", "20"]
    args += ["-T", "-p", str(int(port))] if mode == "tcp" else ["-I"]
    args.append(ip)
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return dict(ok=False, error="трассировка не уложилась в 2 минуты")
    except OSError as e:
        return dict(ok=False, error=str(e))
    hops = []
    for line in out.stdout.splitlines()[1:]:
        m = re.match(r"\s*(\d+)\s+(\S+)(?:\s+([\d.]+)\s*ms)?", line)
        if m:
            hops.append(dict(n=int(m.group(1)), ip=None if m.group(2) == "*" else m.group(2),
                             ms=float(m.group(3)) if m.group(3) else None))
    if not hops:
        return dict(ok=False, error=(out.stderr or out.stdout or "нет вывода").strip()[:300])
    last = next((h for h in reversed(hops) if h["ip"]), None)
    return dict(ok=True, reached=any(h["ip"] == ip for h in hops), last=last, hops=hops,
                raw=(out.stdout + out.stderr)[-4000:])


def _gp_request(method, url, body=None, timeout=15):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "tspu-monitor"})
    if GLOBALPING_TOKEN:
        req.add_header("Authorization", "Bearer " + GLOBALPING_TOKEN)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def globalping(host, port, scheme):
    """HTTP-проверка с узлов Globalping: 4 в России, 3 за рубежом."""
    body = {
        "type": "http", "target": host,
        "locations": [{"country": "RU", "limit": 4}, {"country": "DE", "limit": 1},
                      {"country": "NL", "limit": 1}, {"country": "FI", "limit": 1}],
        "measurementOptions": {"protocol": "HTTPS" if scheme == "https" else "HTTP", "port": int(port),
                               "request": {"method": "HEAD", "path": "/"}},
    }
    try:
        m = _gp_request("POST", "https://api.globalping.io/v1/measurements", body)
        mid = m["id"]
        for _ in range(45):
            time.sleep(1)
            r = _gp_request("GET", f"https://api.globalping.io/v1/measurements/{urllib.parse.quote(mid)}")
            if r.get("status") != "in-progress":
                break
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error", {}).get("message", "")
        except Exception:
            msg = ""
        return dict(ok=False, error=f"Globalping ответил {e.code}{': ' + msg if msg else ''}")
    except Exception as e:
        return dict(ok=False, error=f"Globalping недоступен: {type(e).__name__}: {str(e)[:120]}")
    probes = []
    for it in r.get("results", []):
        p, res = it.get("probe", {}), it.get("result", {})
        code = res.get("statusCode")
        ok = res.get("status") == "finished" and code is not None
        raw = (res.get("rawOutput") or "").strip()
        err = "" if ok else (raw.splitlines()[-1] if raw else (res.get("status") or "ошибка"))[:160]
        probes.append(dict(country=p.get("country", ""), city=p.get("city", ""), network=p.get("network", ""),
                           place=geo.where(p.get("city"), p.get("country")), net=geo.org_short(p.get("network")),
                           asn=p.get("asn"), ok=ok, code=code,
                           ms=(res.get("timings") or {}).get("total"), error=err))
    ru = [p for p in probes if p["country"] == "RU"]
    fo = [p for p in probes if p["country"] != "RU"]
    return dict(ok=True, id=mid, probes=probes,
                ru_ok=sum(p["ok"] for p in ru), ru_total=len(ru),
                fo_ok=sum(p["ok"] for p in fo), fo_total=len(fo))


def _n(k, one, few, many):
    k10, k100 = k % 10, k % 100
    return one if k10 == 1 and k100 != 11 else few if 2 <= k10 <= 4 and not 12 <= k100 <= 14 else many


def diag_summary(gp, tr_tcp, tr_icmp, mode=None, status=None):
    """Короткий вывод диагностики: сначала где проблема и что делать, потом подробности."""
    parts = []
    office = False      # из других сетей открывается — значит, дело в канале офиса
    if gp and gp.get("ok") and (gp["ru_total"] or gp["fo_total"]):
        ru_ok, ru_n, fo_ok, fo_n = gp["ru_ok"], gp["ru_total"], gp["fo_ok"], gp["fo_total"]
        counts = ", ".join(x for x in (f"Россия {ru_ok} из {ru_n}" if ru_n else "",
                                       f"за рубежом {fo_ok} из {fo_n}" if fo_n else "") if x)
        if ru_ok + fo_ok == 0:
            head, rest = "не открывается ни из одной точки", "похоже, проблема на стороне самого сервера, а не у вас"
        elif ru_n and ru_ok == 0:
            head = "ни с одного российского узла не открывается, из-за рубежа открывается"
            rest = "блокировка по всей России или сервер не пускает российские IP; смена провайдера не поможет"
        elif ru_n and ru_ok * 2 > ru_n:
            office = True
            head = "из других сетей открывается"
            rest = ("сбой только на пути из офиса, у вашего провайдера (его фильтр или маршрут). "
                    "Поможет резервный канал или другой провайдер, можно написать провайдеру в поддержку")
            bad = ru_n - ru_ok
            if bad:
                rest += (f". {bad} российский узел тоже не открыл — у части провайдеров так же" if bad == 1 else
                         f". {bad} {_n(bad, 'российский узел', 'российских узла', 'российских узлов')} тоже не открыли — "
                         "у части провайдеров так же")
        elif ru_n:
            head = "у многих российских провайдеров тоже не открывается"
            rest = "ограничение широкое, не только у вашего провайдера; смена провайдера может не помочь"
        else:
            head, rest = "из-за рубежа открывается", "российских узлов для сравнения не нашлось"
        parts.append(f"{head} ({counts}) — {rest}")
    elif gp and not gp.get("ok"):
        if mode in ("whitelist", "nonet") and "недоступен" in gp.get("error", ""):
            parts.append("проверка из других сетей невозможна: в режиме " +
                         ("белых списков" if mode == "whitelist" else "без интернета") +
                         " внешний сервис недоступен, вывод — по контрольным сайтам")
        else:
            parts.append(gp.get("error", "проверка из других сетей не удалась"))
    if tr_tcp and tr_tcp.get("ok"):
        if tr_tcp["reached"]:
            if status in (SNI, TLS_SLOW, S1620, STALL, STUB, CERT):
                parts.append("TCP-трассировка дошла до сервера: маршрут в порядке, соединение режет фильтр по пути")
            elif status in (IP, REFUSED):
                parts.append("TCP-трассировка дошла до сервера: сейчас маршрут есть, сбой мог быть временным")
            else:
                parts.append("TCP-трассировка дошла до сервера")
        elif tr_tcp.get("last"):
            parts.append(f"TCP-трассировка обрывается после узла {tr_tcp['last']['n']} ({tr_tcp['last']['ip']})"
                         + (" — скорее всего, это сеть вашего провайдера" if office else ""))
        else:
            parts.append("TCP-трассировка: ни один узел не ответил")
        if tr_icmp and tr_icmp.get("ok") and tr_icmp["reached"] and not tr_tcp["reached"]:
            parts.append("ICMP при этом доходит — режется именно TCP")
    return "; ".join(parts) or "нет данных"


def diag_brief(gp, tr_tcp, tr_icmp):
    """Итог диагностики только фактами, без толкования: сколько узлов открыли ресурс и чем кончилась трассировка."""
    parts = []
    if gp and gp.get("ok") and (gp.get("ru_total") or gp.get("fo_total")):
        parts.append("из других сетей работало: " + ", ".join(x for x in (
            f"Россия {gp['ru_ok']} из {gp['ru_total']}" if gp.get("ru_total") else "",
            f"за рубежом {gp['fo_ok']} из {gp['fo_total']}" if gp.get("fo_total") else "") if x))
    elif gp and not gp.get("ok"):
        parts.append("из других сетей не проверено: " + (gp.get("error") or "ошибка"))
    tr, name = (tr_tcp, "TCP") if tr_tcp and tr_tcp.get("ok") else (tr_icmp, "ICMP") if tr_icmp and tr_icmp.get("ok") else (None, "")
    if tr:
        last = tr.get("last")
        parts.append(f"трассировка {name}: " + ("дошла до сервера" if tr.get("reached") else
                                                 f"оборвалась после узла {last['n']} ({last['ip']})" if last else
                                                 "узлы не ответили"))
    return "; ".join(parts) or "нет данных"


AGENT_STATUSES = set(LABELS) - {PENDING}
AGENT_LAYER_CODES = {L_DNS, L_IP, L_SNI, L_DATA, L_HTTP, L_QUIC}
AGENT_LAYER_STATES = {"ok", "block", "server", "unknown", "skip"}


def clean_agent_result(r):
    """Результат от агента: берём только известные поля и значения, длину текста ограничиваем.
    Ключ агента может утечь, поэтому присланному не доверяем."""
    if not isinstance(r, dict):
        return None
    tid, status = r.get("id"), r.get("status")
    if not isinstance(tid, str) or len(tid) > 40 or status not in AGENT_STATUSES:
        return None
    ms = r.get("ms")
    ms = int(ms) if isinstance(ms, (int, float)) and not isinstance(ms, bool) and 0 <= ms <= 600_000 else None
    out = dict(status=status, detail=str(r.get("detail") or "")[:300], ms=ms)
    lay = r.get("layers")
    if isinstance(lay, list):
        clean = []
        for x in lay[:10]:
            if isinstance(x, dict) and x.get("code") in AGENT_LAYER_CODES and x.get("state") in AGENT_LAYER_STATES:
                y = dict(code=x["code"], state=x["state"], text=str(x.get("text") or "")[:300])
                if isinstance(x.get("bname"), str):
                    y["bname"] = x["bname"][:60]
                clean.append(y)
        out["layers"] = clean
    return tid, out


def title_match(a, b):
    """Как у OONI: заголовки совпадают, если есть общее слово длиннее 4 букв (или они равны).
    Так «Новости — 30 ноября» и «Новости — 1 декабря» считаются одной страницей."""
    if (a or "") == (b or ""):
        return True
    wa = {w for w in re.findall(r"\w+", (a or "").lower()) if len(w) > 4}
    wb = {w for w in re.findall(r"\w+", (b or "").lower()) if len(w) > 4}
    return bool(wa & wb)


# ---------------------------------------------------------------- состояние
class Monitor:
    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.cfg_path = os.path.join(DATA_DIR, "config.json")
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.db_lock = threading.Lock()
        self.db = sqlite3.connect(os.path.join(DATA_DIR, "history.db"), check_same_thread=False)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS checks(tid TEXT, t INTEGER, status TEXT, ms INTEGER);
            CREATE INDEX IF NOT EXISTS checks_tid_t ON checks(tid, t);
            CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, tid TEXT, start INTEGER,
                                                 end INTEGER, status TEXT, detail TEXT);
            CREATE INDEX IF NOT EXISTS inc_tid ON incidents(tid, start);
            CREATE TABLE IF NOT EXISTS events(t INTEGER, kind TEXT, host TEXT, text TEXT);
            CREATE TABLE IF NOT EXISTS diags(id INTEGER PRIMARY KEY, tid TEXT, t INTEGER, reason TEXT, data TEXT);
            CREATE TABLE IF NOT EXISTS sessions(h TEXT PRIMARY KEY, user TEXT, exp INTEGER);
            CREATE INDEX IF NOT EXISTS diags_tid ON diags(tid, t);
        """)
        # src — откуда замер: NULL — сам сервер, иначе id агента
        for tbl in ("checks", "incidents"):
            if "src" not in [r[1] for r in self.db.execute(f"PRAGMA table_info({tbl})")]:
                self.db.execute(f"ALTER TABLE {tbl} ADD COLUMN src TEXT")
        # detail — текст ошибки, только у неудачных замеров (для подробной истории)
        if "detail" not in [r[1] for r in self.db.execute("PRAGMA table_info(checks)")]:
            self.db.execute("ALTER TABLE checks ADD COLUMN detail TEXT")
        self.db.commit()
        self.settings = dict(interval=30, confirm=2, timeout=7, sound=True, popup=True, controls=True,
                             diag_trace=True, diag_global=True,
                             quic=True, ech=True, slow_kbps=300, changed=True, site_name="Сервер", site_place="")
        self.site_geo = None                  # где стоит сам монитор — по его внешнему IP
        self.bad_tok = {}                     # адрес → [попыток с неверным ключом, начало окна, когда сообщили]
        self.bad_lock = threading.Lock()
        self.geo_busy = set()
        self.diag_running = set()
        self.diag_last = {}
        self.diag_sum = {}
        self.gp_times = []
        self.running = True
        self.user = []
        self.ctl = [self._target(cid, g, n, parse_url(u)) for cid, g, n, u in CONTROLS]
        self.checked_at = None
        self.next_at = None
        self.mode = None   # whitelist / nonet / None
        self.cycle_start = 0
        self._need_save = False
        self.auth = None
        self.agents = []
        self._load()
        if self._need_save:
            self.save()
            log(f"Создана учётная запись по умолчанию: {DEFAULT_USER} / {DEFAULT_PASS} — смените пароль в настройках")
        self._db("DELETE FROM sessions WHERE exp<?", (int(time.time()),))
        self.login_fails = {}

    # --- цели
    def _target(self, tid, group, name, p):
        return dict(p, id=tid, group=group, name=name, status=PENDING, detail="", ms=None,
                    since=now_ms(), fails=0, alerted=False, down_since=None, incident=None,
                    warn=[], wseen={}, h3=None, kbps=None, base=None, cand=0, ip=None, layers=[],
                    boost=None, boost_next=0, internal=bool(IP_RE.match(p["host"]) and is_private(p["host"])))

    def active(self):
        return self.user + (self.ctl if self.settings["controls"] else [])

    def find(self, tid):
        for t in self.user + self.ctl:
            if t["id"] == tid:
                return t
        return None

    # --- агенты (точки проверки в других сетях)
    @staticmethod
    def _agent(aid, name, h, alert, created, private=False, place="", geo_=None):
        return dict(id=aid, name=name, hash=h, alert=alert, created=created or now_ms(),
                    last_seen=None, online=False, version=None, ip=None, mode=None, res={}, last_sync=0,
                    private=bool(private), place=place or "", geo=geo_ if isinstance(geo_, dict) else None,
                    pub_ip=None, geo_t=0, bl_got=0)

    @staticmethod
    def _checks(a, t):
        """Проверяет ли агент этот ресурс: адреса локальной сети — только агентам, которым это разрешено
        (филиал через VPN). Агенту на чужом сервере (VPS) их список не отдаём."""
        return a["private"] or not t.get("internal")

    def place_of(self, a):
        return a["place"] or geo.label(a["geo"])

    def site_place(self):
        return self.settings["site_place"] or geo.label(self.site_geo)

    @staticmethod
    def _ares():
        """Состояние одного ресурса глазами одного агента."""
        return dict(status=PENDING, detail="", ms=None, since=now_ms(), fails=0, alerted=False,
                    down_since=None, incident=None, layers=[], t=None)

    def find_agent(self, aid):
        return next((a for a in self.agents if a["id"] == aid), None)

    def agent_by_token(self, tok):
        if not tok or len(tok) > 200:
            return None
        h = hashlib.sha256(tok.encode()).hexdigest()
        found = None
        for a in self.agents:                      # сравниваем со всеми, чтобы время ответа не выдавало ключ
            if hmac.compare_digest(a["hash"], h):
                found = a
        return found

    @staticmethod
    def _clean_name(name):
        name = re.sub(r"\s+", " ", str(name or "")).strip()[:AGENT_NAME_MAX]
        return name

    def add_agent(self, name):
        name = self._clean_name(name)
        if not name:
            return None, None
        tok = "ta_" + secrets.token_urlsafe(32)
        with self.lock:
            a = self._agent("a" + uuid.uuid4().hex[:8], name, hashlib.sha256(tok.encode()).hexdigest(), False, None)
            self.agents.append(a)
            self.save()
        self.event("info", "", f"добавлен агент «{name}»")
        return a, tok

    def new_agent_token(self, aid):
        tok = "ta_" + secrets.token_urlsafe(32)
        with self.lock:
            a = self.find_agent(aid)
            if not a:
                return None
            a["hash"] = hashlib.sha256(tok.encode()).hexdigest()
            self.save()
        self.event("info", "", f"агенту «{a['name']}» выдан новый ключ, старый больше не действует")
        return tok

    def update_agent(self, aid, name=None, alert=None, private=None, place=None):
        with self.lock:
            a = self.find_agent(aid)
            if not a:
                return False
            if name is not None and self._clean_name(name):
                a["name"] = self._clean_name(name)
            if alert is not None:
                a["alert"] = bool(alert)
            if place is not None:
                a["place"] = self._clean_place(place)
            if private is not None and bool(private) != a["private"]:
                a["private"] = bool(private)
                if not a["private"]:            # внутренние ресурсы у этой точки больше не проверяются
                    for t in self.user:
                        if t.get("internal"):
                            a["res"].pop(t["id"], None)
                            self._db("UPDATE incidents SET end=? WHERE src=? AND tid=? AND end IS NULL",
                                     (now_ms(), a["id"], t["id"]))
            self.save()
        return True

    @staticmethod
    def _clean_place(s):
        s = re.sub(r"[\x00-\x1f\x7f]", "", str(s or "")).strip()
        return re.sub(r"\s+", " ", s)[:60]

    # --- где стоит точка: провайдер и город по IP (RIPEstat)
    def locate_agent(self, a, ip, force=False):
        """Определить, где стоит агент, по его внешнему адресу. Без force — только если разрешены
        внешние сервисы диагностики, адрес новый и последняя попытка была больше часа назад."""
        if not geo.public_ip(ip):
            return None
        with self.lock:
            if not force and (not self.settings["diag_global"] or (a["geo"] or {}).get("ip") == ip
                              or time.time() - a["geo_t"] < 3600 or a["id"] in self.geo_busy):
                return None
            a["geo_t"] = time.time()
            self.geo_busy.add(a["id"])
        try:
            g = geo.lookup(ip)
        finally:
            with self.lock:
                self.geo_busy.discard(a["id"])
        if g:
            with self.lock:
                a["geo"] = dict(g, t=now_ms())
                self.save()
        return g

    def locate_site(self, force=False):
        if not force and (not self.settings["diag_global"] or
                          (self.site_geo and now_ms() - self.site_geo.get("t", 0) < 86400_000)):
            return None
        g = geo.lookup()
        if g:
            with self.lock:
                self.site_geo = dict(g, t=now_ms())
                self.save()
        return g

    def geo_loop(self):
        """Раз в сутки — где стоит сам монитор (провайдер и город меняются редко)."""
        time.sleep(20)
        while True:
            try:
                self.locate_site()
            except Exception as e:
                log("определение места:", e)
            time.sleep(6 * 3600)

    # --- попытки обмена с неверным ключом агента
    def bad_token(self, who):
        """→ True, если с этого адреса уже слишком много попыток (отвечаем сразу, без задержки)."""
        now = time.time()
        with self.bad_lock:
            if len(self.bad_tok) > 5000:
                self.bad_tok = {k: v for k, v in self.bad_tok.items() if now - v[1] < 600}
            c = self.bad_tok.get(who)
            if not c or now - c[1] > 600:
                c = self.bad_tok[who] = [0, now, c[2] if c else 0]
            c[0] += 1
            report = c[0] == BAD_TOKEN_LIMIT and now - c[2] > 3600
            if report:
                c[2] = now
        if report:
            self.event("warn", "", f"{BAD_TOKEN_LIMIT} попыток обмена с неверным ключом агента с адреса {who} за 10 минут. "
                                   "Если это не ваш агент со старым ключом — закройте адрес для агентов от чужих адресов")
        return c[0] > BAD_TOKEN_LIMIT

    def remove_agent(self, aid):
        with self.lock:
            a = self.find_agent(aid)
            if not a:
                return False
            self.agents.remove(a)
            self.save()
        self._db("UPDATE incidents SET end=? WHERE src=? AND end IS NULL", (now_ms(), aid))
        self.event("info", "", f"удалён агент «{a['name']}»")
        return True

    def agent_config(self, a):
        """Что агент должен проверять. Никаких других команд сервер агенту не даёт."""
        s = self.settings
        return dict(ok=True, agent=dict(id=a["id"], name=a["name"]), interval=s["interval"], timeout=s["timeout"],
                    opts=dict(quic=s["quic"], ech=s["ech"]), paused=not self.running,
                    targets=[dict(id=t["id"], url=t["url"], group=t["group"],
                                  **({"every": t["boost"]["every"]} if t.get("boost") else {}))
                             for t in self.active() if self._checks(a, t)] if self.running else [])

    def agent_sync(self, a, data, ip, pub_ip=None):
        """Агент прислал результаты прошлого цикла — применяем и отдаём список на следующий."""
        t_now = now_ms()
        if pub_ip and pub_ip != a["pub_ip"]:
            threading.Thread(target=self.locate_agent, args=(a, pub_ip), daemon=True).start()
        with self.lock:
            a["last_sync"] = time.time()
            a["last_seen"] = t_now
            a["ip"] = ip
            a["pub_ip"] = pub_ip
            v = data.get("version")
            a["version"] = re.sub(r"[^0-9A-Za-z.+-]", "", str(v))[:20] if v else None
            if not a["online"]:
                a["online"] = True
                self.event("info", "", f"агент «{a['name']}» на связи", t_now)
            results = []
            raw = data.get("results")
            for r in (raw if isinstance(raw, list) else [])[:AGENT_MAX_RESULTS]:
                c = clean_agent_result(r)
                if c:
                    results.append(c)
            self._apply_agent(a, results, t_now)
            bl = data.get("backlog")
            n = self._backlog(a, bl if isinstance(bl, list) else [], t_now)
            a["bl_got"] += n
            if a["bl_got"] and (not n or not data.get("backlog_left")):       # дослано всё
                self.event("info", "", f"агент «{a['name']}» дослал {a['bl_got']} {_n(a['bl_got'], 'проверку', 'проверки', 'проверок')} "
                                       "за время без связи — они в истории", t_now)
                a["bl_got"] = 0
            return self.agent_config(a)

    def _backlog(self, a, items, t_now):
        """Проверки, которые агент сделал, пока монитор был недоступен: только в историю (шкала и список
        проверок), текущее состояние и сбои по ним не меняются."""
        rows = []
        for x in items[:AGENT_MAX_BACKLOG]:
            if not isinstance(x, dict):
                continue
            tid, st, t = x.get("id"), x.get("status"), x.get("t")
            if not isinstance(tid, str) or st not in AGENT_STATUSES or not isinstance(t, int) or isinstance(t, bool) \
                    or not t_now - BACKLOG_MAX_AGE <= t <= t_now + 60_000:
                continue
            tg = self.find(tid)
            if not tg or not self._checks(a, tg):
                continue
            ms = x.get("ms")
            ms = int(ms) if isinstance(ms, (int, float)) and not isinstance(ms, bool) and 0 <= ms <= 600_000 else None
            t = min(t, t_now)
            rows.append((tid, t, st, ms, a["id"], None if st in GOOD else str(x.get("detail") or "")[:300], tid, t, a["id"]))
        if not rows:
            return 0
        cur = self._db("INSERT INTO checks(tid,t,status,ms,src,detail) SELECT ?,?,?,?,?,? "
                       "WHERE NOT EXISTS (SELECT 1 FROM checks WHERE tid=? AND t=? AND src=?)", rows, many=True)
        return max(0, cur.rowcount)        # повтор той же пачки (ответ потерялся) не считаем

    def _apply_agent(self, a, results, t_now):
        rows = []
        confirm = self.settings["confirm"]
        name = a["name"]
        for tid, r in results:
            t = self.find(tid)
            if not t or not self._checks(a, t):
                continue
            st = a["res"].get(tid) or self._ares()
            a["res"][tid] = st
            good = r["status"] in GOOD
            if st["status"] == PENDING or good != (st["status"] in GOOD):
                st["since"] = t_now
            prev_status = st["status"]
            if good:
                lay = []
            elif r.get("layers") is not None:
                lay = r["layers"]
            else:
                lay = st["layers"] if r["status"] == prev_status else []
            st.update(status=r["status"], detail=r["detail"], ms=r["ms"], layers=lay, t=t_now)
            rows.append((tid, t_now, r["status"], r["ms"], a["id"], None if good else r["detail"][:300]))
            if t["group"] != "user":
                continue
            if not good and st["incident"] and r["status"] != prev_status:
                self._db("UPDATE incidents SET status=?, detail=? WHERE id=?", (r["status"], r["detail"], st["incident"]))
            if good:
                if st["alerted"]:
                    mins = round((t_now - (st["down_since"] or t_now)) / 60000)
                    d = f"{mins} мин" if mins >= 1 else "меньше минуты"
                    self.event("good", t["host"], f"снова доступен у «{name}» (был недоступен {d})", t_now)
                if st["incident"]:
                    self._db("UPDATE incidents SET end=? WHERE id=?", (t_now, st["incident"]))
                st.update(fails=0, alerted=False, down_since=None, incident=None)
            else:
                st["fails"] += 1
                if st["fails"] == 1:
                    st["down_since"] = t_now
                if st["fails"] >= confirm and not st["alerted"]:
                    st["alerted"] = True
                    st["since"] = st["down_since"]
                    bl = [x.get("bname") or LAYER_NAMES[x["code"]] for x in st["layers"] if x["state"] == "block"]
                    self.event("bad" if a["alert"] else "warn", t["host"],
                               f"недоступен у «{name}» — {LABELS[st['status']]}" + (" · блокировки: " + ", ".join(bl) if bl else ""),
                               t_now)
                    cur = self._db("INSERT INTO incidents(tid,start,end,status,detail,src) VALUES(?,?,NULL,?,?,?)",
                                   (tid, st["down_since"], st["status"], st["detail"], a["id"]))
                    st["incident"] = cur.lastrowid
                    log("СБОЙ У АГЕНТА", name, t["host"], LABELS[st["status"]])
        self._update_agent_mode(a, t_now)
        if rows:
            self._db("INSERT INTO checks(tid,t,status,ms,src,detail) VALUES(?,?,?,?,?,?)", rows, many=True)

    def _update_agent_mode(self, a, t_now):
        g = {}
        for t in self.ctl:
            st = a["res"].get(t["id"])
            if st and st["status"] != PENDING:
                g.setdefault(t["group"], []).append(st["status"] in GOOD)
        ru, fo = g.get("ru", []), g.get("foreign", [])
        mode = None
        if ru and fo and self.settings["controls"]:
            r, f = sum(ru) / len(ru), sum(fo) / len(fo)
            if r <= MOSTLY_DOWN and f <= MOSTLY_DOWN:
                mode = "nonet"
            elif r >= MOSTLY_UP and f <= MOSTLY_DOWN:
                mode = "whitelist"
        if mode != a["mode"]:
            if mode == "whitelist":
                self.event("warn", "", f"у точки «{a['name']}» похоже на режим белых списков", t_now)
            elif mode == "nonet":
                self.event("net", "", f"у точки «{a['name']}» нет связи даже с российскими сайтами", t_now)
            elif a["mode"] is not None:
                self.event("info", "", f"у точки «{a['name']}» связь с контрольными сайтами восстановлена", t_now)
            a["mode"] = mode

    def agent_offline_ms(self):
        return max(90, 3 * self.settings["interval"] + 30) * 1000

    def _check_agents(self, t_now):
        """Агент, который давно не присылал результатов, — «не на связи». Его прежние результаты
        больше не показываем, незакрытые сбои закрываем временем последней связи."""
        with self.lock:
            for a in self.agents:
                if a["online"] and (a["last_seen"] is None or t_now - a["last_seen"] > self.agent_offline_ms()):
                    a["online"] = False
                    self.event("net", "", f"агент «{a['name']}» не на связи с {dt.datetime.fromtimestamp(a['last_seen'] / 1000):%H:%M:%S}"
                               if a["last_seen"] else f"агент «{a['name']}» не на связи", t_now)
                    self._db("UPDATE incidents SET end=? WHERE src=? AND end IS NULL", (a["last_seen"] or t_now, a["id"]))
                    a["res"] = {}
                    a["mode"] = None

    def _cross(self, t):
        """Сравнение точек: где ресурс открывается, а где нет. Точки без интернета не считаем."""
        pts = []
        if t["status"] != PENDING and self.mode != "nonet":
            pts.append((self.settings["site_name"], t["status"] in GOOD))
        for a in self.agents:
            st = a["res"].get(t["id"])
            if a["online"] and st and st["status"] != PENDING and a["mode"] != "nonet" and self._checks(a, t):
                pts.append((a["name"], st["status"] in GOOD))
        if len(pts) < 2:
            return None
        bad = [n for n, g in pts if not g]
        ok = [n for n, g in pts if g]
        q = lambda xs: ", ".join(f"«{x}»" for x in xs)
        if not bad:
            return None
        if not ok:
            return dict(kind="all", text=f"Не открывается ни из одной точки ({len(pts)}) — похоже на сбой самого сайта "
                                         "или блокировку везде")
        one = len(bad) == 1
        return dict(kind="some", text=f"Не открывается: {q(bad)}. Работает: {q(ok)} — сам сайт жив, дело в пути "
                                      f"от {'этой точки' if one else 'этих точек'}: у {'её' if one else 'их'} провайдера, "
                                      f"или сайт не пускает {'её адрес' if one else 'их адреса'} (например, защита "
                                      "сервера заблокировала IP)")

    def _sources_out(self, t):
        out = []
        for a in self.agents:
            if not self._checks(a, t):
                continue
            st = a["res"].get(t["id"]) if a["online"] else None
            item = dict(aid=a["id"], name=a["name"], online=a["online"], alert=a["alert"], mode=a["mode"],
                        place=self.place_of(a))
            if st:
                lay = [dict(x, name=STEP_NAMES[x["code"]], bname=x.get("bname") or LAYER_NAMES[x["code"]]) for x in st["layers"]]
                if lay and a["mode"] == "whitelist" and st["status"] not in GOOD:
                    lay.append(dict(code=L_WL, name=STEP_NAMES[L_WL], bname=LAYER_NAMES[L_WL], state="block",
                                    text="у этой точки сейчас режим белых списков"))
                item.update(status=st["status"], label=LABELS[st["status"]], detail=st["detail"], ms=st["ms"],
                            since=st["since"], fails=st["fails"], alerted=st["alerted"], layers=lay)
            else:
                item.update(status=None)
            out.append(item)
        return out

    # --- сохранение
    def _load(self):
        try:
            with open(self.cfg_path, encoding="utf-8") as f:
                d = json.load(f)
        except Exception:
            d = {}
        self.settings.update({k: v for k, v in d.get("settings", {}).items() if k in self.settings})
        a = d.get("auth") or {}
        if all(isinstance(a.get(k), str) and a.get(k) for k in ("user", "salt", "hash")):
            self.auth = a
        else:
            self._set_auth(DEFAULT_USER, DEFAULT_PASS, default=True)
            self._need_save = True
        self.running = d.get("running", True)
        for it in d.get("targets", []):
            p = parse_url(it.get("url"))
            if p:
                self.user.append(self._target(it["id"], "user", it.get("name") or self._default_name(p), p))
                b = it.get("boost")
                if isinstance(b, dict) and b.get("every") in BOOST_EVERY and isinstance(b.get("until"), int) and b["until"] > now_ms():
                    self.user[-1]["boost"] = dict(every=b["every"], until=b["until"])
        for a in d.get("agents", []):
            if isinstance(a, dict) and all(isinstance(a.get(k), str) and a.get(k) for k in ("id", "name", "hash")):
                self.agents.append(self._agent(a["id"], a["name"], a["hash"], bool(a.get("alert")), a.get("created"),
                                               a.get("private"), self._clean_place(a.get("place")), a.get("geo")))
        if isinstance(d.get("site_geo"), dict):
            self.site_geo = d["site_geo"]
        # незакрытые инциденты: продолжаем их после перезапуска
        with self.db_lock:
            rows = self.db.execute("SELECT id, tid, start, status, detail, src FROM incidents WHERE end IS NULL").fetchall()
        for iid, tid, start, status, detail, src in rows:
            t = self.find(tid)
            a = self.find_agent(src) if src else None
            if t and not src:
                t.update(status=status, detail=detail or "", since=start, down_since=start,
                         alerted=True, incident=iid, fails=self.settings["confirm"])
            elif t and a:
                a["res"][tid] = dict(self._ares(), status=status, detail=detail or "", since=start, down_since=start,
                                     alerted=True, incident=iid, fails=self.settings["confirm"])
            else:
                self._db("UPDATE incidents SET end=? WHERE id=?", (now_ms(), iid))

    def save(self):
        d = dict(settings=self.settings, running=self.running, auth=self.auth,
                 targets=[dict(id=t["id"], name=t["name"], url=t["url"], **({"boost": t["boost"]} if t["boost"] else {}))
                          for t in self.user],
                 agents=[dict(id=a["id"], name=a["name"], hash=a["hash"], alert=a["alert"], created=a["created"],
                              private=a["private"], place=a["place"], geo=a["geo"]) for a in self.agents],
                 site_geo=self.site_geo)
        tmp = self.cfg_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.cfg_path)

    def _db(self, sql, args=(), many=False):
        with self.db_lock:
            cur = self.db.executemany(sql, args) if many else self.db.execute(sql, args)
            self.db.commit()
            return cur

    def event(self, kind, host, text, t=None):
        self._db("INSERT INTO events VALUES(?,?,?,?)", (t or now_ms(), kind, host, text))

    # --- учётная запись
    @staticmethod
    def _hash_pw(pw, salt):
        return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITER).hex()

    def _set_auth(self, user, pw, default=False):
        salt = secrets.token_hex(16)
        self.auth = dict(user=user, salt=salt, hash=self._hash_pw(pw, salt), default=default)

    def verify(self, user, pw):
        a = self.auth
        ok_user = hmac.compare_digest(str(user).encode("utf-8"), a["user"].encode("utf-8"))
        ok_pw = hmac.compare_digest(self._hash_pw(str(pw), a["salt"]), a["hash"])
        return ok_user and ok_pw

    def change_credentials(self, user, pw):
        with self.lock:
            self._set_auth(user, pw, default=False)
            self.save()
        self._db("DELETE FROM sessions")          # все прежние входы становятся недействительны
        self.event("info", "", f"изменены данные для входа (логин {user})")

    def new_session(self, user):
        tok = secrets.token_urlsafe(32)
        self._db("INSERT INTO sessions VALUES(?,?,?)",
                 (hashlib.sha256(tok.encode()).hexdigest(), user, int(time.time()) + SESSION_TTL))
        return tok

    def session_user(self, tok):
        if not tok or len(tok) > 200:
            return None
        h = hashlib.sha256(tok.encode()).hexdigest()
        with self.db_lock:
            row = self.db.execute("SELECT user, exp FROM sessions WHERE h=?", (h,)).fetchone()
        if not row:
            return None
        if row[1] < time.time() or row[0] != self.auth["user"]:
            self._db("DELETE FROM sessions WHERE h=?", (h,))
            return None
        return row[0]

    def drop_session(self, tok):
        if tok:
            self._db("DELETE FROM sessions WHERE h=?", (hashlib.sha256(tok.encode()).hexdigest(),))

    @staticmethod
    def _default_name(p):
        if p["scheme"] == "tcp":
            return f"{p['host']}:{p['port']}"
        return p["host"] + (p["path"] if p["path"] != "/" else "")

    # --- цикл проверок
    def loop(self):
        pool = ThreadPoolExecutor(max_workers=24)
        last_purge = 0
        while True:
            if not self.running:
                self.next_at = None
                self.wake.wait(1)
                self.wake.clear()
                continue
            self.cycle_start = time.time()
            with self.lock:
                snap = [dict(t) for t in self.active() if not t.get("boost")]   # частые — в boost_loop
                timeout = self.settings["timeout"]
                # посторонние серверы для проверки SNI — рабочие контрольные, сначала зарубежные
                neutral = [(t["ip"], g) for g in ("foreign", "ru") for t in self.ctl
                           if t["group"] == g and t["status"] in GOOD and t.get("ip")][:6]
                opts = dict(quic=self.settings["quic"], ech=self.settings["ech"], neutral=neutral)
            try:
                results = list(pool.map(lambda t: (t["id"], check_full(t, timeout, opts)), snap))
                self.apply(results)
            except Exception as e:
                log("ошибка цикла проверок:", e)
            try:
                self._check_agents(now_ms())
            except Exception as e:
                log("ошибка проверки агентов:", e)
            try:
                self._repeat_diags()
            except Exception as e:
                log("ошибка повтора диагностики:", e)
            if time.time() - last_purge > 3600:
                cut = now_ms() - KEEP_DAYS * 86400_000
                self._db("DELETE FROM checks WHERE t<?", (cut,))
                self._db("DELETE FROM events WHERE t<?", (cut,))
                self._db("DELETE FROM diags WHERE t<?", (cut,))
                last_purge = time.time()
            interval = self.settings["interval"]
            self.next_at = time.time() + interval
            self.wake.wait(interval)
            self.wake.clear()
            # кнопка «Проверить сейчас» будит цикл, но не чаще раза в MIN_CYCLE секунд (её может нажать любой зритель)
            time.sleep(max(0.0, self.cycle_start + min(MIN_CYCLE, interval) - time.time()))
            self.wake.clear()

    # --- частая проверка
    def _neutral_opts(self):
        neutral = [(t["ip"], g) for g in ("foreign", "ru") for t in self.ctl
                   if t["group"] == g and t["status"] in GOOD and t.get("ip")][:6]
        return dict(quic=self.settings["quic"], ech=self.settings["ech"], neutral=neutral)

    def set_boost(self, tid, every, minutes):
        """Включить частую проверку ресурса. → (ок, текст ошибки)."""
        if every not in BOOST_EVERY or minutes not in BOOST_MINUTES:
            return False, "Недопустимый интервал или длительность"
        with self.lock:
            t = self.find(tid)
            if not t or t["group"] != "user":
                return False, "Ресурс не найден"
            if every >= self.settings["interval"]:
                return False, f"Обычная проверка и так идёт каждые {self.settings['interval']} с — частая должна быть чаще"
            busy = [x for x in self.user if x.get("boost") and x["id"] != tid]
            if len(busy) >= BOOST_MAX:
                return False, f"Частая проверка уже включена у {BOOST_MAX} ресурсов — это предел, чтобы не перегружать сайты"
            until = now_ms() + minutes * 60_000
            t["boost"] = dict(every=every, until=until)
            t["boost_next"] = 0
            self.save()
        u = dt.datetime.fromtimestamp(until / 1000)
        self.event("info", t["host"], f"частая проверка: каждые {every} с до {u:%H:%M}"
                                      + (" завтра" if u.date() != dt.date.today() else ""))
        return True, ""

    def clear_boost(self, tid, reason="выключена"):
        with self.lock:
            t = self.find(tid)
            if not t or not t.get("boost"):
                return False
            t["boost"] = None
            self.save()
        self.event("info", t["host"], f"частая проверка {reason}")
        return True

    def boost_loop(self):
        """Ресурсы на частой проверке проверяются по своему расписанию, независимо от основного цикла.
        Если прошлая проверка ещё идёт (сайт завис), следующая не запускается — не копим зависшие соединения."""
        pool = ThreadPoolExecutor(max_workers=BOOST_MAX * 2)
        inflight, il = set(), threading.Lock()

        def job(t, timeout, opts):
            try:
                self.apply([(t["id"], check_full(t, timeout, opts))])
            except Exception as e:
                log("ошибка частой проверки:", t["host"], e)
            finally:
                with il:
                    inflight.discard(t["id"])
        while True:
            time.sleep(1)
            try:
                expired = []
                due = []
                with self.lock:
                    for t in self.user:
                        b = t.get("boost")
                        if b and b["until"] <= now_ms():
                            expired.append(t["id"])
                        elif b and self.running and time.time() >= t["boost_next"]:
                            with il:
                                if t["id"] in inflight:
                                    continue
                                inflight.add(t["id"])
                            t["boost_next"] = time.time() + b["every"]
                            due.append(dict(t))
                    timeout, opts = self.settings["timeout"], self._neutral_opts()
                for tid in expired:
                    self.clear_boost(tid, "закончилась")
                for t in due:
                    pool.submit(job, t, timeout, opts)
            except Exception as e:
                log("ошибка цикла частой проверки:", e)

    def apply(self, results):
        t_now = now_ms()
        rows = []
        with self.lock:
            confirm = self.settings["confirm"]
            for tid, r in results:
                t = self.find(tid)
                if not t:
                    continue
                good = r["status"] in GOOD
                was_good = t["status"] in GOOD
                if t["status"] == PENDING or good != was_good:
                    t["since"] = t_now
                prev_blocks = [x.get("bname") or x["code"] for x in t["layers"] if x["state"] == "block"]
                prev_status = t["status"]
                if good:
                    lay = []
                elif r.get("layers") is not None:
                    lay = r["layers"]
                else:                        # разбор ещё считается: прежний показываем, только если сбой того же типа
                    lay = t["layers"] if r["status"] == prev_status else []
                t.update(status=r["status"], detail=r["detail"], ms=r["ms"], ip=r.get("ip"),
                         h3=r.get("h3"), kbps=r.get("kbps") if good else None, layers=lay)
                if r.get("ip"):
                    t["internal"] = is_private(r["ip"])
                if not good and t["incident"] and r["status"] != prev_status:
                    self._db("UPDATE incidents SET status=?, detail=? WHERE id=?", (r["status"], r["detail"], t["incident"]))
                blocks = [x.get("bname") or x["code"] for x in t["layers"] if x["state"] == "block"]
                if t["group"] == "user" and t["alerted"] and not good and blocks and blocks != prev_blocks:
                    self.event("bad", t["host"], "блокировки сейчас: " + ", ".join(LAYER_NAMES.get(c, c) for c in blocks), t_now)
                rows.append((tid, t_now, r["status"], r["ms"], None if good else (r["detail"] or "")[:300]))
                if t["group"] == "user":
                    self._warnings(t, r, good, confirm, t_now)

                if good:
                    if t["alerted"] and t["group"] == "user":
                        mins = round((t_now - (t["down_since"] or t_now)) / 60000)
                        d = f"{mins} мин" if mins >= 1 else "меньше минуты"
                        self.event("good", t["host"], f"снова доступен (был недоступен {d})", t_now)
                        log("ВОССТАНОВЛЕН", t["host"])
                    if t["incident"]:
                        self._db("UPDATE incidents SET end=? WHERE id=?", (t_now, t["incident"]))
                    t.update(fails=0, alerted=False, down_since=None, incident=None)
                else:
                    t["fails"] += 1
                    if t["fails"] == 1:
                        t["down_since"] = t_now
                    if t["fails"] >= confirm and not t["alerted"]:
                        t["alerted"] = True
                        t["since"] = t["down_since"]
                        if t["group"] == "user":
                            bl = [x.get("bname") or LAYER_NAMES[x["code"]] for x in t["layers"] if x["state"] == "block"]
                            self.event("bad", t["host"], f"недоступен — {LABELS[t['status']]}"
                                       + (" · блокировки: " + ", ".join(bl) if bl else ""), t_now)
                            cur = self._db("INSERT INTO incidents(tid,start,end,status,detail) VALUES(?,?,NULL,?,?)",
                                           (t["id"], t["down_since"], t["status"], t["detail"]))
                            t["incident"] = cur.lastrowid
                            log("СБОЙ", t["host"], LABELS[t["status"]], t["detail"])
                            self.start_diag(t["id"], "тревога")
            self.checked_at = t_now
            self._update_mode(t_now)
        if rows:
            self._db("INSERT INTO checks(tid,t,status,ms,detail) VALUES(?,?,?,?,?)", rows, many=True)

    def _warnings(self, t, r, good, confirm, t_now):
        """Предупреждения по рабочему сайту: показываем после `confirm` проверок подряд, пишем в журнал."""
        found = {w["code"]: w["text"] for w in (r.get("warn") or [])} if good else {}
        s = self.settings
        kb = r.get("kbps")
        if good and s["slow_kbps"] and kb is not None and kb < s["slow_kbps"]:
            found[WARN_SLOW] = (f"загрузка идёт со скоростью ≈{kb} кбит/с (порог {s['slow_kbps']}) — "
                                "похоже на замедление")
        if good and s["changed"] and t["scheme"] != "tcp":
            ch = self._baseline(t, r)
            if ch:
                found[WARN_CHANGED] = ch
        seen = t["wseen"]
        for code in list(seen):
            if code not in found:
                del seen[code]
        for code in found:
            seen[code] = seen.get(code, 0) + 1
        need = {WARN_ECH: 1}     # ECH — свойство сайта, его не нужно подтверждать
        shown = [dict(code=c, text=x) for c, x in found.items() if seen[c] >= need.get(c, confirm)]
        before = {w["code"] for w in t["warn"]}
        after = {w["code"] for w in shown}
        if good or not t["warn"]:          # во время сбоя прежние предупреждения не трогаем
            for w in shown:
                if w["code"] not in before:
                    self.event("warn", t["host"], "предупреждение: " + w["text"], t_now)
            for w in t["warn"]:
                if w["code"] not in after:
                    self.event("info", t["host"], "предупреждение снято: " + WARN_NAMES[w["code"]], t_now)
            t["warn"] = shown

    @staticmethod
    def _baseline(t, r):
        """Сверка с обычным ответом сайта (как у OONI, только эталон — свои же прошлые проверки):
        заметно другой заголовок страницы и в разы меньший объём — значит, отдают не то."""
        title, size = r.get("title"), r.get("size") or 0
        b = t["base"]
        if not b or (b["n"] < 5 and not title_match(b["title"], title)):
            t["base"], t["cand"] = dict(title=title, size=size, n=1), 0
            return None
        if title_match(b["title"], title):
            b["n"] += 1
            b["size"] = round(b["size"] * 0.8 + size * 0.2)
            t["cand"] = 0
            return None
        t["cand"] += 1
        if t["cand"] >= 20:               # новый вид держится 20 проверок — сайт, видимо, обновили
            t["base"], t["cand"] = dict(title=title, size=size, n=5), 0
            return None
        if b["size"] and size < b["size"] * 0.7:
            was = f"«{b['title']}»" if b["title"] else "без заголовка"
            now = f"«{title}»" if title else "без заголовка"
            return (f"ответ не похож на обычный: заголовок {now} вместо {was}, "
                    f"{max(1, size // 1024)} КБ вместо ≈{max(1, b['size'] // 1024)} КБ")
        return None

    @staticmethod
    def _excluded(t):
        """Контрольный сайт временно не голосует: его сервер недавно использовали для проверки имени,
        и его сбой может быть остаточной блокировкой, а не состоянием сети."""
        return t["status"] not in GOOD and tainted(t.get("ip"))

    def _update_mode(self, t_now):
        if not self.settings["controls"]:
            self.mode = None
            return
        g = {}
        for t in self.ctl:
            if t["status"] != PENDING and not self._excluded(t):
                g.setdefault(t["group"], []).append(t["status"] in GOOD)
        ru, fo = g.get("ru", []), g.get("foreign", [])
        mode = None
        if ru and fo:
            r, f = sum(ru) / len(ru), sum(fo) / len(fo)
            if r <= MOSTLY_DOWN and f <= MOSTLY_DOWN:
                mode = "nonet"
            elif r >= MOSTLY_UP and f <= MOSTLY_DOWN:
                mode = "whitelist"
        if mode != self.mode:
            if mode == "whitelist":
                self.event("warn", "", "похоже на режим белых списков: российские сайты работают, зарубежные нет", t_now)
            elif mode == "nonet":
                self.event("net", "", "нет связи даже с российскими сайтами", t_now)
            elif self.mode is not None:
                self.event("info", "", "связь с контрольными сайтами восстановлена", t_now)
            self.mode = mode

    # --- диагностика
    def start_diag(self, tid, reason):
        with self.lock:
            t = self.find(tid)
            if not t or t["group"] != "user":
                return False, "ресурс не найден"
            if not (self.settings["diag_trace"] or self.settings["diag_global"]):
                return False, "диагностика выключена в настройках"
            if tid in self.diag_running:
                return False, "диагностика уже идёт"
            gap = DIAG_GAP_ALERT if reason == "тревога" else DIAG_GAP
            if time.time() - self.diag_last.get(tid, 0) < gap:
                return False, ("по этому ресурсу диагностика уже была в последние 10 минут" if reason == "тревога"
                               else "не чаще раза в 2 минуты")
            self.diag_running.add(tid)
            self.diag_last[tid] = time.time()
            snap = dict(t)
            opts = dict(trace=self.settings["diag_trace"], glob=self.settings["diag_global"])
        threading.Thread(target=self._run_diag, args=(snap, reason, opts), daemon=True).start()
        return True, ""

    def _run_diag(self, t, reason, opts):
        t_start = now_ms()
        out = dict(host=t["host"], port=t["port"], reason=reason, status=t["status"], started=t_start)
        try:
            ip = None
            try:
                ip = socket.getaddrinfo(t["host"], t["port"], socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
            except Exception:
                alt = alt_resolve(t["host"])
                ip = alt[0] if alt else None
            out["ip"] = ip
            alt = alt_resolve(t["host"])
            out["dns"] = dict(system=ip, alt=alt, alt_name=ALT_DNS_NAME)
            private = bool(ip and is_private(ip))
            out["private"] = private
            jobs = {}
            with ThreadPoolExecutor(max_workers=3) as ex:
                if opts["trace"] and ip:
                    jobs["trace_tcp"] = ex.submit(traceroute, ip, t["port"], "tcp")
                    jobs["trace_icmp"] = ex.submit(traceroute, ip, t["port"], "icmp")
                if opts["glob"] and t["scheme"] == "tcp":
                    out["global"] = dict(ok=False, error="для проверки TCP-адреса внешний сервис не используется")
                elif opts["glob"] and not private and HOST_RE.match(t["host"]):
                    if self._gp_allow():
                        jobs["global"] = ex.submit(globalping, t["host"], t["port"], t["scheme"])
                    else:
                        out["global"] = dict(ok=False, error=f"пропущено: лимит {GP_PER_HOUR} проверок из других сетей в час исчерпан")
                for k, f in jobs.items():
                    try:
                        out[k] = f.result()
                    except Exception as e:
                        out[k] = dict(ok=False, error=str(e)[:200])
            if opts["glob"] and private:
                out["global"] = dict(ok=False, error="внутренний адрес — во внешний сервис не отправляется")
        except Exception as e:
            out["error"] = str(e)[:200]
        out["finished"] = now_ms()
        out["mode"] = self.mode
        out["summary"] = diag_summary(out.get("global"), out.get("trace_tcp"), out.get("trace_icmp"), self.mode,
                                      out.get("status"))
        out["brief"] = diag_brief(out.get("global"), out.get("trace_tcp"), out.get("trace_icmp"))
        self._db("INSERT INTO diags(tid,t,reason,data) VALUES(?,?,?,?)",
                 (t["id"], t_start, reason, json.dumps(out, ensure_ascii=False)))
        with self.lock:
            same = self.diag_sum.get(t["id"]) == out["brief"]
            self.diag_sum[t["id"]] = out["brief"]
        if reason != REPEAT_REASON or not same:
            self.event("info", t["host"], "диагностика: " + out["brief"])
        log("ДИАГНОСТИКА", t["host"], out["brief"])
        with self.lock:
            self.diag_running.discard(t["id"])

    def _repeat_diags(self):
        """Пока ресурс недоступен, повторяем проверку из других сетей: на шкале истории видно,
        открывался ли он из других сетей в каждый момент сбоя, а не только в первую минуту."""
        if not self.settings["diag_global"] or self.mode == "nonet":
            return
        now = time.time()
        with self.lock:
            due = []
            for t in self.user:
                if (not t["alerted"] or t["id"] in self.diag_running or t["scheme"] == "tcp"
                        or t.get("internal") or not HOST_RE.match(t["host"])):
                    continue
                since = (t.get("since") or now_ms()) / 1000
                gap = DIAG_REPEAT if now - since < 3600 else DIAG_REPEAT_LONG
                last = self.diag_last.get(t["id"], 0)
                if now - last >= gap:
                    due.append((last, t["id"]))
        if due and self._gp_room(GP_RESERVE):
            self.start_diag(min(due)[1], REPEAT_REASON)      # по одному за цикл, давно не проверявшийся — первым

    def _gp_room(self, reserve=0):
        with self.lock:
            now = time.time()
            self.gp_times = [x for x in self.gp_times if now - x < 3600]
            return len(self.gp_times) < GP_PER_HOUR - reserve

    def _gp_allow(self):
        with self.lock:
            now = time.time()
            self.gp_times = [x for x in self.gp_times if now - x < 3600]
            if len(self.gp_times) >= GP_PER_HOUR:
                return False
            self.gp_times.append(now)
            return True

    @staticmethod
    def _diag_row(t, reason, data):
        try:
            d = json.loads(data)
        except Exception:
            d = {}
        d.update(t=t, reason=reason)
        d.setdefault("brief", diag_brief(d.get("global"), d.get("trace_tcp"), d.get("trace_icmp")))
        for p in ((d.get("global") or {}).get("probes") or []):      # и для запусков до 1.9
            if isinstance(p, dict):
                p.setdefault("place", geo.where(p.get("city"), p.get("country")))
                p.setdefault("net", geo.org_short(p.get("network")))
        return d

    def diags(self, tid, limit=5, at=None):
        """Последние запуски (или один — по времени `at`) и краткий список недавних для переключения."""
        with self.db_lock:
            recent = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? ORDER BY t DESC LIMIT 8",
                                     (tid,)).fetchall()
            if at is not None:
                rows = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? AND t=?", (tid, at)).fetchall()
            else:
                rows = recent[:limit]
        items = [self._diag_row(*r) for r in rows]
        light = []
        for r in recent:
            m = self._gp_light(self._diag_row(*r))
            m.pop("probes")
            light.append(m)
        return dict(running=tid in self.diag_running, items=items, pick=at, recent=light)

    @staticmethod
    def _gp_light(d):
        """Только проверка из других сетей — для шкалы и списка проверок."""
        g = d.get("global") or {}
        ru, tot = g.get("ru_ok", 0), g.get("ru_total", 0)
        st = "nd" if not g.get("ok") or not tot else "ok" if ru == tot else "bad" if ru == 0 else "part"
        return dict(t=d["t"], reason=d.get("reason", ""), s=st, summary=d.get("summary", ""),
                    brief=d.get("brief") or diag_brief(g, d.get("trace_tcp"), d.get("trace_icmp")),
                    error="" if g.get("ok") else (g.get("error") or "проверка из других сетей не запускалась"),
                    ru=[ru, tot], fo=[g.get("fo_ok", 0), g.get("fo_total", 0)],
                    probes=[{k: p.get(k) for k in ("place", "net", "network", "asn", "ok", "code", "ms", "error")}
                            for p in (g.get("probes") or []) if isinstance(p, dict)])

    def diag_marks(self, tid, a, b):
        with self.db_lock:
            rows = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? AND t>=? AND t<? ORDER BY t LIMIT 2000",
                                   (tid, a, b)).fetchall()
        out = []
        for r in rows:
            m = self._gp_light(self._diag_row(*r))
            m.pop("probes"); m.pop("summary"); m.pop("brief")
            out.append(m)
        return out

    def diag_near(self, tid, a, b):
        """Проверки из других сетей рядом с отрезком; если рядом нет — ближайшая до или после."""
        with self.db_lock:
            rows = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? AND t>=? AND t<? ORDER BY t LIMIT 6",
                                   (tid, a - DIAG_NEAR, b + DIAG_NEAR)).fetchall()
            near = None
            if not rows:
                before = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? AND t<? ORDER BY t DESC LIMIT 1",
                                         (tid, a)).fetchone()
                after = self.db.execute("SELECT t, reason, data FROM diags WHERE tid=? AND t>=? ORDER BY t LIMIT 1",
                                        (tid, b)).fetchone()
                cand = [x for x in (before, after) if x]
                near = min(cand, key=lambda x: min(abs(x[0] - a), abs(x[0] - b))) if cand else None
        return dict(diag=[self._gp_light(self._diag_row(*r)) for r in rows],
                    diag_near=self._gp_light(self._diag_row(*near)) if near else None)

    # --- выдача
    def spark(self, tid, t_now):
        start = t_now - SPARK_HOURS * 3600_000
        step = SPARK_HOURS * 3600_000 // SPARK_BUCKETS
        with self.db_lock:
            rows = self.db.execute("SELECT t, status, ms FROM checks WHERE tid=? AND t>=? AND src IS NULL ORDER BY t",
                                   (tid, start)).fetchall()
        buckets = [None] * SPARK_BUCKETS
        for t, status, ms in rows:
            i = min(SPARK_BUCKETS - 1, (t - start) // step)
            b = buckets[i] or dict(ms=[], bad=False)
            if status in GOOD:
                if ms is not None:
                    b["ms"].append(ms)
            else:
                b["bad"] = True
            buckets[i] = b
        out = []
        for b in buckets:
            if b is None:
                continue
            out.append(None if b["bad"] else (round(sum(b["ms"]) / len(b["ms"])) if b["ms"] else 0))
        return out

    def _layers_out(self, t):
        out = [dict(x, name=STEP_NAMES[x["code"]], bname=x.get("bname") or LAYER_NAMES[x["code"]]) for x in t["layers"]]
        if out and self.mode == "whitelist" and t["status"] not in GOOD:
            out.append(dict(code=L_WL, name=STEP_NAMES[L_WL], bname=LAYER_NAMES[L_WL], state="block",
                            text="сейчас действует режим белых списков: пропускаются только разрешённые ресурсы"))
        return out

    def state(self):
        t_now = now_ms()
        with self.lock:
            targets = []
            for t in self.active():
                targets.append(dict(id=t["id"], group=t["group"], name=t["name"], host=t["host"],
                                    url=t["url"], status=t["status"], label=LABELS[t["status"]],
                                    detail=t["detail"], ms=t["ms"], since=t["since"], fails=t["fails"],
                                    alerted=t["alerted"], diag_running=t["id"] in self.diag_running,
                                    warn=t["warn"], h3=t["h3"], kbps=t["kbps"], layers=self._layers_out(t),
                                    boost=t.get("boost"),
                                    excluded=t["group"] != "user" and self._excluded(t),
                                    spark=self.spark(t["id"], t_now) if t["group"] == "user" else []))
                if t["group"] == "user" and self.agents:
                    targets[-1].update(sources=self._sources_out(t), cross=self._cross(t))
            next_in = max(0, round(self.next_at - time.time())) if (self.running and self.next_at) else None
            st = dict(version=VERSION, running=self.running, checked_at=self.checked_at, next_in=next_in, now=t_now,
                      mode=self.mode,
                      agents=[dict(id=a["id"], name=a["name"], online=a["online"], last_seen=a["last_seen"],
                                   alert=a["alert"], mode=a["mode"], place=self.place_of(a)) for a in self.agents],
                      site_place=self.site_place(),
                      settings=self.settings, targets=targets)
        with self.db_lock:
            ev = self.db.execute("SELECT t, kind, host, text FROM events ORDER BY t DESC LIMIT 150").fetchall()
        st["events"] = [dict(t=t, kind=k, host=h, text=x) for t, k, h, x in ev]
        return st

    @staticmethod
    def window(rng):
        """Окно периода: час и 6 часов — скользящие до текущего момента, сутки и неделя — по календарю.
        → (начало, конец, шаг шкалы), всё в мс."""
        span, step = RANGES.get(rng, RANGES["day"])
        step *= 1000
        if rng in ("hour", "6h"):
            b = (now_ms() // step + 1) * step
            return b - span * 1000, b, step
        now = dt.datetime.now()
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        start = midnight - dt.timedelta(days=6 if rng == "week" else 0)
        end = midnight + dt.timedelta(days=1)
        return int(start.timestamp() * 1000), int(end.timestamp() * 1000), step

    def _src_names(self):
        names = {x["id"]: x["name"] for x in self.agents}
        return lambda src: self.settings["site_name"] if not src else names.get(src, "удалённая точка")

    @staticmethod
    def zoom_window(a, b):
        """Увеличенный участок шкалы: от 2 минут до 7 дней, шаг — чтобы вышло не больше 300 отрезков."""
        a, b = sorted((int(a), int(b)))
        span = max(120_000, min(7 * 86400_000, b - a))
        step = next((s for s in ZOOM_STEPS if span / (s * 1000) <= 300), ZOOM_STEPS[-1]) * 1000
        return a // step * step, -(-(a + span) // step) * step, step

    def timeline(self, tid, rng, zoom=None):
        """Шкала для подробной истории: по каждой точке (сервер и агенты) и каждому отрезку —
        [проверок, из них неудачных, частый тип сбоя, средний отклик, наибольший отклик] или None."""
        a, b, step = self.zoom_window(*zoom) if zoom else self.window(rng)
        nb = (b - a) // step
        with self.db_lock:
            rows = self.db.execute("SELECT t, status, ms, src FROM checks WHERE tid=? AND t>=? AND t<?",
                                   (tid, a, b)).fetchall()
            first = self.db.execute("SELECT MIN(t) FROM checks WHERE tid=?", (tid,)).fetchone()[0]
            # последняя проверка перед окном — чтобы начало шкалы не выглядело «нет данных»
            prev = {src or "": [t, st, ms] for src, t, st, ms in self.db.execute(
                "SELECT src, MAX(t), status, ms FROM checks WHERE tid=? AND t>=? AND t<? GROUP BY src",
                (tid, a - 3600_000, a))}
        acc = {}
        for t, st, ms, src in rows:
            k = src or ""
            arr = acc.setdefault(k, [None] * nb)
            i = (t - a) // step
            if not 0 <= i < nb:
                continue
            c = arr[i] or [0, 0, {}, 0, 0, 0]          # n, плохих, типы сбоев, сумма мс, число мс, макс мс
            arr[i] = c
            c[0] += 1
            if st in GOOD:
                if ms is not None:
                    c[3] += ms
                    c[4] += 1
                    c[5] = max(c[5], ms)
            else:
                c[1] += 1
                c[2][st] = c[2].get(st, 0) + 1
        name = self._src_names()
        order = [""] + [x["id"] for x in self.agents]
        keys = [k for k in order if k in acc or k == ""] + sorted(k for k in acc if k not in order)
        out = []
        for k in keys:
            arr = acc.get(k, [None] * nb)
            ag = self.find_agent(k) if k else None
            out.append(dict(src=k or None, name=name(k), place=self.place_of(ag) if ag else (self.site_place() if not k else ""),
                            prev=prev.get(k), b=[
                None if c is None else [c[0], c[1], max(c[2], key=c[2].get) if c[2] else None,
                                        round(c[3] / c[4]) if c[4] else None, c[5] if c[4] else None]
                for c in arr]))
        return {"from": a, "to": b, "step": step, "now": now_ms(), "first_check": first, "points": out, "zoom": bool(zoom),
                "labels": {k: v for k, v in LABELS.items() if k != PENDING},
                "diag": self.diag_marks(tid, a, b), "diag_global": self.settings["diag_global"]}

    def raw_checks(self, tid, a, b):
        """Отдельные замеры за короткий промежуток — для «что было в 12:47»."""
        b = min(b, a + RAW_MAX_SPAN)
        with self.db_lock:
            rows = self.db.execute("SELECT t, status, ms, src, detail FROM checks WHERE tid=? AND t>=? AND t<? "
                                   "ORDER BY t LIMIT 5000", (tid, a, b)).fetchall()
        name = self._src_names()
        places = {x["id"]: self.place_of(x) for x in self.agents}
        places[None] = self.site_place()
        return {"from": a, "to": b, "site_name": self.settings["site_name"], "keep_days": KEEP_DAYS, "checks": [
            dict(t=t, src=src, name=name(src), place=places.get(src, ""), status=st, label=LABELS.get(st, st), ms=ms,
                 detail=d or "") for t, st, ms, src, d in rows], **self.diag_near(tid, a, b)}

    def history(self, tid, rng):
        a, b, _ = self.window(rng)
        with self.db_lock:
            rows = self.db.execute(
                "SELECT start, end, status, detail, src FROM incidents WHERE tid=? AND start<? AND (end IS NULL OR end>?) ORDER BY start",
                (tid, b, a)).fetchall()
            first = self.db.execute("SELECT MIN(t) FROM checks WHERE tid=? AND src IS NULL", (tid,)).fetchone()[0]
            checks = self.db.execute("SELECT t, status, src FROM checks WHERE tid=? AND t>=? AND t<? ORDER BY t",
                                     (tid, a, b)).fetchall()
        names = {x["id"]: x["name"] for x in self.agents}
        src_name = lambda src: "" if not src else names.get(src, "удалённая точка")  # noqa: E731
        incidents = [dict(start=s, end=e, status=st, label=LABELS.get(st, st), detail=d or "", alerted=True, checks=None,
                          src=src, src_name=src_name(src))
                     for s, e, st, d, src in rows]

        # Кратковременные сбои: неудачные проверки подряд, которые не дотянули до тревоги (отдельно по каждой точке)
        def covered(t, src):
            return any(i["src"] == src and i["start"] <= t and (i["end"] is None or t < i["end"]) for i in incidents)
        blips, runs = [], {}
        for t, st, src in checks:
            run = runs.get(src)
            if st in GOOD:
                if run:
                    run["end"] = t
                    if not covered(run["start"], src):
                        blips.append(run)
                    runs[src] = None
            elif run is None:
                runs[src] = dict(start=t, end=None, status=st, label=LABELS.get(st, st), detail="", alerted=False, checks=1,
                                 src=src, src_name=src_name(src))
            else:
                run["checks"] += 1
        for src, run in runs.items():
            if run and not covered(run["start"], src):
                blips.append(run)

        allx = sorted(incidents + blips, key=lambda x: x["start"])
        return {"from": a, "to": b, "now": now_ms(), "first_check": first, "incidents": allx,
                "site_name": self.settings["site_name"]}

    # --- действия
    def add(self, links):
        added = []
        with self.lock:
            have = {t["url"] for t in self.user}
            for s in links:
                p = parse_url(s)
                if not p or p["url"] in have:
                    continue
                t = self._target("u" + uuid.uuid4().hex[:8], "user", self._default_name(p), p)
                self.user.append(t)
                have.add(p["url"])
                added.append(t["host"])
            if added:
                self.save()
        for h in added:
            self.event("info", h, "добавлен в мониторинг")
        if added:
            self.wake.set()
        return added

    def remove(self, tid):
        with self.lock:
            t = next((x for x in self.user if x["id"] == tid), None)
            if not t:
                return False
            self.user.remove(t)
            self._db("UPDATE incidents SET end=? WHERE tid=? AND end IS NULL", (now_ms(), tid))
            for a in self.agents:
                a["res"].pop(tid, None)
            self.save()
        self.event("info", t["host"], "удалён из мониторинга")
        return True

    def rename(self, tid, name):
        with self.lock:
            t = next((x for x in self.user if x["id"] == tid), None)
            if not t:
                return False
            t["name"] = (name or "").strip()[:80] or self._default_name(t)
            self.save()
        return True

    def set_settings(self, d):
        clamp = lambda v, lo, hi, df: max(lo, min(hi, int(v))) if str(v).lstrip("-").isdigit() else df
        with self.lock:
            s = self.settings
            if "interval" in d: s["interval"] = clamp(d["interval"], 5, 3600, s["interval"])
            if "confirm" in d: s["confirm"] = clamp(d["confirm"], 1, 20, s["confirm"])
            if "timeout" in d: s["timeout"] = clamp(d["timeout"], 2, 30, s["timeout"])
            if "slow_kbps" in d: s["slow_kbps"] = clamp(d["slow_kbps"], 0, 1_000_000, s["slow_kbps"])
            if "site_name" in d: s["site_name"] = self._clean_name(d["site_name"]) or s["site_name"]
            if "site_place" in d: s["site_place"] = self._clean_place(d["site_place"])
            for k in ("sound", "popup", "controls", "diag_trace", "diag_global", "quic", "ech", "changed"):
                if k in d:
                    s[k] = bool(d[k])
            self.save()
            # частая проверка, которая теперь не чаще обычной, теряет смысл
            slow = [t["id"] for t in self.user if t.get("boost") and t["boost"]["every"] >= s["interval"]]
        for tid in slow:
            self.clear_boost(tid, "выключена: обычная проверка теперь не реже")
        self.wake.set()

    def toggle(self):
        with self.lock:
            self.running = not self.running
            self.save()
        self.event("info", "", "мониторинг запущен" if self.running else "мониторинг приостановлен")
        self.wake.set()


MON = None


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "tspu-monitor"

    def log_message(self, fmt, *args):
        pass

    def _auth_ok(self):
        if not AUTH:
            return True
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                if base64.b64decode(h[6:]).decode("utf-8") == AUTH:
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="TSPU monitor", charset="UTF-8"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _token(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            m = c.get(COOKIE)
            return m.value if m else None
        except http.cookies.CookieError:
            return None

    def _user(self):
        return MON.session_user(self._token())

    def _cookie(self, tok, max_age):
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
        return f"{COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def _route(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        i = p.find("/api/")      # работает и за прокси с подпутём
        return (p[i:] if i >= 0 else p), urllib.parse.parse_qs(u.query)

    def do_GET(self):
        if not self._auth_ok():
            return
        path, q = self._route()
        if path == "/api/state":
            st = MON.state()
            u = self._user()
            st["auth"] = dict(user=u, default_password=bool(u and MON.auth.get("default")))
            return self._send(200, st)
        if path in ("/api/history", "/api/history.csv", "/api/timeline"):
            tid = (q.get("id") or [""])[0]
            rng = (q.get("range") or ["day"])[0]
            if rng not in RANGES:              # период попадает в имя файла в заголовке — только из списка
                rng = "day"
            t = MON.find(tid)
            if not t:
                return self._send(404, {"error": "not found"})
            if path == "/api/timeline":
                try:
                    zoom = (int(q["from"][0]), int(q["to"][0])) if "from" in q and "to" in q else None
                except ValueError:
                    return self._send(400, {"error": "bad range"})
                return self._send(200, MON.timeline(tid, rng, zoom))
            h = MON.history(tid, rng)
            if path.endswith(".csv"):
                buf = io.StringIO()
                w = csv.writer(buf, delimiter=";")
                w.writerow(["ресурс", "точка", "начало", "конец", "длительность, с", "тревога", "код", "тип блокировки", "подробности"])
                fmt = lambda ms: dt.datetime.fromtimestamp(ms / 1000).strftime("%d.%m.%Y %H:%M:%S")
                for it in h["incidents"]:
                    e = it["end"] or h["now"]
                    kind = "да" if it["alerted"] else f"нет, кратковременный ({it['checks']} пров.)"
                    w.writerow([t["host"], it["src_name"] or h["site_name"], fmt(it["start"]), fmt(it["end"]) if it["end"] else "продолжается",
                                round((e - it["start"]) / 1000), kind, it["status"], it["label"], it["detail"]])
                fn = f"incidents_{t['host']}_{rng}.csv"
                return self._send(200, "﻿" + buf.getvalue(), "text/csv; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{fn}"'})
            return self._send(200, h)
        if path in ("/api/checks", "/api/checks.csv"):
            tid = (q.get("id") or [""])[0]
            t = MON.find(tid)
            try:
                a, b = int((q.get("from") or [""])[0]), int((q.get("to") or [""])[0])
            except ValueError:
                return self._send(400, {"error": "from/to"})
            if not t or b <= a:
                return self._send(404 if not t else 400, {"error": "not found" if not t else "from/to"})
            r = MON.raw_checks(tid, a, b)
            if path.endswith(".csv"):
                buf = io.StringIO()
                w = csv.writer(buf, delimiter=";")
                w.writerow(["ресурс", "точка", "где", "время", "результат", "код", "отклик, мс", "подробности"])
                for c in r["checks"]:
                    w.writerow([t["host"], c["name"], c["place"], dt.datetime.fromtimestamp(c["t"] / 1000).strftime("%d.%m.%Y %H:%M:%S"),
                                "работает" if c["status"] in GOOD else c["label"], c["status"],
                                "" if c["ms"] is None else c["ms"], c["detail"]])
                fn = f"checks_{t['host']}_{dt.datetime.fromtimestamp(a / 1000):%Y%m%d-%H%M}.csv"
                return self._send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{fn}"'})
            return self._send(200, r)
        if path == "/api/diag":
            tid = (q.get("id") or [""])[0]
            if not MON.find(tid):
                return self._send(404, {"error": "not found"})
            try:
                at = int(q["t"][0]) if "t" in q else None
            except ValueError:
                return self._send(400, {"error": "bad t"})
            return self._send(200, MON.diags(tid, at=at))
        if path == "/api/agents":
            if not self._user():
                return self._send(401, {"error": "auth"})
            with MON.lock:
                items = [dict(id=a["id"], name=a["name"], online=a["online"], last_seen=a["last_seen"], version=a["version"],
                              ip=a["ip"], alert=a["alert"], mode=a["mode"], created=a["created"], private=a["private"],
                              place=a["place"], place_auto=geo.label(a["geo"]), pub_ip=a["pub_ip"]) for a in MON.agents]
                site = dict(place=MON.settings["site_place"], place_auto=geo.label(MON.site_geo))
            return self._send(200, {"agents": items, "version": VERSION, "site": site,
                                    "internal": [t["host"] for t in MON.user if t.get("internal")]})
        if path in ("/", "/index.html") or not path.startswith("/api/"):
            fp = os.path.join(STATIC_DIR, "index.html")
            with open(fp, "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        return self._send(404, {"error": "not found"})

    def _read_json(self):
        """Тело запроса как словарь или None (ответ об ошибке уже отправлен)."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send(400, {"error": "bad length"})
            return None
        if n < 0 or n > MAX_BODY:
            self._send(413, {"error": "too large"})
            return None
        try:
            data = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except Exception:
            data = None
        if not isinstance(data, dict):
            self._send(400, {"error": "bad json"})
            return None
        return data

    def _agent_sync(self):
        """Обмен с агентом. Вход — только по ключу агента (пароль страницы и вход администратора не нужны)."""
        real = self.client_address[0]
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()[:45]
        a = MON.agent_by_token(self.headers.get("X-Agent-Token", ""))
        if not a:
            # подобрать ключ нельзя (256 бит), но и держать поток на каждую чужую попытку незачем:
            # после 10 попыток с адреса — отказ сразу, задержка — не больше чем у 4 запросов одновременно
            if MON.bad_token(fwd or real):
                return self._send(429, {"error": "too many bad tokens"})
            if BAD_SLEEP.acquire(blocking=False):
                try:
                    time.sleep(0.5)
                finally:
                    BAD_SLEEP.release()
            return self._send(401, {"error": "bad agent token"})
        if time.time() - a["last_sync"] < AGENT_MIN_SYNC:
            return self._send(429, {"error": "too often"})
        data = self._read_json()
        if data is None:
            return
        ip = f"{fwd} (через {real})" if fwd else real
        pub = fwd if fwd and geo.public_ip(fwd) else (real if geo.public_ip(real) else None)
        return self._send(200, MON.agent_sync(a, data, ip, pub))

    def do_POST(self):
        path, _ = self._route()
        if path == "/api/agent/sync":
            return self._agent_sync()
        if not self._auth_ok():
            return
        data = self._read_json()
        if data is None:
            return
        # защита от CSRF: такой заголовок может поставить только наша страница, а не чужой сайт или форма
        if self.headers.get("X-TSPU") != "1":
            return self._send(403, {"error": "forbidden"})

        if path == "/api/login":
            ip = self.client_address[0]
            now = time.time()
            if len(MON.login_fails) > 1000:
                MON.login_fails = {k: v for k, v in MON.login_fails.items() if v and now - v[-1] < LOGIN_WINDOW}
            fails = [x for x in MON.login_fails.get(ip, []) if now - x < LOGIN_WINDOW]
            MON.login_fails[ip] = fails
            if len(fails) >= LOGIN_MAX_FAILS:
                return self._send(429, {"error": "Слишком много неудачных попыток. Подождите 10 минут."})
            if MON.verify(str(data.get("user", "")), str(data.get("password", ""))):
                MON.login_fails.pop(ip, None)
                tok = MON.new_session(MON.auth["user"])
                log("ВХОД", MON.auth["user"], "с", ip)
                return self._send(200, {"ok": True, "user": MON.auth["user"], "default_password": bool(MON.auth.get("default"))},
                                  extra={"Set-Cookie": self._cookie(tok, SESSION_TTL)})
            fails.append(now)
            log("НЕУДАЧНЫЙ ВХОД с", ip)
            time.sleep(0.7)
            return self._send(401, {"error": "Неверный логин или пароль"})
        if path == "/api/logout":
            MON.drop_session(self._token())
            return self._send(200, {"ok": True}, extra={"Set-Cookie": self._cookie("", 0)})
        if path == "/api/check":
            MON.wake.set()
            return self._send(200, {"ok": True})

        # всё ниже меняет настройки или список — только после входа
        user = self._user()
        if not user:
            return self._send(401, {"error": "auth"})
        if path == "/api/password":
            if not MON.verify(user, str(data.get("old", ""))):
                return self._send(400, {"error": "Текущий пароль указан неверно"})
            new_user = str(data.get("user") or user).strip()
            new_pw = str(data.get("new", ""))
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,32}", new_user):
                return self._send(400, {"error": "Логин: латиница, цифры и символы _ . @ -, до 32 знаков"})
            if len(new_pw) < 8:
                return self._send(400, {"error": "Новый пароль — не короче 8 символов"})
            if new_pw == DEFAULT_PASS:
                return self._send(400, {"error": "Новый пароль совпадает с паролем по умолчанию"})
            MON.change_credentials(new_user, new_pw)
            tok = MON.new_session(new_user)
            return self._send(200, {"ok": True, "user": new_user}, extra={"Set-Cookie": self._cookie(tok, SESSION_TTL)})
        if path == "/api/toggle":
            MON.toggle()
            return self._send(200, {"ok": True, "running": MON.running})
        if path == "/api/add":
            links = data.get("links") or []
            if isinstance(links, str):
                links = links.splitlines()
            return self._send(200, {"ok": True, "added": MON.add([str(x) for x in links][:200])})
        if path == "/api/remove":
            return self._send(200, {"ok": MON.remove(str(data.get("id", "")))})
        if path == "/api/rename":
            return self._send(200, {"ok": MON.rename(str(data.get("id", "")), str(data.get("name", "")))})
        if path == "/api/diagnose":
            ok, why = MON.start_diag(str(data.get("id", "")), "вручную")
            return self._send(200, {"ok": ok, "reason": why})
        if path == "/api/settings":
            MON.set_settings(data)
            return self._send(200, {"ok": True, "settings": MON.settings})
        if path == "/api/boost":
            tid = str(data.get("id", ""))
            if data.get("off"):
                return self._send(200, {"ok": MON.clear_boost(tid)})
            try:
                every, minutes = int(data.get("every")), int(data.get("minutes"))
            except (TypeError, ValueError):
                return self._send(400, {"error": "Недопустимый интервал или длительность"})
            ok, err = MON.set_boost(tid, every, minutes)
            return self._send(200 if ok else 400, {"ok": ok, "error": err} if not ok else {"ok": True})
        if path == "/api/agents/add":
            if len(MON.agents) >= AGENT_MAX_COUNT:
                return self._send(400, {"error": f"Не больше {AGENT_MAX_COUNT} агентов"})
            a, tok = MON.add_agent(data.get("name"))
            if not a:
                return self._send(400, {"error": "Укажите название точки, например «Филиал на Ленина»"})
            return self._send(200, {"ok": True, "agent": dict(id=a["id"], name=a["name"]), "token": tok})
        if path == "/api/agents/remove":
            return self._send(200, {"ok": MON.remove_agent(str(data.get("id", "")))})
        if path == "/api/agents/update":
            ok = MON.update_agent(str(data.get("id", "")), name=data.get("name") if "name" in data else None,
                                  alert=data.get("alert") if "alert" in data else None,
                                  private=data.get("private") if "private" in data else None,
                                  place=data.get("place") if "place" in data else None)
            return self._send(200, {"ok": ok})
        if path == "/api/locate":
            # определить по IP, где стоит агент (id) или сам монитор (без id) — по кнопке, даже если
            # автоматическое определение выключено вместе с внешней диагностикой
            aid = str(data.get("id") or "")
            if aid:
                a = MON.find_agent(aid)
                if not a:
                    return self._send(404, {"error": "Агент не найден"})
                if not a["pub_ip"]:
                    return self._send(400, {"error": "Внешний адрес агента неизвестен (агент за VPN или ещё не подключался) — впишите место вручную"})
                g = MON.locate_agent(a, a["pub_ip"], force=True)
            else:
                g = MON.locate_site(force=True)
            if not g:
                return self._send(502, {"error": "Не удалось определить: RIPEstat недоступен или не знает этот адрес"})
            return self._send(200, {"ok": True, "place": geo.label(g)})
        if path == "/api/agents/token":
            tok = MON.new_agent_token(str(data.get("id", "")))
            return self._send(200 if tok else 404, {"ok": bool(tok), "token": tok})
        return self._send(404, {"error": "not found"})


def main():
    global MON
    MON = Monitor()
    threading.Thread(target=MON.loop, daemon=True).start()
    threading.Thread(target=MON.boost_loop, daemon=True).start()
    threading.Thread(target=MON.geo_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads = True
    log(f"ТСПУ-монитор v{VERSION} запущен: http://0.0.0.0:{PORT}  (данные: {DATA_DIR}, пароль: {'да' if AUTH else 'нет'})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
