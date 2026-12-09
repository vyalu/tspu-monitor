#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Демо-стенд для скриншотов README.

Запускает настоящий сервер монитора, но вместо реальных проверок сети отвечает
по сценарию, а историю заполняет выдуманными данными. Все адреса и данные
придуманы: домены *.example.ru и адрес 203.0.113.10 (диапазон для документации).

    python3 tests/demo/demo_server.py            # http://127.0.0.1:8099
    echo fail > /tmp/tspu-demo/scenario          # ok | fail | whitelist
"""
import json
import os
import random
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEMO = os.environ.get("DEMO_DIR", os.path.join(tempfile.gettempdir(), "tspu-demo"))
os.makedirs(DEMO, exist_ok=True)
for f in ("config.json", "history.db", "history.db-wal", "history.db-shm"):
    try:
        os.remove(os.path.join(DEMO, f))
    except FileNotFoundError:
        pass
os.environ["DATA_DIR"] = DEMO
SCEN = os.path.join(DEMO, "scenario")
if not os.path.exists(SCEN):
    open(SCEN, "w").write("ok")

sys.path.insert(0, os.path.join(ROOT, "app"))
import server  # noqa: E402

random.seed(7)

TARGETS = [  # (адрес, имя, базовый отклик, мс)
    ("https://crm.example.ru/", "CRM", 340),
    ("https://push.example-cloud.com/", "Push-сервер CRM", 290),
    ("https://mail.example.ru/owa", "Почта", 410),
    ("https://1c.example.ru/", "1С", 380),
    ("203.0.113.10:443", "Сервер сертификатов", 45),
]
BASE = {}

server.CONTROLS = [
    ("c-ya", "ru", "Яндекс", "https://ya.example/"),
    ("c-gu", "ru", "Госуслуги", "https://gu.example/"),
    ("c-vk", "ru", "VK", "https://vk.example/"),
    ("c-sb", "ru", "Сбербанк", "https://sb.example/"),
    ("c-go", "foreign", "Google", "https://go.example/"),
    ("c-cf", "foreign", "Cloudflare", "https://cf.example/"),
    ("c-gh", "foreign", "GitHub", "https://gh.example/"),
    ("c-ms", "foreign", "Microsoft", "https://ms.example/"),
]
CTL_MS = {"c-ya": 120, "c-gu": 230, "c-vk": 140, "c-sb": 260, "c-go": 95, "c-cf": 80, "c-gh": 150, "c-ms": 170}


def scenario():
    try:
        return open(SCEN).read().strip() or "ok"
    except OSError:
        return "ok"


def fake_check(t, timeout, opts=None):
    sc = scenario()
    jitter = lambda b: int(b * random.uniform(0.85, 1.2))
    if t["group"] != "user":
        if sc == "whitelist" and t["group"] == "foreign":
            return dict(status="IP_BLOCK", detail="таймаут TCP-соединения", ms=None)
        return dict(status="OK", detail="", ms=jitter(CTL_MS.get(t["id"], 150)))
    host = t["host"]
    if sc == "fail" and host == "crm.example.ru":
        return dict(status="TLS_SLOW", ms=None,
                    detail="не блокируется полностью, а сильно замедляется: TLS-рукопожатие прошло только за 14,2 с "
                           "(обычно меньше секунды) — так ТСПУ замедляет сайты по имени",
                    layers=[dict(code="DNS", state="ok", text="адрес получен: 203.0.113.20"),
                            dict(code="IP", state="ok", text="TCP-соединение с 203.0.113.20 устанавливается"),
                            dict(code="SNI", state="block", bname="замедление по имени (SNI)",
                                 text="не блокируется полностью, а сильно замедляется: TLS-рукопожатие прошло только за 14,2 с "
                                      "(обычно меньше секунды) — так ТСПУ замедляет сайты по имени"),
                            dict(code="DATA", state="skip", text="не дошло: проверка остановилась раньше"),
                            dict(code="HTTP", state="skip", text="не дошло: проверка остановилась раньше"),
                            dict(code="QUIC", state="block", text="первый пакет QUIC с именем сайта остаётся без ответа — HTTP/3 режется")])
    if sc == "server" and host == "1c.example.ru":
        d = "сервер ответил ошибкой TLS (TLSV1_ALERT_PROTOCOL_VERSION) — сбой или настройка на стороне сервера, а не блокировка"
        return dict(status="TLS_ERROR", detail=d, ms=None,
                    layers=[dict(code="DNS", state="ok", text="адрес получен: 203.0.113.40"),
                            dict(code="IP", state="ok", text="TCP-соединение с 203.0.113.40 устанавливается"),
                            dict(code="SNI", state="server", text=d),
                            dict(code="DATA", state="skip", text="не дошло: проверка остановилась раньше"),
                            dict(code="HTTP", state="skip", text="не дошло: проверка остановилась раньше")])
    if sc == "whitelist" and host in ("push.example-cloud.com", "mail.example.ru"):
        return dict(status="IP_BLOCK", detail="203.0.113.30: таймаут TCP-соединения", ms=None,
                    layers=[dict(code="DNS", state="ok", text="адрес получен: 203.0.113.30"),
                            dict(code="IP", state="block", text="203.0.113.30: TCP-соединение не устанавливается — адрес недоступен из этой сети"),
                            dict(code="SNI", state="ok", text="с именем этого сайта соединение с посторонним сервером проходит — имя не в списке ТСПУ"),
                            dict(code="DATA", state="skip", text="не дошло: проверка остановилась раньше"),
                            dict(code="HTTP", state="skip", text="не дошло: проверка остановилась раньше")])
    if t["scheme"] == "tcp":
        return dict(status="OK", detail="TCP-соединение установлено", ms=jitter(BASE.get(host, 50)))
    r = dict(status="OK", detail="", ms=jitter(BASE.get(host, 300)), kbps=jitter(8000), warn=[])
    if host == "push.example-cloud.com":
        r.update(status="OK_SMALL", detail="ответ 1 КБ — обрыв после 16–20 КБ на нём не проявится; для такой проверки укажите адрес файла побольше")
        r.update(h3="fail", warn=[dict(code="QUIC", text="HTTP/3 (QUIC, UDP 443) не проходит: браузер откатится "
                                                        "на обычное соединение, первая загрузка может тормозить")])
    elif host == "crm.example.ru":
        r["h3"] = "ok"
    return r


def fake_globalping(host, port, scheme):
    probes = [
        dict(country="RU", city="Москва", network="Провайдер А", asn=64501, ok=True, code=200, ms=118, error=""),
        dict(country="RU", city="Санкт-Петербург", network="Провайдер Б", asn=64502, ok=True, code=200, ms=134, error=""),
        dict(country="RU", city="Екатеринбург", network="Провайдер В", asn=64503, ok=True, code=200, ms=161, error=""),
        dict(country="RU", city="Новосибирск", network="Провайдер Г", asn=64504, ok=True, code=200, ms=187, error=""),
        dict(country="DE", city="Франкфурт", network="Хостинг Д", asn=64505, ok=True, code=200, ms=74, error=""),
        dict(country="NL", city="Амстердам", network="Хостинг Е", asn=64506, ok=True, code=200, ms=81, error=""),
        dict(country="FI", city="Хельсинки", network="Хостинг Ж", asn=64507, ok=True, code=200, ms=69, error=""),
    ]
    return dict(ok=True, id="demo", probes=probes, ru_ok=4, ru_total=4, fo_ok=3, fo_total=3)


def fake_trace(ip, port, mode):
    hops = [dict(n=1, ip="192.0.2.1", ms=0.6), dict(n=2, ip="198.51.100.1", ms=2.1),
            dict(n=3, ip="198.51.100.17", ms=4.8)]
    if mode == "tcp":
        hops += [dict(n=4, ip=None, ms=None), dict(n=5, ip=None, ms=None)]
        reached = False
    else:
        hops += [dict(n=4, ip="198.51.100.40", ms=7.2), dict(n=5, ip=ip, ms=9.4)]
        reached = True
    raw = f"traceroute to {ip} ({ip}), 20 hops max\n" + "\n".join(
        f" {h['n']}  {h['ip'] or '*'}" + (f"  {h['ms']} ms" if h["ms"] else "") for h in hops)
    last = next((h for h in reversed(hops) if h["ip"]), None)
    return dict(ok=True, reached=reached, last=last, hops=hops, raw=raw)


server.check = fake_check
server.globalping = fake_globalping
server.traceroute = fake_trace
server.alt_resolve = lambda host: ["203.0.113.20"]
server.MIN_CYCLE = 1          # демо: проверки по кнопке без паузы, чтобы скрипт снимков шёл быстро
server.socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("203.0.113.20", 443))]


DETAIL = {
    "SNI_BLOCK": "TLS-рукопожатие с этим именем сбрасывается сразу после ClientHello (RST) — блокировка по имени сайта",
    "IP_BLOCK": "203.0.113.30: таймаут TCP-соединения",
    "STALL": "соединение установлено, но ответ оборвался после 16 КБ — похоже на ограничение «16–20 КБ»",
}


DEMO_AGENTS = ("Филиал Север", "Резервный канал")


def seed(mon):
    now = server.now_ms()
    mon.settings.update(interval=30, confirm=2, timeout=7, controls=True)
    added = []
    for url, name, base in TARGETS:
        mon.add([url])
        t = mon.user[-1]
        mon.rename(t["id"], name)
        BASE[t["host"]] = base
        added.append((t, base))

    # история проверок за 7 дней: каждые 5 минут, за последние 6 часов — каждые 30 секунд, с выдуманными сбоями
    outages = {  # host: [(начало, длительность) в минутах назад]
        "crm.example.ru": [(60 * 24 * 2 + 300, 34), (60 * 24 * 5 + 130, 18), (190, 22)],
        "push.example-cloud.com": [(60 * 24 + 420, 55), (60 * 24 * 4 + 600, 41), (100, 6)],
        "mail.example.ru": [(60 * 24 * 3 + 200, 27)],
    }
    rows, incidents = [], []
    for t, base in added:
        for start, dur in outages.get(t["host"], []):
            a = now - start * 60_000
            incidents.append((t["id"], a, a + dur * 60_000, "IP_BLOCK" if t["host"] != "crm.example.ru" else "SNI_BLOCK",
                              "демо-данные", dur >= 10))
        for ts in list(range(now - 7 * 86400_000, now - 6 * 3600_000, 5 * 60_000)) + list(range(now - 6 * 3600_000, now - 20_000, 30_000)):
            down = any(now - s * 60_000 <= ts < now - (s - d) * 60_000 for s, d in outages.get(t["host"], []))
            if down:
                st = "SNI_BLOCK" if t["host"] == "crm.example.ru" else "IP_BLOCK"
                rows.append((t["id"], ts, st, None, DETAIL[st]))
            else:
                wave = 1 + 0.12 * (((now - ts) // 2_700_000) % 5)
                rows.append((t["id"], ts, "OK", int(base * wave * random.uniform(0.85, 1.15)), None))
    mon._db("INSERT INTO checks(tid,t,status,ms,detail) VALUES(?,?,?,?,?)", rows, many=True)
    for tid, a, b, st, det, alerted in incidents:
        if alerted:
            mon._db("INSERT INTO incidents(tid,start,end,status,detail) VALUES(?,?,?,?,?)", (tid, a, b, st, det))

    host_of = {t["id"]: t["host"] for t, _ in added}
    ev = []
    for tid, a, b, st, det, alerted in sorted(incidents, key=lambda x: x[1]):
        if not alerted:
            continue
        ev.append((a, "bad", host_of[tid], "недоступен — " + server.LABELS[st]))
        ev.append((b, "good", host_of[tid], f"снова доступен (был недоступен {round((b - a) / 60000)} мин)"))
    ev.append((now - 60 * 24 * 60_000 + 425 * 60_000, "info", "push.example-cloud.com",
               "диагностика: с других российских узлов открывается — ограничение на пути из офиса (ваш провайдер / ТСПУ) (Россия 4/4, за рубежом 3/3); TCP-трассировка обрывается после узла 3 (198.51.100.17); ICMP при этом доходит — режется именно TCP"))
    mon._db("DELETE FROM events")
    mon._db("INSERT INTO events VALUES(?,?,?,?)", ev, many=True)

    crm = next(t for t, _ in added if t["host"] == "crm.example.ru")
    d = dict(host=crm["host"], port=443, reason="тревога", status="SNI_BLOCK", started=now - 190 * 60_000,
             ip="203.0.113.20", dns=dict(system="203.0.113.20", alt=["203.0.113.20"], alt_name="Яндекс DNS"),
             private=False, **{"global": fake_globalping("", 443, "https")},
             trace_tcp=fake_trace("203.0.113.20", 443, "tcp"), trace_icmp=fake_trace("203.0.113.20", 443, "icmp"),
             finished=now - 189 * 60_000, mode=None)
    d["summary"] = server.diag_summary(d["global"], d["trace_tcp"], d["trace_icmp"])
    mon._db("INSERT INTO diags(tid,t,reason,data) VALUES(?,?,?,?)",
            (crm["id"], now - 190 * 60_000, "тревога", json.dumps(d, ensure_ascii=False)))
    # пока CRM был недоступен, проверка из других сетей повторялась каждые 10 минут
    for k, mins in enumerate((180, 170)):
        d2 = json.loads(json.dumps(d))
        if k == 1:          # во втором повторе один российский узел не дождался ответа
            p = d2["global"]["probes"][2]
            p.update(ok=False, code=None, ms=None, error="Request timed out while establishing the TCP connection.")
            d2["global"]["ru_ok"] = 3
        d2["summary"] = server.diag_summary(d2["global"], d2["trace_tcp"], d2["trace_icmp"])
        mon._db("INSERT INTO diags(tid,t,reason,data) VALUES(?,?,?,?)",
                (crm["id"], now - mins * 60_000, server.REPEAT_REASON, json.dumps(d2, ensure_ascii=False)))
    mon.diag_last = {t["id"]: time.time() for t, _ in added}   # не запускать новую диагностику

    # Агенты — выдуманные точки проверки. Результаты им подставляет agent_feeder()
    mon.settings["site_name"] = "Главный офис"
    for name in DEMO_AGENTS:
        mon.add_agent(name)
    north = mon.agents[0]
    # где стоят точки (провайдеры выдуманы): филиал — через VPN, проверяет и внутренние адреса
    mon.site_geo = dict(ip="", org="Провайдер А", city="Moscow", country="RU", t=now)
    north.update(private=True, place="Провайдер Б · Санкт-Петербург")
    mon.agents[1]["geo"] = dict(ip="", org="Хостинг Д", city="Frankfurt am Main", country="DE", t=now)
    mon.save()
    mail = next(t for t, _ in added if t["host"] == "mail.example.ru")
    a = now - (60 * 24 + 200) * 60_000
    mon._db("INSERT INTO incidents(tid,start,end,status,detail,src) VALUES(?,?,?,?,?,?)",
            (mail["id"], a, a + 14 * 60_000, "IP_BLOCK", "демо-данные", north["id"]))
    # история агентов за сутки, раз в минуту: у «Филиала Север» вчера не открывалась почта,
    # у «Резервного канала» час назад push-сервер то открывался, то обрывался
    push = next(t for t, _ in added if t["host"] == "push.example-cloud.com")
    rows = []
    for i, ag in enumerate(mon.agents):
        for t, base in added:
            if not mon._checks(ag, t):          # внутренний адрес — только у филиала с VPN
                continue
            for ts in range(now - 86400_000, now - 20_000, 60_000):
                st = "OK"
                if i == 0 and t is mail and a <= ts < a + 14 * 60_000:
                    st = "IP_BLOCK"
                elif i == 1 and t is push and now - 75 * 60_000 <= ts < now - 63 * 60_000 and (ts // 60_000) % 3:
                    st = "STALL"
                ms = int(base * (1.25 + 0.3 * i) * random.uniform(0.85, 1.2)) if st == "OK" else None
                rows.append((t["id"], ts, st, ms, ag["id"], DETAIL.get(st)))
    mon._db("INSERT INTO checks(tid,t,status,ms,src,detail) VALUES(?,?,?,?,?,?)", rows, many=True)
    mon._db("DELETE FROM events WHERE text LIKE '%агент%'")
    mon.auth["default"] = False
    mon.save()


def agent_feeder(mon):
    """Каждые 5 секунд «присылает» результаты от выдуманных агентов. Сценарий — общий с fake_check."""
    jitter = lambda b: int(b * random.uniform(0.85, 1.2))
    layers_ip = [dict(code="DNS", state="ok", text="адрес получен: 203.0.113.30"),
                 dict(code="IP", state="block", text="203.0.113.30: TCP-соединение не устанавливается — адрес недоступен из этой сети"),
                 dict(code="SNI", state="ok", text="с именем этого сайта соединение с посторонним зарубежным сервером проходит — имя не в списке ТСПУ"),
                 dict(code="DATA", state="skip", text="не дошло: проверка остановилась раньше"),
                 dict(code="HTTP", state="skip", text="не дошло: проверка остановилась раньше")]
    while True:
        sc = scenario()
        for i, a in enumerate([x for x in mon.agents if x["name"] in DEMO_AGENTS]):   # добавленные вручную молчат
            res = []
            for t in mon.active():
                if t["group"] != "user":
                    res.append(dict(id=t["id"], status="OK", detail="", ms=jitter(60 + 40 * i)))
                elif sc == "fail" and i == 0 and t["host"] == "mail.example.ru":
                    res.append(dict(id=t["id"], status="IP_BLOCK", detail="203.0.113.30: таймаут TCP-соединения", ms=None, layers=layers_ip))
                else:
                    res.append(dict(id=t["id"], status="OK", detail="", ms=jitter(int(BASE.get(t["host"], 300) * (1.25 + 0.3 * i)))))
            try:
                mon.agent_sync(a, {"version": server.VERSION, "results": res}, f"198.51.100.{20 + i}")
            except Exception as e:
                print("агент-демо:", e, flush=True)
        time.sleep(5)


def main():
    port = int(os.environ.get("PORT", "8099"))
    server.MON = mon = server.Monitor()
    seed(mon)
    threading.Thread(target=mon.loop, daemon=True).start()
    threading.Thread(target=mon.boost_loop, daemon=True).start()
    threading.Thread(target=agent_feeder, args=(mon,), daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", port), server.Handler)
    srv.daemon_threads = True
    print(f"Демо: http://127.0.0.1:{port}  (сценарий: {SCEN})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
